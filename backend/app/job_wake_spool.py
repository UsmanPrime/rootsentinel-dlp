"""On-demand durable wake delivery on a private, durable single-node volume."""

import contextlib
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import re
from threading import Event, Thread
from uuid import UUID, uuid4

from .enterprise_jobs import JobService, JobState, Lease, ScanResult, Wake
from .errors import DomainError
from .private_files import private_directory, read_private, sync_directory, write_exclusive


MAX_DIRECTORY_ENTRIES = 4096
RENEW_SECONDS = 15  # a third of the lease
_LOG = logging.getLogger("rootsentinel.enterprise")
_NAME = re.compile(r"([a-f0-9-]{36})\.([a-f0-9-]{36})\.wake")


def _canonical(wake: Wake) -> str:
    if str(UUID(wake.tenant_id)) != wake.tenant_id or str(UUID(wake.job_id)) != wake.job_id:
        raise ValueError("Invalid wake identity")
    return f"{wake.tenant_id}.{wake.job_id}.wake"


def report_wake(code):
    _LOG.warning("%s", json.dumps({"event": "wake", "result": "error", "code": code}, separators=(",", ":")))


class LocalWakeSpool:
    """External event delivery or operator invocation drains this spool; it never starts a polling loop."""

    def __init__(self, root: Path):
        private_directory(root)
        self.root = root

    def publish(self, wake: Wake) -> None:
        private_directory(self.root)
        name = _canonical(wake)
        path = self.root / name
        try:
            write_exclusive(path, name.encode("ascii"))
        except FileExistsError:
            if self._content(path) != name.encode("ascii"):
                self._repair(path)
        sync_directory(self.root)

    @staticmethod
    def _content(path):
        try:
            return read_private(path, 78)
        except DomainError as error:
            if error.code == "SNAPSHOT_TOO_LARGE":
                return None
            raise  # unsafe links or permissions are a storage problem, not one bad message

    def _repair(self, path):
        """Record the damage, then replace the content. The name identifies the job and the database decides on it."""
        content = self._content(path)
        record = {"code": "WAKE_CORRUPT", "sha256": None if content is None else sha256(content).hexdigest()}
        with contextlib.suppress(FileExistsError):
            write_exclusive(path.with_suffix(".corrupt"), json.dumps(record).encode("ascii"))
        replacement = path.with_suffix(f".{uuid4()}.tmp")
        write_exclusive(replacement, path.name.encode("ascii"))
        try:
            os.replace(replacement, path)
        finally:
            replacement.unlink(missing_ok=True)
        sync_directory(self.root)
        report_wake("WAKE_CORRUPT")

    def deliveries(self) -> list[Wake]:
        private_directory(self.root)
        queued = []
        for inspected, path in enumerate(self.root.iterdir()):
            if inspected == MAX_DIRECTORY_ENTRIES:
                raise DomainError("WAKE_STORAGE_CAPACITY", 503)
            match = _NAME.fullmatch(path.name)
            if match is None:
                continue
            wake = Wake(*match.groups())
            try:
                name = _canonical(wake)
            except ValueError:
                report_wake("WAKE_CORRUPT")
                continue  # no job can have this identity
            try:
                if self._content(path) != name.encode("ascii"):
                    self._repair(path)
            except FileNotFoundError:
                continue  # another worker may have acknowledged the same message
            queued.append(wake)
        return sorted(queued, key=lambda wake: (wake.tenant_id, wake.job_id))

    def acknowledge(self, result: JobState) -> None:
        if not result.acknowledge:
            raise ValueError("Outstanding work must be redelivered")
        private_directory(self.root)
        (self.root / _canonical(result.wake)).unlink(missing_ok=True)
        sync_directory(self.root)

    def deliver(self, jobs: JobService, wake: Wake, scan, *, scoped_scan=None) -> JobState | None:
        result = execute_wake(jobs, wake, scan, scoped_scan=scoped_scan)
        if result is not None and result.acknowledge:
            self.acknowledge(result)
        return result


@contextlib.contextmanager
def _renewed(jobs, lease):
    """Extend the lease while one scan runs. The job service caps the total, and only a live fence can commit."""
    done = Event()

    def renew():
        while not done.wait(RENEW_SECONDS):
            try:
                jobs.renew(lease)
            except DomainError:
                return  # lost, cancelled or at the cap
            except Exception:
                jobs.metrics.record("worker_retry", "error")  # try again while the current lease still runs

    thread = Thread(target=renew, name="lease-renewal", daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join(5)


def execute_wake(jobs: JobService, wake: Wake, scan=None, *, scoped_scan=None) -> JobState | None:
    """Delivery transports may acknowledge only after this returns a committed terminal state."""
    from time import monotonic

    started = monotonic()
    lease = jobs.claim(wake)
    if not isinstance(lease, Lease):
        if lease.acknowledge:
            jobs.reap_snapshot(wake)
        return lease
    if lease.queue_wait_ms is not None:
        jobs.metrics.record("queue_wait", "ok", duration_ms=lease.queue_wait_ms)
    try:
        with _renewed(jobs, lease):
            try:
                data = jobs.read(lease)
            except Exception:
                jobs.metrics.record("snapshot", "error")
                raise
            scan_started = monotonic()
            result = scoped_scan(lease, data) if scoped_scan is not None else ScanResult(scan(data))
        if result.decision not in ("ALLOW", "BLOCK", "INDETERMINATE"):
            raise ValueError("Invalid scan outcome")
        jobs.finish(lease, result.decision, matched_asset=result.matched_asset, legacy_version=result.legacy_version,
                    view_id=result.view_id, inspected_profile=result.inspected_profile, view_lineage=result.view_lineage,
                    uninspected_images=result.uninspected_images)
        jobs.metrics.record("scan", result.decision.lower(), scan_started)
    except Exception:
        jobs.metrics.record("worker_retry", "retry", started)
        with contextlib.suppress(DomainError):
            jobs.finish(lease, None)
        return None
    terminal = jobs.claim(wake)
    if isinstance(terminal, JobState) and terminal.acknowledge:
        jobs.reap_snapshot(wake)
        jobs.metrics.record("processing", "ok", started)
        return terminal
    return None
