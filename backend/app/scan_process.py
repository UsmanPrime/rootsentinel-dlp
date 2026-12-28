"""One tenant scan in its own process with a hard deadline.

The child gets the content on its standard input, reads the registry through a read-only database session and returns a
result. It never holds a lease and has no way to commit. The worker that started it commits under its own fence, and
only when a complete result arrived in time. A scan that is stuck, crashes or answers with anything else is an error,
so the job is tried again and its attempt counts.
"""

from dataclasses import asdict
from datetime import datetime
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
from threading import Event, Timer

from .enterprise_jobs import JobService, Lease, ScanResult, Wake
from .errors import DomainError
from .private_files import read_private
from .snapshots import SnapshotRef


SCAN_SECONDS = 60  # above every inspection limit and below the 180 s that one attempt can hold its lease
RESULT_LIMIT = 256 * 1024
_CONFIG = ("database_url_file", "document_parser", "cdc_backend", "qualified_native_cdc")


def private_text(path, limit=8192):
    return read_private(Path(path), limit).decode("utf-8").strip()


def document_extractor(config):
    parser = config.get("document_parser")
    if parser is None:
        return None
    from .document_transport import RemoteDocumentExtractor

    if parser.get("isolation_qualified_image") != parser["image"]:
        raise ValueError("An OCI image approved by isolation qualification is required")
    return RemoteDocumentExtractor(parser["origin"], parser["image"], private_text(parser["credential_file"]),
                                   tls=ssl.create_default_context(cafile=parser.get("trust_ca_file")))


def cdc_backend(config):
    from .crypto.cdc_native import validate_backend

    backend = config.get("cdc_backend", "python")
    if backend == "native" and config.get("qualified_native_cdc") is not True:
        raise ValueError("Complete native CDC qualification before activation")
    return validate_backend(backend)


class ScanProcess:
    """The scoped scan of a worker. Configuration holds file paths, so no credential crosses the pipe."""

    def __init__(self, config, metrics, *, seconds=SCAN_SECONDS, command=None):
        document_extractor(config), cdc_backend(config)  # refuse a bad configuration before the first job
        self.config = {key: config[key] for key in _CONFIG if key in config}
        self.metrics, self.seconds = metrics, seconds
        self.command = command or (sys.executable, "-B", "-m", "app.scan_process")

    def __call__(self, lease: Lease, data: bytes) -> ScanResult:
        header = dict(config=self.config, seconds=self.seconds, tenant=lease.wake.tenant_id, job=lease.wake.job_id,
                      fence=lease.fence, deadline=lease.deadline.isoformat(), snapshot=asdict(lease.snapshot))
        process = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   cwd=Path(__file__).resolve().parents[1], close_fds=True)
        expired = Event()

        def stop():
            expired.set()
            process.kill()

        # communicate(timeout=...) does not bound the write on Windows. A dead child ends both the write and the read.
        deadline = Timer(self.seconds, stop)
        deadline.daemon = True
        deadline.start()
        try:
            output, _ = process.communicate(json.dumps(header).encode("ascii") + b"\n" + data)
        finally:
            deadline.cancel()
            if process.poll() is None:
                process.kill()
            process.wait()
        if expired.is_set():
            self.metrics.record("scan_timeout", "error")
            raise DomainError("SCAN_DEADLINE", 503)
        try:
            if process.returncode or len(output) > RESULT_LIMIT:
                raise ValueError("Scan process failed")
            reply = json.loads(output)
            result = ScanResult(**reply["result"])
            counts = [(row["operation"], row["result"], int(row["count"])) for row in reply["metrics"]]
        except (ValueError, KeyError, TypeError):
            raise DomainError("SCAN_PROCESS_FAILED", 503) from None
        for name, outcome, count in counts:
            for _ in range(min(count, 100)):
                self.metrics.record(name, outcome)
        return result


def main(*, sqlite_test_clock=None):
    from .db import Database
    from .tenant_registry import TenantRegistry

    header = json.loads(sys.stdin.buffer.readline(64 * 1024))
    # If the worker dies, nothing else would end a stuck child.
    guard = Timer(header["seconds"] + 5, os._exit, (3,))
    guard.daemon = True
    guard.start()
    data = sys.stdin.buffer.read()
    lease = Lease(Wake(header["tenant"], header["job"]), header["fence"], SnapshotRef(**header["snapshot"]),
                  datetime.fromisoformat(header["deadline"]))
    lease.snapshot.verify(data)
    database = Database(private_text(header["config"]["database_url_file"]), read_only_seconds=header["seconds"])
    jobs = JobService(database, None, None, sqlite_test_clock=sqlite_test_clock)
    registry = TenantRegistry(jobs, document_extractor(header["config"]), cdc_backend(header["config"]))
    reply = dict(result=asdict(registry.scan(lease, data)), metrics=jobs.metrics.snapshot()["measurements"])
    sys.stdout.buffer.write(json.dumps(reply).encode("ascii"))
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception:
        raise SystemExit(2) from None
