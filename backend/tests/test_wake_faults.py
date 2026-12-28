"""One bad wake or a short outage must not stop the worker, and a job must never be lost with its wake."""
from datetime import timedelta
from threading import Event
from uuid import uuid4

import pytest

from app import job_wake_spool
from app.enterprise_jobs import JobService, Lease, ScanJob, ScanResult
from app.errors import DomainError
from app.job_wake_spool import LocalWakeSpool, execute_wake
from app.private_files import write_exclusive
from app.stream_wake import StreamWake

from .test_enterprise_jobs import services  # noqa: F401


class Pipe:
    def __init__(self, server):
        self.server, self.steps = server, []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def __getattr__(self, name):
        return lambda *args, **kwargs: self.steps.append((name, args, kwargs))

    def execute(self):
        if self.server.denied and any(name == "xadd" for name, _, _ in self.steps):
            raise PermissionError("Synthetic refusal")
        return [getattr(self.server, "do_" + name)(*args, **kwargs) for name, args, kwargs in self.steps]


class Server:
    """The few stream commands the worker uses. Unacknowledged entries are redelivered at once."""

    def __init__(self):
        self.entries, self.sent, self.kept, self.count = {}, set(), [], 0
        self.faults, self.denied, self.reads = [], False, 0

    def pipeline(self, transaction):
        return Pipe(self)

    def add(self, fields):
        self.count += 1
        self.entries[f"{self.count}-0"] = fields
        return f"{self.count}-0"

    def do_eval(self, _script, _keys, _stream, _limit, job):
        return self.add({"version": "1", "job": job})

    def do_execute_command(self, *_):
        return 1, 1

    def do_xadd(self, stream, fields, **_):
        self.kept.append((stream, fields))

    def do_xack(self, _stream, _group, message):
        self.sent.discard(message)

    def do_xdel(self, _stream, message):
        self.entries.pop(message, None)

    def xautoclaim(self, *_, **__):
        self.reads += 1
        if self.faults:
            fault = self.faults.pop(0)
            if fault is not None:
                raise fault
        return "0-0", [(key, self.entries[key]) for key in sorted(self.sent)], []

    def xreadgroup(self, *_, **__):
        new = [(key, value) for key, value in self.entries.items() if key not in self.sent]
        self.sent.update(key for key, _ in new)
        return [("stream", new)] if new else []


@pytest.fixture
def distributed(services):
    original, _, time, (tenant, _), (user, _) = services
    server = Server()
    stream = StreamWake(server, tenant, "worker", 1)
    jobs = JobService(original.database, original.snapshots, stream, sqlite_test_clock=lambda: time[0])
    return jobs, server, stream, tenant, user


def allow(_lease, _data):
    return ScanResult("ALLOW")


BROKEN = [{"version": "1", "job": "not-a-job"}, {"version": "2", "job": str(uuid4())}, {}, {"version": "1", "job": "\\xff\\xfe"},
          {"version": "1", "job": str(uuid4()).upper()}]


@pytest.mark.parametrize("fields", BROKEN)
def test_a_corrupt_wake_is_set_aside_and_no_job_is_lost(distributed, fields, caplog):
    jobs, server, stream, tenant, user = distributed
    damaged = jobs.admit(tenant, user, uuid4(), b"Its wake is damaged").wake
    server.entries["1-0"] = fields
    healthy = jobs.admit(tenant, user, uuid4(), b"Next in the queue").wake
    stream.run(jobs, allow, once=True, sleep=pytest.fail)
    assert [jobs.status(wake, user).decision for wake in (damaged, healthy)] == ["ALLOW", "ALLOW"]
    assert not server.entries and not server.sent
    (name, record), = server.kept
    assert name == stream.stream + ":quarantine" and record["code"] == "WAKE_CORRUPT" and record["message"] == "1-0"
    assert set(record) == {"code", "message", "sha256"}


def test_quarantine_that_is_refused_leaves_the_message_and_serves_the_rest(distributed):
    jobs, server, stream, tenant, user = distributed
    server.denied = True
    server.add({"job": "damaged"})
    wake = jobs.admit(tenant, user, uuid4(), b"Next in the queue").wake
    stream.run(jobs, allow, once=True, sleep=pytest.fail)
    assert jobs.status(wake, user).decision == "ALLOW" and list(server.entries) == ["1-0"]


def test_short_faults_are_retried_and_a_long_outage_stops_with_a_safe_code(distributed):
    jobs, server, stream, tenant, user = distributed
    wake = jobs.admit(tenant, user, uuid4(), b"Waits for the connection").wake
    waits = []
    server.faults = [ConnectionError("Synthetic secret host"), TimeoutError()]
    stream.run(jobs, allow, once=True, sleep=waits.append)
    assert jobs.status(wake, user).decision == "ALLOW" and waits == sorted(waits) and len(waits) == 2
    waits.clear()
    server.faults, server.reads = [ConnectionError("Synthetic secret host")] * 50, 0
    with pytest.raises(DomainError, match="DURABLE_WAKE_UNAVAILABLE") as raised:
        stream.run(jobs, allow, sleep=waits.append)
    assert "secret" not in str(raised.value) and server.reads == len(waits) + 1 <= 10 and sum(waits) <= 60
    server.faults = [ValueError("Not a connection fault")]
    with pytest.raises(ValueError):
        stream.run(jobs, allow, sleep=pytest.fail)


def test_a_success_resets_the_retry_limit(distributed):
    jobs, server, stream, _, _ = distributed
    server.faults = [ConnectionError(), ConnectionError(), None] * 8 + [KeyboardInterrupt()]
    with pytest.raises(KeyboardInterrupt):
        stream.run(jobs, allow, sleep=lambda _: None)


@pytest.mark.parametrize("content", [b"damaged", b"", b"x" * 500])
def test_a_corrupt_local_wake_is_set_aside_and_its_job_still_runs(services, tmp_path, content):
    original, _, time, (tenant, _), (user, _) = services
    spool = LocalWakeSpool(tmp_path / "spool")
    jobs = JobService(original.database, original.snapshots, spool, sqlite_test_clock=lambda: time[0])
    wakes = [jobs.admit(tenant, user, uuid4(), b"Local work").wake for _ in range(2)]
    path = spool.root / f"{tenant}.{wakes[0].job_id}.wake"
    path.write_bytes(content)
    (spool.root / f"{'-' * 36}.{'-' * 36}.wake").write_bytes(b"No identity")
    found = spool.deliveries()
    assert sorted(wake.job_id for wake in found) == sorted(wake.job_id for wake in wakes)
    for wake in found:
        assert spool.deliver(jobs, wake, None, scoped_scan=allow).decision == "ALLOW"
    record, = spool.root.glob("*.corrupt")
    assert b"WAKE_CORRUPT" in record.read_bytes() and not path.exists()
    write_exclusive(path, content)  # a new file has to be private, or it is refused on Linux
    spool.publish(wakes[0])
    assert path.read_bytes() == path.name.encode()


def lease_until(jobs, wake):
    with jobs.database.transaction() as s:
        return s.get(ScanJob, (wake.tenant_id, wake.job_id)).lease_until


def test_a_long_scan_keeps_its_lease(services, monkeypatch):
    jobs, _, time, (tenant, _), (user, _) = services
    monkeypatch.setattr(job_wake_spool, "RENEW_SECONDS", 0.02)
    wake = jobs.admit(tenant, user, uuid4(), b"Slow document").wake
    renewed, renew = Event(), jobs.renew

    def tracked(lease):
        renew(lease)
        renewed.set()

    monkeypatch.setattr(jobs, "renew", tracked)

    def slow(_lease, _data):
        for _ in range(3):
            time[0] += timedelta(seconds=30)
            renewed.clear()
            assert renewed.wait(10) and renewed.wait(10)
            assert jobs.claim(wake).state == "LEASED"
        return ScanResult("ALLOW")

    assert execute_wake(jobs, wake, scoped_scan=slow).decision == "ALLOW"


def test_renewal_has_a_hard_cap_and_a_stale_worker_never_commits(services):
    jobs, _, time, (tenant, _), (user, _) = services
    wake = jobs.admit(tenant, user, uuid4(), b"Never finishes").wake
    started, first = time[0], jobs.claim(wake)
    for _ in range(100):
        time[0] += timedelta(seconds=20)
        try:
            jobs.renew(first)
        except DomainError as error:
            assert error.code == "JOB_LEASE_LOST"
            break
    assert time[0] - started <= timedelta(seconds=200)
    for attempt in (lambda: jobs.finish(first, "ALLOW"), lambda: jobs.renew(first)):
        with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
            attempt()
    second = jobs.claim(wake)
    assert isinstance(second, Lease) and second.fence > first.fence
    with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
        jobs.renew(first)
    jobs.finish(second, "BLOCK")
    with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
        jobs.finish(first, "ALLOW")


def test_a_failed_renewal_never_extends_or_commits(services, monkeypatch):
    jobs, _, time, (tenant, _), (user, _) = services
    monkeypatch.setattr(job_wake_spool, "RENEW_SECONDS", 0.02)
    wake = jobs.admit(tenant, user, uuid4(), b"Cancelled during the scan").wake

    def slow(_lease, _data):
        jobs.cancel(wake, user)
        Event().wait(0.1)
        return ScanResult("ALLOW")

    assert execute_wake(jobs, wake, scoped_scan=slow) is None
    assert jobs.status(wake, user).state == "CANCELLED" and lease_until(jobs, wake) is None


@pytest.mark.parametrize("error, printed", [(DomainError("DURABLE_WAKE_UNAVAILABLE", 503), " DURABLE_WAKE_UNAVAILABLE"),
                                            (OSError("Synthetic private path"), "")])
def test_the_command_prints_only_fixed_codes(monkeypatch, capsys, error, printed):
    from app import enterprise_runtime

    monkeypatch.setattr("sys.argv", ["enterprise", "worker-stream", "--config", "synthetic.json"])
    monkeypatch.setattr(enterprise_runtime, "_private", lambda *_: b"{}")
    monkeypatch.setattr(enterprise_runtime, "run", lambda *_: (_ for _ in ()).throw(error))
    assert enterprise_runtime.main() == 2
    assert capsys.readouterr().err == "ENTERPRISE_START_OR_OPERATION_FAILED" + printed + "\n"
