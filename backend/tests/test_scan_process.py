"""A stuck or broken scan must not stop the worker, and only a complete answer in time may be committed."""
import sys
from time import monotonic
from uuid import uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import enterprise_runtime
from app.db import Database
from app.enterprise_jobs import JobFinding, Organization, ScanJob, TenantAsset
from app.job_wake_spool import execute_wake
from app.private_files import write_exclusive
from app.scan_process import SCAN_SECONDS, ScanProcess

from .test_enterprise_jobs import services  # noqa: F401


@pytest.fixture
def process(services, tmp_path):
    jobs = services[0]
    path = tmp_path / "database-url"
    write_exclusive(path, jobs.database.engine.url.render_as_string(hide_password=False).encode())

    def build(mode, seconds=30):
        return ScanProcess({"database_url_file": str(path)}, jobs.metrics, seconds=seconds,
                           command=(sys.executable, "-B", "-m", "tests.scan_child", mode))

    return build


def row(jobs, wake):
    with jobs.database.transaction() as s:
        return s.get(ScanJob, (wake.tenant_id, wake.job_id)), s.scalars(select(JobFinding)).all()


@pytest.mark.parametrize("mode", ["hang", "deaf", "answer-then-hang"])
def test_a_stuck_scan_is_killed_counted_and_the_worker_goes_on(services, process, mode):
    jobs, _, _, (tenant, _), (user, _) = services
    stuck = jobs.admit(tenant, user, uuid4(), b"Never finishes" * 100_000).wake
    started = monotonic()
    assert execute_wake(jobs, stuck, scoped_scan=process(mode, seconds=1)) is None
    assert monotonic() - started < 15
    job, findings = row(jobs, stuck)
    assert (job.state, job.attempts, job.decision, findings) == ("PENDING", 1, None, [])
    healthy = jobs.admit(tenant, user, uuid4(), b"Next in the queue").wake
    assert execute_wake(jobs, healthy, scoped_scan=process("real")).state == "SUCCEEDED"
    for _ in range(2):
        execute_wake(jobs, stuck, scoped_scan=process(mode, seconds=1))
    execute_wake(jobs, stuck, scoped_scan=process(mode, seconds=1))
    job, findings = row(jobs, stuck)
    assert (job.state, job.attempts, job.decision, findings) == ("FAILED", 3, None, [])
    counted = {item["operation"]: item["count"] for item in jobs.metrics.snapshot()["measurements"]}
    assert counted["scan_timeout"] == 3


@pytest.mark.parametrize("mode", ["crash", "partial", "silent", "extra"])
def test_only_a_complete_answer_is_committed(services, process, mode):
    jobs, _, _, (tenant, _), (user, _) = services
    wake = jobs.admit(tenant, user, uuid4(), b"Synthetic").wake
    assert execute_wake(jobs, wake, scoped_scan=process(mode)) is None
    job, findings = row(jobs, wake)
    assert (job.state, job.attempts, job.decision, findings) == ("PENDING", 1, None, [])


def test_the_real_process_gives_the_same_verdicts(services, process):
    from hashlib import sha256

    jobs, _, _, (tenant, other), (user, _) = services
    secret = b"Synthetic protected content"
    with jobs.database.transaction() as s:
        for owner in (tenant, other):
            s.add(TenantAsset(tenant_id=owner, id=str(uuid4()), label="Synthetic", sha256=sha256(secret).hexdigest(),
                              merkle_root="a" * 64, size=len(secret), retired=False))
    verdicts = [execute_wake(jobs, jobs.admit(tenant, user, uuid4(), data).wake, scoped_scan=process("real"))
                for data in (secret, b"Something else")]
    assert [item.decision for item in verdicts] == ["BLOCK", "ALLOW"]
    with jobs.database.transaction() as s:
        asset = s.get(TenantAsset, (tenant, verdicts[0].matched_asset))
        assert asset is not None and asset.tenant_id == tenant


def test_the_scan_database_session_cannot_write(system):
    url = system[1].engine.url.render_as_string(hide_password=False)
    database = Database(url, read_only_seconds=2)
    try:
        with pytest.raises(DBAPIError):
            with database.transaction() as s:
                s.add(Organization(id=str(uuid4()), name="Synthetic"))
        with database.transaction() as s:
            assert s.scalar(select(Organization.id)) is None
        if database.engine.dialect.name == "postgresql":
            with pytest.raises(DBAPIError):
                with database.transaction() as s:
                    s.execute(text("SELECT pg_sleep(5)"))
    finally:
        database.engine.dispose()


def test_the_worker_mode_scans_in_a_process_and_refuses_a_bad_configuration(monkeypatch):
    seen = []

    class Spool:
        def deliveries(self):
            return ["wake"]

        def deliver(self, _jobs, _wake, _scan, *, scoped_scan):
            seen.append(scoped_scan)

    class Fake:
        metrics = engine = None

        def dispose(self):
            pass

    fake = Fake()
    fake.engine = fake
    config = {"local_qualification": True, "tenant_id": str(uuid4()), "database_url_file": "unused"}
    monkeypatch.setattr(enterprise_runtime, "_services", lambda _config: (fake, fake, Spool(), None))
    enterprise_runtime.run("worker-once", config)
    assert isinstance(seen[0], ScanProcess) and seen[0].seconds == SCAN_SECONDS
    with pytest.raises(ValueError):
        enterprise_runtime.run("worker-once", config | {"cdc_backend": "native"})
