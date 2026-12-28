from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from app.db import now
from app.enterprise_jobs import JobService, Lease, Membership, Organization, Wake
from app.enterprise_limits import SharedRateLimiter
from app.errors import DomainError
from app.job_wake_spool import LocalWakeSpool
from app.snapshots import SnapshotStore


class Publisher:
    def __init__(self):
        self.messages = []
        self.failed = False

    def publish(self, wake):
        if self.failed:
            raise TimeoutError
        self.messages.append(wake)


@pytest.fixture
def services(system, tmp_path):
    _, db, actors, _ = system
    if db.engine.dialect.name != "sqlite":
        pytest.skip("Deterministic lease clock is available only on SQLite")
    alice, bob = actors["admin"].id, actors["employee"].id
    tenants = (str(uuid4()), str(uuid4()))
    with db.transaction() as s:
        s.add_all([Organization(id=tenant, name="Synthetic organization") for tenant in tenants])
        s.flush()
        s.add_all([Membership(tenant_id=tenant, user_id=user, role="OPERATOR") for tenant, user in zip(tenants, (alice, bob))])
    publisher = Publisher()
    time = [now()]
    jobs = JobService(db, SnapshotStore(tmp_path / "job-snapshots"), publisher, sqlite_test_clock=lambda: time[0])
    return jobs, publisher, time, tenants, (alice, bob)


def test_idempotent_admission_scoped_access_and_publish_failure(services):
    jobs, publisher, _, (tenant, other), (user, outsider) = services
    key, data = uuid4(), b"Synthetic job content"
    state = jobs.admit(tenant, user, key, data)
    assert jobs.admit(tenant, user, key, data) == state and publisher.messages == [state.wake]
    with pytest.raises(DomainError, match="IDEMPOTENCY_CONFLICT"):
        jobs.admit(tenant, user, key, b"Changed")
    with pytest.raises(DomainError, match="TENANT_ACCESS_DENIED"):
        jobs.status(state.wake, outsider)
    with pytest.raises(DomainError, match="NOT_FOUND"):
        jobs.status(Wake(other, state.wake.job_id), outsider)
    publisher.failed = True
    with pytest.raises(DomainError, match="JOB_ADMISSION_UNAVAILABLE"):
        jobs.admit(tenant, user, uuid4(), data)
    assert len(jobs.snapshots.candidates()) == 1


def test_crash_redelivery_fences_old_worker_and_honors_cancel(services):
    jobs, publisher, time, (tenant, _), (user, _) = services
    wake = jobs.admit(tenant, user, uuid4(), b"Synthetic job").wake
    first = jobs.claim(wake)
    assert isinstance(first, Lease) and jobs.read(first) == b"Synthetic job"
    assert not jobs.claim(wake).acknowledge
    time[0] += timedelta(seconds=46)
    with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
        jobs.finish(first, "ALLOW")
    replacement = jobs.claim(wake)
    assert isinstance(replacement, Lease) and replacement.fence > first.fence
    with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
        jobs.renew(first)
    jobs.finish(replacement, "BLOCK")
    result = jobs.claim(wake)
    assert result.acknowledge and result.decision == "BLOCK"
    with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
        jobs.finish(replacement, "ALLOW")

    cancelled = jobs.admit(tenant, user, uuid4(), b"Other").wake
    worker = jobs.claim(cancelled)
    assert jobs.cancel(cancelled, user).state == "CANCELLED"
    assert jobs.claim(cancelled).acknowledge
    with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
        jobs.finish(worker, "ALLOW")
    assert len(publisher.messages) == 2


def test_retry_budget_and_orphan_wake(services):
    jobs, _, _, (tenant, _), (user, _) = services
    wake = jobs.admit(tenant, user, uuid4(), b"Always fails").wake
    for _ in range(3):
        jobs.finish(jobs.claim(wake), None)
    assert jobs.claim(wake).state == "FAILED"
    assert jobs.claim(Wake(tenant, str(uuid4()))).acknowledge


def test_durable_wake_reopens_and_acknowledges_only_completed_work(services, tmp_path):
    original, _, time, (tenant, _), (user, _) = services
    path = tmp_path / "wake-spool"
    spool = LocalWakeSpool(path)
    jobs = JobService(original.database, original.snapshots, spool, sqlite_test_clock=lambda: time[0])
    wake = jobs.admit(tenant, user, uuid4(), b"Synthetic durable work").wake
    reopened = LocalWakeSpool(path)
    assert reopened.deliveries() == [wake]

    def failed(_data):
        raise OSError

    assert reopened.deliver(jobs, wake, failed) is None and reopened.deliveries() == [wake]
    result = reopened.deliver(jobs, wake, lambda _: "BLOCK")
    assert result is not None and result.decision == "BLOCK" and reopened.deliveries() == []
    assert jobs.snapshots.candidates() == []


def test_shared_nat_accounts_pass_but_one_account_cannot_exhaust_quota(system):
    _, db, _, _ = system
    if db.engine.dialect.name != "sqlite":
        pytest.skip("Use the PostgreSQL concurrency qualification separately")
    clock = [120.0]
    limits = SharedRateLimiter(db, b"Synthetic rate partition test key" * 2, sqlite_test_clock=lambda: clock[0])
    for index in range(30):
        limits.admit(account=f"student-{index}", tenant="lab", device=f"device-{index}", peer="192.0.2.40")
    for _ in range(4):
        limits.admit(account="student-0", tenant="lab", device="device-0", peer="192.0.2.40")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        limits.admit(account="STUDENT-0", tenant="lab", device="new-device", peer="192.0.2.41")
    limits.admit(account="new-student", tenant="lab", device=None, peer="192.0.2.40")
    clock[0] += 60
    limits.admit(account="student-0", tenant="lab", device="device-0", peer="192.0.2.40")


def test_postgres_provisioning_is_idempotent_and_preserves_existing_roles(system, monkeypatch):
    settings, db, actors, _ = system
    if db.engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL provisioning gate")
    from app import enterprise_runtime

    monkeypatch.setattr(enterprise_runtime, "_text", lambda _: settings.database_url)
    tenant = str(uuid4())
    member = dict(user_id=actors["admin"].id, role="TENANT_ADMIN", subject="synthetic-admin")
    config = dict(local_qualification=True, database_url_file="synthetic-path", tenant_id=tenant,
                  name="Synthetic tenant", issuer="https://issuer.example.test", members=[member])
    enterprise_runtime.run("provision-tenant", config)
    enterprise_runtime.run("provision-tenant", config)
    second = dict(user_id=actors["analyst"].id, role="TENANT_ADMIN", subject="synthetic-analyst")
    with pytest.raises(ValueError, match="existing membership"):
        enterprise_runtime.run("provision-tenant", config | {"members": [second, member | {"role": "ANALYST"}]})
    with db.transaction() as s:
        assert s.get(Membership, (tenant, member["user_id"])).role == "TENANT_ADMIN"
        assert s.get(Membership, (tenant, second["user_id"])) is None


def test_postgres_runtime_role_cannot_read_other_tenants(system):
    _, db, actors, _ = system
    if db.engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL row-level security gate")
    role = f"rs_runtime_{uuid4().hex}"
    tenants = [str(uuid4()), str(uuid4())]
    with db.engine.connect() as connection:
        transaction = connection.begin()
        try:
            schema = db.engine.dialect.identifier_preparer.quote(connection.scalar(text("SELECT current_schema()")))
            connection.execute(text(f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOBYPASSRLS"))
            connection.execute(text(f"GRANT USAGE ON SCHEMA {schema} TO {role}"))
            connection.execute(text(f"GRANT SELECT ON enterprise_organizations, enterprise_memberships, enterprise_member_directory TO {role}"))
            for tenant in tenants:
                connection.execute(text("INSERT INTO enterprise_organizations (id, name) VALUES (:tenant, 'Synthetic')"),
                                   {"tenant": tenant})
                connection.execute(text("INSERT INTO enterprise_memberships (tenant_id, user_id, role) VALUES (:tenant, :user, 'OPERATOR')"),
                                   {"tenant": tenant, "user": actors["admin"].id})
            connection.execute(text(f"SET LOCAL ROLE {role}"))
            assert connection.execute(text("SELECT tenant_id FROM enterprise_member_directory")).scalars().all() == []
            connection.execute(text("SELECT set_config('rootsentinel.tenant_id', :tenant, true)"), {"tenant": tenants[0]})
            assert connection.execute(text("SELECT id FROM enterprise_organizations")).scalars().all() == [tenants[0]]
            assert connection.execute(text("SELECT tenant_id FROM enterprise_memberships")).scalars().all() == [tenants[0]]
            assert connection.execute(text("SELECT tenant_id FROM enterprise_member_directory")).scalars().all() == [tenants[0]]
            with pytest.raises(ProgrammingError), connection.begin_nested():
                connection.execute(text("SELECT id, username FROM users"))
        finally:
            transaction.rollback()


def test_postgres_job_fencing_and_atomic_limits_with_non_bypass_role(system, tmp_path):
    _, db, actors, _ = system
    if db.engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL worker and admission qualification")
    role = f"rs_jobs_{uuid4().hex}"
    tenant, user = str(uuid4()), actors["employee"].id
    tables = ("enterprise_organizations, enterprise_memberships, enterprise_scan_jobs, enterprise_job_findings, "
              "enterprise_rate_buckets, enterprise_member_directory, enterprise_transfers, enterprise_release_attempts")

    class Runtime:
        engine = db.engine

        @contextmanager
        def transaction(self):
            with db.transaction() as s:
                s.execute(text(f"SET LOCAL ROLE {role}"))
                yield s

    with db.transaction() as s:
        schema = db.engine.dialect.identifier_preparer.quote(s.scalar(text("SELECT current_schema()")))
        s.execute(text(f"CREATE ROLE {role} NOLOGIN NOSUPERUSER NOBYPASSRLS"))
        s.execute(text(f"GRANT USAGE ON SCHEMA {schema} TO {role}"))
        s.execute(text(f"GRANT SELECT ON {tables} TO {role}"))
        s.execute(text(f"GRANT UPDATE (name) ON enterprise_organizations TO {role}"))
        s.execute(text(f"GRANT INSERT, UPDATE ON enterprise_scan_jobs TO {role}"))
        s.execute(text(f"GRANT INSERT, UPDATE, DELETE ON enterprise_rate_buckets TO {role}"))
        s.add(Organization(id=tenant, name="Synthetic runtime test"))
        s.flush()
        s.add(Membership(tenant_id=tenant, user_id=user, role="OPERATOR"))

    try:
        runtime = Runtime()
        store, publisher = SnapshotStore(tmp_path / "pg-jobs"), Publisher()
        first, second = JobService(runtime, store, publisher), JobService(runtime, store, publisher)
        wake = first.admit(tenant, user, uuid4(), b"Synthetic PG work").wake
        stale = first.claim(wake)
        assert isinstance(stale, Lease)
        with db.transaction() as s:
            s.execute(text("UPDATE enterprise_scan_jobs SET lease_until=clock_timestamp() - INTERVAL '1 second' "
                           "WHERE tenant_id=:tenant AND id=:job"), {"tenant": tenant, "job": wake.job_id})
        winner = second.claim(wake)
        assert isinstance(winner, Lease) and winner.fence > stale.fence
        with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
            first.finish(stale, "ALLOW")
        second.finish(winner, "BLOCK")
        assert first.status(wake, user).decision == "BLOCK"

        limiter = SharedRateLimiter(runtime, b"Synthetic PostgreSQL rate key" * 2)
        with runtime.transaction() as s:
            minute = limiter._window(s)
        limiter._window = lambda s: minute  # counts start again each minute, so all attempts happen in one

        def attempt(device):
            try:
                limiter.admit(account="same-account", tenant=tenant, device=str(device), peer="192.0.2.50")
            except DomainError as error:
                assert error.code == "ENTERPRISE_RATE_LIMIT"
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            assert sum(pool.map(attempt, range(12))) == 5
    finally:
        with db.transaction() as s:
            s.execute(text(f"REVOKE ALL PRIVILEGES ON {tables} FROM {role}"))
            s.execute(text(f"REVOKE USAGE ON SCHEMA {schema} FROM {role}"))
            s.execute(text(f"DROP ROLE {role}"))
