"""Expired transfers give their slots back at the next admission. Nothing runs on a timer."""
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import event, func, select, update

from app.db import now
from app.enterprise_jobs import ScanJob
from app.errors import DomainError
from app.tenant_release import REAP_BATCH, TenantTransfer

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, delivery  # noqa: F401


@pytest.fixture
def full(delivery):
    """The tenant with all 20 slots in use by transfers that were scanned and never released."""
    owner, _, _, _, fault, jobs = delivery
    tenant = fault.service.tenant
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
    first = upload(owner, "/transfers", CONTENT, str(uuid4()))
    assert first.status_code == 202
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        job = s.get(ScanJob, (tenant, first.json()["id"]))
        item = s.get(TenantTransfer, (tenant, job.id))
        copied = {c.name: getattr(job, c.name) for c in ScanJob.__table__.columns}
        bound = {c.name: getattr(item, c.name) for c in TenantTransfer.__table__.columns}
        job.state, job.decision = "SUCCEEDED", "ALLOW"
        for _ in range(19):
            identity = dict(id=str(uuid4()), snapshot_id=str(uuid4()), submission_key=str(uuid4()))
            s.add(ScanJob(**copied | identity | dict(state="SUCCEEDED", decision="ALLOW")))
            s.flush()
            s.add(TenantTransfer(**bound | dict(job_id=identity["id"])))
    return owner, jobs, tenant


def expire(db, tenant, count):
    """Written by the owner. The service role may not change an expiry time."""
    with db.transaction() as s:
        chosen = s.scalars(select(TenantTransfer.job_id).where(TenantTransfer.tenant_id == tenant).limit(count)).all()
        s.execute(update(TenantTransfer).where(TenantTransfer.job_id.in_(chosen)).values(expires_at=now() - timedelta(minutes=1)))


def held(jobs, tenant):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        return s.scalar(select(func.count()).select_from(TenantTransfer).where(TenantTransfer.purged.is_(False)))


def send(owner, key=None):
    return upload(owner, "/transfers", CONTENT, key or str(uuid4()))


def test_admission_frees_a_bounded_batch_of_expired_slots(system, full):
    owner, jobs, tenant = full
    refused = send(owner)
    assert refused.status_code == 429 and refused.json()["error"]["code"] == "TENANT_TRANSFER_CAPACITY"
    assert held(jobs, tenant) == 20
    expire(system[1], tenant, 20)
    assert send(owner).status_code == 202
    assert held(jobs, tenant) == 20 - REAP_BATCH + 1
    assert send(owner).status_code == 202
    assert held(jobs, tenant) == 20 - 2 * REAP_BATCH + 2


def unfinished(jobs, tenant, state, lease=None):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        s.execute(update(ScanJob).where(ScanJob.tenant_id == tenant).values(state=state, decision=None, lease_until=lease))


def states(jobs, tenant):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        return dict(s.execute(select(ScanJob.state, func.count()).group_by(ScanJob.state)).tuples().all())


def test_live_transfers_keep_their_slots(full):
    owner, jobs, tenant = full
    assert send(owner).status_code == 429 and held(jobs, tenant) == 20  # nothing has expired
    unfinished(jobs, tenant, "PENDING")
    assert send(owner).status_code == 429 and held(jobs, tenant) == 20  # waiting for a worker, and not expired
    assert states(jobs, tenant) == {"PENDING": 20}


def test_only_expired_transfers_that_no_worker_holds_give_their_slots_back(system, full):
    owner, jobs, tenant = full
    expire(system[1], tenant, 20)
    unfinished(jobs, tenant, "LEASED", now() + timedelta(minutes=5))
    assert send(owner).status_code == 429 and held(jobs, tenant) == 20  # expired, but a worker is reading them
    assert states(jobs, tenant) == {"LEASED": 20}
    unfinished(jobs, tenant, "PENDING")
    assert send(owner).status_code == 202  # expired and held by nobody: cancelled, so their slots are free as well
    assert states(jobs, tenant) == {"CANCELLED": 20, "PENDING": 1}
    assert held(jobs, tenant) == 20 - REAP_BATCH + 1


def test_a_storage_fault_keeps_only_that_slot_and_never_blocks_admission(system, full, monkeypatch):
    owner, jobs, tenant = full
    expire(system[1], tenant, 20)
    remove, calls = jobs.snapshots.remove, []

    def faulty(identifier):
        calls.append(identifier)
        if len(calls) == 2:
            raise DomainError("SNAPSHOT_DELETE_UNCONFIRMED", 503)
        return remove(identifier)

    monkeypatch.setattr(jobs.snapshots, "remove", faulty)
    assert send(owner).status_code == 202
    assert len(calls) == 2 and held(jobs, tenant) == 20  # one freed, one new, and the rest wait for the next admission


def test_an_idle_service_makes_no_database_call(system, full):
    owner, jobs, tenant = full
    expire(system[1], tenant, 20)
    assert send(owner).status_code == 202
    statements = []
    event.listen(jobs.database.engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
    from time import sleep

    sleep(2)
    assert statements == []
