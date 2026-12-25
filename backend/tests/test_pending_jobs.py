"""A stopped worker cannot fill the queue for ever, and one member cannot fill it for everyone."""
from uuid import uuid4

import pytest
from sqlalchemy import select, text

from app import enterprise_jobs
from app.enterprise_jobs import PENDING_LIMIT, ScanJob, Wake
from app.errors import DomainError
from app.tenant_api import PREFIX
from app.tenant_release import TenantTransfer

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, delivery  # noqa: F401


def states(jobs, tenant):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        return dict(s.execute(select(ScanJob.id, ScanJob.state)).tuples().all())


def expire(db, job):
    with db.transaction() as s:
        s.execute(text("UPDATE enterprise_transfers SET expires_at = :past WHERE job_id = :job"),
                  {"past": "2020-01-01 00:00:00+00:00", "job": job})


def test_a_pending_job_whose_transfer_expired_gives_its_place_back(delivery, system, tenants):
    owner, _, _, _, _, jobs = delivery
    tenant = tenants[0]
    first = upload(owner, "/transfers", CONTENT, str(uuid4())).json()["id"]
    second = upload(owner, "/transfers", CONTENT, str(uuid4())).json()["id"]
    expire(system[1], first)
    assert upload(owner, "/transfers", CONTENT, str(uuid4())).status_code == 202
    found = states(jobs, tenant)
    assert (found[first], found[second]) == ("CANCELLED", "PENDING")
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        assert s.get(TenantTransfer, (tenant, first)).purged is True  # the content is gone as well
    # A worker that starts now finds a finished job and does nothing.
    assert jobs.claim(Wake(tenant, first)).state == "CANCELLED"


def test_the_queue_opens_again_when_the_worker_was_down_until_every_transfer_expired(delivery, system, tenants, monkeypatch):
    owner, _, _, _, _, jobs = delivery
    monkeypatch.setattr("app.enterprise_jobs.MEMBER_PENDING_LIMIT", 2)
    waiting = [upload(owner, "/transfers", CONTENT, str(uuid4())).json()["id"] for _ in range(2)]
    refused = upload(owner, "/transfers", CONTENT, str(uuid4()))
    assert (refused.status_code, refused.json()["error"]["code"]) == (429, "JOB_MEMBER_LIMIT")
    for job in waiting:
        expire(system[1], job)
    assert upload(owner, "/transfers", CONTENT, str(uuid4())).status_code == 202
    assert set(states(jobs, tenants[0])[job] for job in waiting) == {"CANCELLED"}


def test_a_job_that_a_worker_is_reading_is_not_cancelled(delivery, system, tenants):
    owner, _, _, _, _, jobs = delivery
    job = upload(owner, "/transfers", CONTENT, str(uuid4())).json()["id"]
    lease = jobs.claim(Wake(tenants[0], job))
    expire(system[1], job)
    assert upload(owner, "/transfers", CONTENT, str(uuid4())).status_code == 202
    assert states(jobs, tenants[0])[job] == "LEASED"
    jobs.finish(lease, "ALLOW")
    assert owner.post(f"{PREFIX}/transfers/{job}/release").status_code == 409


def test_one_member_cannot_take_the_places_of_the_others(tenants, system):
    tenant, _, _, _, jobs, _ = tenants
    with system[1].transaction() as s:
        users = s.execute(text("SELECT user_id FROM enterprise_memberships WHERE tenant_id = :t AND role = 'TENANT_ADMIN' "
                               "ORDER BY user_id"), {"t": tenant}).scalars().all()
    assert enterprise_jobs.MEMBER_PENDING_LIMIT <= PENDING_LIMIT // 2
    for _ in range(enterprise_jobs.MEMBER_PENDING_LIMIT):
        jobs.admit(tenant, users[0], uuid4(), b"Synthetic waiting work")
    with pytest.raises(DomainError, match="JOB_MEMBER_LIMIT"):
        jobs.admit(tenant, users[0], uuid4(), b"Synthetic waiting work")
    jobs.admit(tenant, users[1], uuid4(), b"Synthetic waiting work")


def test_a_repeated_submission_is_answered_when_the_places_are_full(tenants, system, monkeypatch):
    tenant, _, _, _, jobs, _ = tenants
    with system[1].transaction() as s:
        user = s.scalar(text("SELECT user_id FROM enterprise_memberships WHERE tenant_id = :t AND role = 'TENANT_ADMIN'"), {"t": tenant})
    monkeypatch.setattr("app.enterprise_jobs.MEMBER_PENDING_LIMIT", 1)
    key = uuid4()
    admitted = jobs.admit(tenant, user, key, b"Synthetic waiting work")
    assert jobs.admit(tenant, user, key, b"Synthetic waiting work").wake == admitted.wake
