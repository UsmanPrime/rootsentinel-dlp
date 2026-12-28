"""Snapshot storage must never wait for a second pool connection while the caller holds one."""
from uuid import uuid4

import pytest
from sqlalchemy import event, select

from app.enterprise_jobs import ScanJob
from app.errors import DomainError
from app.object_snapshots import ObjectSnapshot, ObjectSnapshots
from app.tenant_snapshots import TenantSnapshot, TenantSnapshots

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, PROTECTED, delivery  # noqa: F401


class Provider:
    namespace = "synthetic/retained"
    version = "2026-12-16T03:04:05Z"

    def __init__(self):
        self.objects, self.fail = {}, False

    def create(self, key, raw, marker):
        self.objects[key] = raw
        if self.fail:
            raise DomainError("SNAPSHOT_WRITE_UNCONFIRMED", 503)
        return self.version

    def read(self, key, version, size, digest, marker):
        return (self.objects[key], self.version) if key in self.objects else (None, None)

    def delete(self, key, version):
        self.objects.pop(key, None)


@pytest.fixture(params=["postgresql", "azure"])
def shared(delivery, request):
    """The delivery flow with shared snapshot storage, and the highest number of connections in use at once."""
    owner, _, _, scan, fault, jobs = delivery
    tenant = fault.service.tenant
    sqlite = jobs.database.engine.dialect.name == "sqlite"
    provider = Provider()
    jobs.snapshots = (TenantSnapshots(jobs.database, tenant, sqlite_for_tests=sqlite) if request.param == "postgresql"
                      else ObjectSnapshots(jobs.database, tenant, provider, sqlite_for_tests=sqlite))
    jobs.snapshot_backend = request.param
    use = {"now": 0, "most": 0}

    def out(*_):
        use["now"] += 1
        use["most"] = max(use["most"], use["now"])

    def back(*_):
        use["now"] -= 1

    engine = jobs.database.engine
    event.listen(engine, "checkout", out)
    event.listen(engine, "checkin", back)
    yield owner, scan, jobs, provider, use, ObjectSnapshot if request.param == "azure" else TenantSnapshot
    event.remove(engine, "checkout", out)
    event.remove(engine, "checkin", back)


def stored(jobs, table):
    with jobs.database.transaction() as s:
        jobs._scope(s, jobs.snapshots.tenant)
        return len(s.scalars(select(table)).all())


def test_the_whole_delivery_uses_one_connection_at_a_time(shared):
    owner, scan, jobs, provider, use, table = shared
    path = scan()
    sent = owner.post(path + "/release")
    assert (sent.status_code, sent.content) == (200, CONTENT)
    assert owner.get(scan(PROTECTED)).json()["decision"] == "BLOCK"
    jobs.reap_orphans(jobs.snapshots.tenant)
    assert use["most"] == 1
    assert stored(jobs, table) == 0 and not provider.objects


def test_refused_or_failed_admission_leaves_no_snapshot(shared, monkeypatch):
    owner, _, jobs, provider, use, table = shared
    key = str(uuid4())
    first = upload(owner, "/transfers", CONTENT, key)
    assert first.status_code == 202
    assert upload(owner, "/transfers", CONTENT, key).json() == first.json()          # a replay stores nothing new
    assert upload(owner, "/transfers", b"Synthetic other content", key).status_code == 409
    monkeypatch.setattr(jobs.publisher, "publish", lambda _wake: (_ for _ in ()).throw(OSError("Synthetic")))
    assert upload(owner, "/transfers", CONTENT, str(uuid4())).status_code == 503
    with jobs.database.transaction() as s:
        jobs._scope(s, jobs.snapshots.tenant)
        assert len(s.scalars(select(ScanJob)).all()) == 1
    assert stored(jobs, table) == 1 and len(provider.objects) in (0, 1)
    assert use["most"] == 1


def test_a_shared_store_never_joins_another_tenants_transaction(shared):
    _, _, jobs, _, _, _ = shared
    with jobs.database.transaction() as s:
        with pytest.raises(ValueError):
            jobs.snapshots.within(s, str(uuid4()))
