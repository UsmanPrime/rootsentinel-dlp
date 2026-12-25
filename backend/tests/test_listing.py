"""Newest first with a stable cursor, for jobs, assets, incidents and members, and the guards of migration 0030."""
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from alembic import command
import pytest
from sqlalchemy import insert, select, text, update
from sqlalchemy.exc import DatabaseError

from app.db import now
from app.enterprise_jobs import JobFinding, Membership, ScanJob, TenantAsset
from app.models import User
from app.object_snapshots import ObjectSnapshot
from app.paging import PAGE
from app.tenant_api import PREFIX
from app.tenant_incidents import IncidentFilter, TenantIncident
from app.tenant_indicators import TenantIndicator
from app.tenant_release import TenantTransfer

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, delivery  # noqa: F401

NEXT = "x-next-cursor"


def fill(db, tenant, user, count, *, undated=0, start=None):
    """``count`` blocked jobs with incidents. The first ``undated`` of them have no time, like rows from an older version."""
    start = start or now()
    ids = [str(uuid4()) for _ in range(count)]
    stamps = [None if n < undated else start + timedelta(seconds=n // 3) for n in range(count)]  # groups share a time
    with db.transaction() as s:
        asset = str(uuid4())
        s.execute(insert(TenantAsset), [dict(tenant_id=tenant, id=asset, label="Synthetic", sha256="a" * 64, merkle_root="b" * 64,
                                             size=1, retired=False, created_at=stamps[-1])])
        s.execute(insert(ScanJob), [dict(tenant_id=tenant, id=i, user_id=user, submission_key=str(uuid4()), snapshot_id=str(uuid4()),
                                         snapshot_size=1, snapshot_hash="c" * 64, state="SUCCEEDED", decision="BLOCK", admitted_at=stamp)
                                    for i, stamp in zip(ids, stamps)])
        s.execute(insert(JobFinding), [dict(tenant_id=tenant, job_id=i, asset_id=asset) for i in ids])
        s.execute(insert(TenantIncident), [dict(tenant_id=tenant, job_id=i, state="OPEN" if n % 2 else "INVESTIGATING", revision=1,
                                               escalated=False, opened_at=stamp) for n, (i, stamp) in enumerate(zip(ids, stamps))])
    order = sorted(zip(stamps, ids), key=lambda item: (item[0] is not None, item[0] or start, item[1]), reverse=True)
    return [identifier for _, identifier in order]


def walk(client, path, key, *, during=None, filters=None):
    seen, cursor, pages = [], None, 0
    while True:
        reply = client.get(PREFIX + path, params=(filters or {}) | ({"cursor": cursor} if cursor else {}))
        assert reply.status_code == 200, reply.text
        rows = reply.json()
        assert len(rows) <= PAGE
        seen += [row[key] for row in rows]
        cursor, pages = reply.headers.get(NEXT), pages + 1
        if cursor is None:
            return seen, pages
        assert len(rows) == PAGE
        if during:
            during()


@pytest.mark.parametrize("path, key", [("/jobs", "id"), ("/incidents", "job_id")])
def test_pages_are_newest_first_complete_and_stable_while_rows_arrive(tenants, system, path, key):
    tenant, other, _, _, _, login = tenants
    db, user = system[1], system[2]["admin"].id
    expected = fill(db, tenant, user, 2 * PAGE + 20, undated=PAGE + 5)
    fill(db, other, system[2]["analyst"].id, 5)
    admin = login(tenant, "admin")
    seen, pages = walk(admin, path, key, during=lambda: fill(db, tenant, user, 1, start=now() + timedelta(days=1)))
    assert seen == expected and pages == 3
    assert walk(admin, path, key)[0][2:] == expected


def test_assets_and_members_are_newest_first_with_paging(tenants, system):
    tenant, _, _, _, _, login = tenants
    db = system[1]
    start = now()
    assets = [str(uuid4()) for _ in range(PAGE + 7)]
    people = [str(uuid4()) for _ in range(PAGE + 7)]
    with db.transaction() as s:
        template = s.scalars(select(User)).first()
        columns = {c.name: getattr(template, c.name) for c in User.__table__.columns}
        s.execute(insert(TenantAsset), [dict(tenant_id=tenant, id=i, label="Synthetic", sha256=f"{n:064x}", merkle_root="b" * 64, size=1,
                                             retired=False, created_at=start + timedelta(minutes=n)) for n, i in enumerate(assets)])
        s.execute(insert(User), [columns | dict(id=i, username=f"synthetic-{n}") for n, i in enumerate(people)])
        s.execute(insert(Membership), [dict(tenant_id=tenant, user_id=i, role="ANALYST", enabled=True,
                                            created_at=start + timedelta(minutes=n + 1)) for n, i in enumerate(people)])
    admin = login(tenant, "admin")
    assert walk(admin, "/assets", "id") == (assets[::-1], 2)
    found, pages = walk(admin, "/members", "user_id")
    assert found[:len(people)] == people[::-1] and len(found) == len(people) + 3 and pages == 2


def test_an_operator_pages_only_their_own_jobs_and_filters_keep_the_order(tenants, system):
    tenant, _, analyst, _, _, login = tenants
    db, admin_id = system[1], system[2]["admin"].id
    expected = fill(db, tenant, admin_id, PAGE + 10)
    with db.transaction() as s:
        s.execute(update(Membership).where(Membership.user_id == analyst, Membership.tenant_id == tenant).values(role="OPERATOR"))
    mine = fill(db, tenant, analyst, 4, start=now() + timedelta(days=1))
    operator = login(tenant, "analyst")
    assert walk(operator, "/jobs", "id")[0] == mine
    assert operator.get(PREFIX + "/incidents").status_code == 403
    admin = login(tenant, "admin")
    with db.transaction() as s:
        s.add(IncidentFilter(tenant_id=tenant, user_id=admin_id, name="Open", state="OPEN", mine=False, escalated=False))
        opened = set(s.scalars(select(TenantIncident.job_id).where(TenantIncident.state == "OPEN")))
    assert walk(admin, "/incidents", "job_id", filters={"saved": "Open"})[0] == [i for i in [*mine, *expected] if i in opened]


def test_a_hundred_thousand_incidents_stay_fast(tenants, system):
    """Every list and saved filter, near the start and near the end, through HTTP and row-level security."""
    tenant, _, analyst, _, _, login = tenants
    db, admin_id = system[1], system[2]["admin"].id
    if db.engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL query plans")
    from base64 import urlsafe_b64encode
    from time import perf_counter

    asset = str(uuid4())
    with db.transaction() as s:
        s.execute(insert(TenantAsset), [dict(tenant_id=tenant, id=asset, label="Synthetic", sha256="a" * 64, merkle_root="b" * 64, size=1,
                                             retired=False)])
        rows = "FROM generate_series(1, 100000) n"
        # md5(n) as an identifier keeps the rows in random order, like real ones.
        when = "timestamptz '2026-01-01 00:00:00+00' + n * interval '1 second'"
        s.execute(text("INSERT INTO enterprise_scan_jobs (tenant_id, id, user_id, submission_key, snapshot_id, snapshot_size, snapshot_hash, "
                       "state, attempts, fence, registry_revision, decision, inspection_profile, inspection_completed, snapshot_backend, "
                       f"admitted_at) SELECT :t, md5(n::text)::uuid::text, :u, md5('k' || n)::uuid::text, md5('s' || n)::uuid::text, 1, "
                       f"repeat('c', 64), 'SUCCEEDED', 1, 1, 0, 'BLOCK', 'rs-enterprise-exact-v1', true, 'local', {when} {rows}"),
                  dict(t=tenant, u=admin_id))
        s.execute(text(f"INSERT INTO enterprise_job_findings (tenant_id, job_id, asset_id) SELECT :t, md5(n::text)::uuid::text, :a {rows}"),
                  dict(t=tenant, a=asset))
        s.execute(text("INSERT INTO enterprise_incidents (tenant_id, job_id, state, revision, assignee, escalated, opened_at) SELECT :t, "
                       "md5(n::text)::uuid::text, CASE WHEN n % 1000 = 0 THEN 'OPEN' ELSE 'RESOLVED' END, 1, "
                       f"CASE WHEN n % 500 = 0 THEN :u END, n % 700 = 0, {when} {rows}"), dict(t=tenant, u=admin_id))
        s.add_all([IncidentFilter(tenant_id=tenant, user_id=admin_id, name=name, state=state, mine=mine, escalated=escalated)
                   for name, state, mine, escalated in (("Open", "OPEN", False, False), ("Mine", None, True, False),
                                                        ("Escalated", None, False, True), ("All", "OPEN", True, True))])
    with db.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        connection.execute(text("ANALYZE enterprise_scan_jobs, enterprise_incidents, enterprise_job_findings"))
    admin = login(tenant, "admin")
    middle = {n: urlsafe_b64encode(f'["{(datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=n)).isoformat()}","{uuid4()}"]'.encode())
              .rstrip(b"=").decode() for n in (99_000, 50_000, 500)}
    worst, spent = {}, []
    for path, filters in [("/jobs", {}), ("/incidents", {}), *(("/incidents", {"saved": name}) for name in ("Open", "Mine", "Escalated", "All"))]:
        for cursor in [None, *middle.values()] * 8:
            started = perf_counter()
            reply = admin.get(PREFIX + path, params=filters | ({"cursor": cursor} if cursor else {}))
            spent.append(perf_counter() - started)
            assert reply.status_code == 200
            key = path + filters.get("saved", "")
            worst[key] = max(worst.get(key, 0), spent[-1])
    p95 = sorted(spent)[int(len(spent) * 0.95)]
    print(f"p95 {p95 * 1000:.0f} ms, max {max(spent) * 1000:.0f} ms,", {key: round(value * 1000) for key, value in worst.items()})
    assert p95 <= 0.5


def test_a_damaged_cursor_is_refused(tenants):
    admin = tenants[5](tenants[0], "admin")
    for cursor in ("x", "bnVsbA", "WzEsMl0", "WyIyMDI2LTAxLTAxVDAwOjAwOjAwIiwiYSJd", "é", "A" * 161):
        for path in ("/jobs", "/assets", "/incidents", "/members"):
            assert admin.get(PREFIX + path, params={"cursor": cursor}).status_code == 422, cursor


def refused(db, statement):
    with pytest.raises(DatabaseError):
        with db.transaction() as s:
            s.execute(statement)


def test_indicators_transfers_and_retained_objects_are_guarded(system, delivery):
    owner, _, _, _, fault, _ = delivery
    db, tenant = system[1], fault.service.tenant
    job = upload(owner, "/transfers", CONTENT, str(uuid4())).json()["id"]
    with db.transaction() as s:
        asset = s.scalar(select(TenantAsset.id).where(TenantAsset.tenant_id == tenant))
        s.add(TenantIndicator(tenant_id=tenant, asset_id=asset, kind="CDC", digest="a" * 64))
        s.add(ObjectSnapshot(tenant_id=tenant, id=str(uuid4()), namespace="synthetic/a", size=1, sha256="a" * 64))
    refused(db, update(TenantIndicator).values(digest="b" * 64))
    refused(db, text("DELETE FROM enterprise_tenant_indicators"))
    transfer = update(TenantTransfer).where(TenantTransfer.job_id == job)
    for values in (dict(source_commitment="c" * 64), dict(session_digest="c" * 64), dict(merkle_root="c" * 64), dict(policy_revision=9),
                   dict(expires_at=now() + timedelta(days=1))):
        refused(db, transfer.values(**values))
    with db.transaction() as s:
        s.execute(transfer.values(purged=True, expires_at=now() - timedelta(days=1)))
    refused(db, transfer.values(purged=False))
    refused(db, update(ObjectSnapshot).values(sha256="b" * 64, version="2026-01-01T00:00:00Z"))
    refused(db, update(ObjectSnapshot).values(created_at=now()))
    with db.transaction() as s:
        s.execute(update(ObjectSnapshot).values(version="2026-01-01T00:00:00Z"))
    refused(db, update(ObjectSnapshot).values(version="2026-01-02T00:00:00Z"))
    with db.transaction() as s:
        s.execute(text("DELETE FROM enterprise_retained_objects"))


def test_the_migration_keeps_old_rows_and_its_downgrade_is_guarded(system):
    _, db, actors, cfg = system
    from app.enterprise_jobs import Organization

    tenant = str(uuid4())
    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))
        s.flush()
        s.add(Membership(tenant_id=tenant, user_id=actors["admin"].id, role="TENANT_ADMIN"))
    fill(db, tenant, actors["admin"].id, 3)
    stamp = now().replace(microsecond=0)
    with db.transaction() as s:
        job = s.scalar(select(ScanJob.id))
        s.execute(text("INSERT INTO enterprise_incident_events (tenant_id, job_id, sequence, state, occurred_at, action, escalated) "
                       "VALUES (:t, :j, 1, 'OPEN', :w, 'OPEN', false)").bindparams(t=tenant, j=job, w=stamp if db.engine.dialect.name ==
                                                                                   "postgresql" else stamp.strftime("%Y-%m-%d %H:%M:%S.%f")))
        s.execute(update(ScanJob).values(uninspected_images=1))
    with pytest.raises(RuntimeError, match="0030 is required"):
        command.downgrade(cfg, "0029")
    with db.transaction() as s:
        s.execute(update(ScanJob).values(uninspected_images=0))
    command.downgrade(cfg, "0029")
    command.upgrade(cfg, "head")
    with db.transaction() as s:
        assert len(s.scalars(select(ScanJob.id)).all()) == 3
        assert s.scalar(select(TenantIncident.opened_at).where(TenantIncident.job_id == job)) == stamp
        assert s.scalars(select(TenantAsset.created_at)).all() == [None]
