"""Administrator actions leave a record, and a protected file cannot be cleared while release is allowed."""
import json

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app.tenant_api import PREFIX
from app.tenant_registry import AdminAction

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import PROTECTED, approve, delivery  # noqa: F401


def actions(jobs, tenant):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        rows = s.scalars(select(AdminAction).where(AdminAction.tenant_id == tenant).order_by(AdminAction.occurred_at)).all()
        return [(row.action, row.actor, row.target, row.revision, json.loads(row.detail)) for row in rows]


def session(client):
    view = client.get(PREFIX + "/session").json()
    return view["tenant_id"], view["user_id"]


def test_one_administrator_cannot_clear_a_blocked_file_while_release_is_allowed(delivery):
    owner, reviewer, _, scan, _, jobs = delivery
    tenant, user = session(owner)
    blocked = scan(PROTECTED)
    assert owner.get(blocked).json()["decision"] == "BLOCK"
    asset = owner.get(PREFIX + "/assets").json()[0]["id"]
    assert upload(owner, "/assets?label=Other", b"Synthetic other asset").status_code == 201
    before = owner.get(PREFIX + "/organization").json()["registry_revision"]

    refused = owner.post(f"{PREFIX}/assets/{asset}/retire")
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "HOLD_RELEASE_BEFORE_ASSET_RETIREMENT")
    assert owner.get(PREFIX + "/organization").json()["registry_revision"] == before
    assert owner.get(scan(PROTECTED)).json()["decision"] == "BLOCK"
    assert "ASSET_RETIRED" not in [row[0] for row in actions(jobs, tenant)]

    # With release on hold it is possible, is recorded once, and allowing release again takes two administrators.
    revision = owner.get(PREFIX + "/release-policy").json()["revision"]
    approve(owner, reviewer, False, revision)
    for _ in range(2):
        assert owner.post(f"{PREFIX}/assets/{asset}/retire").json()["retired"] is True
    retired = [row for row in actions(jobs, tenant) if row[0] == "ASSET_RETIRED"]
    assert retired == [("ASSET_RETIRED", user, asset, before + 1, {})]


def test_every_administrator_change_is_recorded_with_its_author(tenants):
    tenant, _, analyst, _, jobs, login = tenants
    admin = login(tenant, "admin")
    _, user = session(admin)
    assert admin.patch(PREFIX + "/organization", json={"name": "Renamed tenant"}).status_code == 200
    assert admin.patch(PREFIX + "/organization", json={"name": "Renamed tenant"}).status_code == 200
    asset = upload(admin, "/assets?label=Synthetic", b"Synthetic recorded asset").json()["id"]
    assert upload(admin, "/assets?label=Synthetic", b"Synthetic recorded asset").json()["id"] == asset
    for _ in range(2):
        assert admin.patch(f"{PREFIX}/members/{analyst}", json={"role": "TENANT_ADMIN", "enabled": True}).status_code == 200
    assert admin.patch(f"{PREFIX}/members/{user}", json={"role": "ANALYST", "enabled": True}).status_code == 409
    revision = admin.get(PREFIX + "/organization").json()["registry_revision"]
    assert actions(jobs, tenant) == [
        ("ORGANIZATION_RENAMED", user, tenant, None, {"name": "Renamed tenant", "previous_name": "Synthetic tenant"}),
        ("ASSET_PROTECTED", user, asset, revision, {}),
        ("MEMBER_CHANGED", user, analyst, None, {"role": "TENANT_ADMIN", "enabled": True, "previous_role": "ANALYST",
                                                 "previous_enabled": True})]


def test_an_inspection_profile_change_is_recorded(tenants):
    tenant, _, _, _, jobs, login = tenants
    admin = login(tenant, "admin", structured_enabled=True)
    _, user = session(admin)
    path = PREFIX + "/organization/inspection"
    for revision in (0, 1):
        assert admin.post(path, json={"profile": "rs-enterprise-structured-v2", "expected_revision": revision}).status_code == 200
    assert actions(jobs, tenant) == [("INSPECTION_SELECTED", user, tenant, 1, {
        "profile": "rs-enterprise-structured-v2", "previous_profile": "rs-enterprise-exact-v1"})]


def test_the_record_is_append_only_and_scoped(tenants, system):
    tenant, other, _, _, jobs, login = tenants
    db = system[1]
    assert upload(login(tenant, "admin"), "/assets?label=Synthetic", b"Synthetic recorded asset").status_code == 201
    for statement in ("UPDATE enterprise_admin_actions SET action = 'ASSET_RETIRED'", "DELETE FROM enterprise_admin_actions"):
        with pytest.raises(DBAPIError), db.transaction() as s:
            s.execute(text(statement))
    assert len(actions(jobs, tenant)) == 1 and actions(jobs, other) == []
    if db.engine.dialect.name == "postgresql":
        with jobs.database.transaction() as s:
            jobs._scope(s, other)
            assert s.scalar(text("SELECT count(*) FROM enterprise_admin_actions")) == 0
        for statement in ("UPDATE enterprise_admin_actions SET detail = '{}'", "DELETE FROM enterprise_admin_actions"):
            with pytest.raises(DBAPIError, match="permission denied"), jobs.database.transaction() as s:
                jobs._scope(s, tenant)
                s.execute(text(statement))
