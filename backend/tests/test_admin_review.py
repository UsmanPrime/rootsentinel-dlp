"""What administrators changed is shown to the people who decide, and an older proposal never covers a newer change."""
import json

import pytest

from app.tenant_api import PREFIX

from .test_connector_delivery import connector_delivery  # noqa: F401
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_admin_actions import session
from .test_tenant_release import PROPOSALS, PROTECTED, approve, delivery, newest  # noqa: F401

POLICY = PREFIX + "/release-policy"
ACTIONS = PREFIX + "/admin-actions"


def propose(client, allow=True):
    revision = client.get(POLICY).json()["revision"]
    response = client.post(PROPOSALS, json={"allow": allow, "base_revision": revision, "seen_action": newest(client)})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def decide(client, proposal, approved=True):
    return client.post(f"{PROPOSALS}/{proposal}/decision", json={"approved": approved, "seen_action": newest(client)})


def protected_asset(client):
    assert upload(client, "/assets?label=Other", b"Synthetic other asset").status_code == 201
    return next(a["id"] for a in client.get(PREFIX + "/assets").json() if a["label"] == "Synthetic")


def test_an_older_proposal_cannot_be_approved_after_a_file_was_retired(delivery):
    """The other administrator proposed before the file was retired, so nobody but its author ever agreed to that."""
    owner, reviewer, _, scan, _, _ = delivery
    assert owner.get(scan(PROTECTED)).json()["decision"] == "BLOCK"
    asset = protected_asset(owner)
    approve(owner, reviewer, False, 1)
    older = propose(reviewer)
    assert owner.post(f"{PREFIX}/assets/{asset}/retire").status_code == 200
    refused = decide(owner, older)
    assert (refused.status_code, refused.json()["error"]["code"]) == (409, "CHANGES_SINCE_PROPOSAL")
    assert owner.get(POLICY).json()["allow"] is False
    # It can still be rejected, a hold is never delayed, and a new proposal covers the change.
    assert decide(owner, older, False).status_code == 200
    assert decide(reviewer, propose(owner)).status_code == 200


@pytest.mark.parametrize("change", ["promotion", "profile"])
def test_a_promotion_or_profile_change_also_needs_a_new_proposal(delivery, tenants, change):
    owner, reviewer, _, _, _, _ = delivery
    approve(owner, reviewer, False, 1)
    older = propose(reviewer)
    if change == "promotion":
        assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": "TENANT_ADMIN", "enabled": True}).status_code == 200
    else:
        admin = tenants[5](tenants[0], "admin", structured_enabled=True)
        revision = admin.get(PREFIX + "/organization").json()["registry_revision"]
        assert admin.post(PREFIX + "/organization/inspection", json={
            "profile": "rs-enterprise-structured-v2", "expected_revision": revision}).status_code == 200
    assert decide(owner, older).json()["error"]["code"] == "CHANGES_SINCE_PROPOSAL"


def test_a_hold_is_never_delayed_by_a_change(delivery, tenants):
    owner, reviewer, _, _, _, _ = delivery
    hold = propose(reviewer, False)
    assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": "OPERATOR", "enabled": True}).status_code == 200
    assert decide(owner, hold).status_code == 200


def test_the_second_approver_sees_every_change_since_release_was_last_allowed(delivery, tenants):
    owner, reviewer, _, _, _, _ = delivery
    _, author = session(owner)
    assert owner.get(POLICY).json()["since_approval"] == {"total": 0, "hidden_members": 0, "changes": []}
    asset = protected_asset(owner)
    assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": "TENANT_ADMIN", "enabled": True}).status_code == 200
    approve(owner, reviewer, False, 1)
    assert owner.post(f"{PREFIX}/assets/{asset}/retire").status_code == 200
    proposal = propose(owner)
    shown = reviewer.get(POLICY).json()["since_approval"]
    assert shown["total"] == 2
    assert [(row["action"], row["actor"], row["target"], row["target_name"]) for row in shown["changes"]] == [
        ("ASSET_RETIRED", author, asset, "Synthetic"), ("MEMBER_CHANGED", author, tenants[2], "analyst")]
    assert all(row["actor_name"] == "admin" and row["occurred_at"] for row in shown["changes"])
    assert decide(reviewer, proposal).status_code == 200
    assert reviewer.get(POLICY).json()["since_approval"]["total"] == 0


def test_administrators_and_analysts_can_read_the_actions_and_operators_cannot(delivery, tenants):
    owner, reviewer, stranger, _, _, _ = delivery
    analyst = tenants[5](tenants[0], "analyst")
    rows = owner.get(ACTIONS).json()
    assert [row["action"] for row in rows] == ["RELEASE_ALLOWED", "RELEASE_PROPOSED", "ASSET_PROTECTED"]
    assert rows == analyst.get(ACTIONS).json() == reviewer.get(ACTIONS).json()
    assert stranger.get(ACTIONS).json() == []
    assert decide(reviewer, propose(owner, False), False).status_code == 200
    assert owner.get(ACTIONS).json()[0]["action"] == "PROPOSAL_REJECTED"
    assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": "OPERATOR", "enabled": True}).status_code == 200
    operator = tenants[5](tenants[0], "analyst", lambda flow: None)
    assert operator.get(ACTIONS).status_code == 403


def test_the_list_of_actions_has_pages(tenants):
    admin = tenants[5](tenants[0], "admin")
    for number in range(52):
        assert admin.patch(PREFIX + "/organization", json={"name": f"Tenant {number}"}).status_code == 200
    first = admin.get(ACTIONS)
    rest = admin.get(ACTIONS, params={"cursor": first.headers["X-Next-Cursor"]})
    names = [row["detail"]["name"] for row in first.json() + rest.json()]
    assert len(first.json()) == 50 and names == [f"Tenant {number}" for number in reversed(range(52))]
    assert "X-Next-Cursor" not in rest.headers
    assert admin.get(ACTIONS, params={"cursor": "x"}).status_code == 422


def test_connector_changes_are_recorded(connector_delivery):
    owner = connector_delivery[0]
    created = owner.post(PREFIX + "/connectors", json={"label": "Synthetic extra", "kind": "OBJECT"}).json()["id"]
    for change in ("rotate", "revoke"):
        assert owner.post(f"{PREFIX}/connectors/{created}/{change}").status_code == 200
    rows = [row for row in owner.get(ACTIONS).json() if row["target"] == created]
    assert [row["action"] for row in rows] == ["CONNECTOR_REVOKED", "CONNECTOR_ROTATED", "CONNECTOR_REGISTERED"]
    assert json.dumps(rows).count("Synthetic extra") == 3
