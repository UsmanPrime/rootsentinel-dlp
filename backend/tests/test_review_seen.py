"""Nobody proposes or approves a release from a page that did not show the newest change."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest

from app import tenant_registry, tenant_release
from app.tenant_api import PREFIX

from .test_admin_review import POLICY, protected_asset
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import PROPOSALS, PROTECTED, approve, delivery  # noqa: F401


def propose(client, page, **changes):
    """What the page sends: the revision and the action number that it was loaded with."""
    return client.post(PROPOSALS, json=dict(allow=True, base_revision=page["revision"], seen_action=page["newest_action"]) | changes)


def decide(client, proposal, page, approved=True):
    return client.post(f"{PROPOSALS}/{proposal}/decision", json={"approved": approved, "seen_action": page["newest_action"]})


def refused(answer, code="CHANGES_NOT_SEEN", status=409):
    assert (answer.status_code, answer.json()["error"]["code"]) == (status, code), answer.text


@pytest.fixture
def held(delivery):
    """Release is on hold, and a second protected file keeps the registry in use."""
    owner, reviewer = delivery[:2]
    asset = protected_asset(owner)
    approve(owner, reviewer, False, 1)
    return owner, reviewer, asset


def retire(client, asset):
    assert client.post(f"{PREFIX}/assets/{asset}/retire").status_code == 200


def test_a_proposal_from_a_page_that_did_not_show_a_retirement_is_refused(held, delivery):
    owner, reviewer, asset = held
    page = reviewer.get(POLICY).json()
    retire(owner, asset)
    refused(propose(reviewer, page))
    # The page loads again, shows the retirement, and only then can its reader propose.
    fresh = reviewer.get(POLICY).json()
    assert [row["action"] for row in fresh["since_approval"]["changes"]] == ["ASSET_RETIRED"]
    made = propose(reviewer, fresh)
    assert made.status_code == 201
    assert decide(owner, made.json()["id"], owner.get(POLICY).json()).status_code == 200


def test_an_approval_from_a_page_that_did_not_show_a_retirement_is_refused(held):
    """The proposal is newer than the retirement, so only the page of the approver is out of date."""
    owner, reviewer, asset = held
    page = reviewer.get(POLICY).json()
    retire(owner, asset)
    proposal = propose(owner, owner.get(POLICY).json()).json()["id"]
    refused(decide(reviewer, proposal, page))
    assert owner.get(POLICY).json()["allow"] is False
    assert decide(reviewer, proposal, reviewer.get(POLICY).json()).status_code == 200


@pytest.mark.parametrize("change", ["member", "promotion", "profile", "history on", "history off"])
def test_every_reviewed_change_makes_an_open_page_old(held, tenants, system, change):
    owner, reviewer, asset = held
    page = reviewer.get(POLICY).json()
    if change in ("member", "promotion"):
        role = "OPERATOR" if change == "member" else "TENANT_ADMIN"
        assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": role, "enabled": True}).status_code == 200
    elif change == "profile":
        admin = tenants[5](tenants[0], "admin", structured_enabled=True)
        revision = admin.get(PREFIX + "/organization").json()["registry_revision"]
        assert admin.post(PREFIX + "/organization/inspection", json={
            "profile": "rs-enterprise-structured-v2", "expected_revision": revision}).status_code == 200
    else:
        jobs = tenants[4]
        with jobs.database.transaction() as s:
            jobs._scope(s, tenants[0])
            jobs._tenant_lock(s, tenants[0])
            tenant_registry.record(jobs, s, tenants[0], owner.get(PREFIX + "/session").json()["user_id"],
                                   "HISTORY_PROFILE_ENABLED" if change == "history on" else "HISTORY_PROFILE_DISABLED", asset)
    refused(propose(reviewer, page))


def test_a_change_that_nobody_has_to_review_does_not_make_a_page_old(held):
    owner, reviewer, _ = held
    page = reviewer.get(POLICY).json()
    assert upload(owner, "/assets?label=More", b"Synthetic additional asset").status_code == 201
    assert owner.patch(PREFIX + "/organization", json={"name": "Renamed tenant"}).status_code == 200
    assert propose(reviewer, page).status_code == 201


def test_two_tabs_of_one_administrator(held):
    owner, reviewer, asset = held
    old_tab = reviewer.get(POLICY).json()
    retire(owner, asset)
    new_tab = reviewer.get(POLICY).json()
    refused(propose(reviewer, old_tab))  # the other tab has seen it, this one has not
    proposal = propose(owner, owner.get(POLICY).json()).json()["id"]
    refused(decide(reviewer, proposal, old_tab))
    assert decide(reviewer, proposal, new_tab).status_code == 200


def test_a_release_and_a_hold_in_between_do_not_make_an_old_page_current(held):
    owner, reviewer, asset = held
    old = reviewer.get(POLICY).json()
    retire(owner, asset)
    approve(owner, reviewer, True, 2)
    approve(owner, reviewer, False, 3)
    refused(propose(reviewer, old), "POLICY_STALE")
    refused(propose(reviewer, old, base_revision=4))  # the current revision with the number of the old page


def test_an_old_client_that_sends_no_number_is_refused(held):
    owner, reviewer, asset = held
    revision = reviewer.get(POLICY).json()["revision"]
    assert reviewer.post(PROPOSALS, json={"allow": True, "base_revision": revision}).status_code == 422
    proposal = propose(reviewer, reviewer.get(POLICY).json()).json()["id"]
    assert owner.post(f"{PROPOSALS}/{proposal}/decision", json={"approved": True}).status_code == 422
    assert owner.get(POLICY).json()["allow"] is False


@pytest.mark.parametrize("number", [None, -1, True, "1", 1.5, 2**31, 2**70])
def test_a_number_of_the_wrong_kind_is_refused(held, number):
    _, reviewer, _ = held
    assert propose(reviewer, reviewer.get(POLICY).json(), seen_action=number).status_code == 422


def test_a_number_from_the_future_is_not_a_way_around(held):
    owner, reviewer, asset = held
    page = reviewer.get(POLICY).json()
    refused(propose(reviewer, page, seen_action=page["newest_action"] + 1))
    refused(propose(reviewer, page, seen_action=2**31 - 1))


def test_a_hold_or_a_rejection_is_never_delayed_by_an_old_page(held):
    owner, reviewer, asset = held
    old = reviewer.get(POLICY).json()
    retire(owner, asset)
    proposal = propose(owner, owner.get(POLICY).json()).json()["id"]
    assert decide(reviewer, proposal, old, False).status_code == 200
    hold = propose(reviewer, old, allow=False)
    assert hold.status_code == 201
    assert decide(owner, hold.json()["id"], old).status_code == 200


def test_the_number_never_covers_a_change_that_the_list_does_not_show(held, delivery, monkeypatch):
    """A retirement that commits while the page is being read is either in its list or above its number."""
    owner, reviewer, asset = held
    jobs, user, read = delivery[5], owner.get(PREFIX + "/session").json()["user_id"], tenant_release.since_approval

    def late(s, tenant, *rest):
        found = read(s, tenant, *rest)
        tenant_registry.record(jobs, s, tenant, user, "ASSET_RETIRED", asset)
        s.flush()
        return found

    with monkeypatch.context() as patch:
        patch.setattr(tenant_release, "since_approval", late)
        page = reviewer.get(POLICY).json()
    assert page["since_approval"]["changes"] == []
    refused(propose(reviewer, page))


def test_a_retirement_and_an_approval_at_the_same_moment(delivery):
    """Whichever comes first, the approval never covers a retirement that its author did not see."""
    owner, reviewer, _, _, _, jobs = delivery
    if jobs.database.engine.dialect.name != "postgresql":
        pytest.skip("Two transactions at once need PostgreSQL")
    revision = 1
    for number in range(8):
        assert upload(owner, f"/assets?label=Race{number}", f"Synthetic race asset {number} {uuid4()}".encode()).status_code == 201
        asset = next(a["id"] for a in owner.get(PREFIX + "/assets").json() if a["label"] == f"Race{number}")
        approve(owner, reviewer, False, revision)
        page = reviewer.get(POLICY).json()
        proposal = propose(owner, owner.get(POLICY).json()).json()["id"]
        barrier = Barrier(2)

        def at_once(action):
            barrier.wait(timeout=30)
            return action()

        with ThreadPoolExecutor(2) as pool:
            retired = pool.submit(at_once, lambda: owner.post(f"{PREFIX}/assets/{asset}/retire"))
            decided = pool.submit(at_once, lambda: decide(reviewer, proposal, page))
            retired, decided = retired.result(), decided.result()
        assert {retired.status_code, decided.status_code} == {200, 409}, (retired.text, decided.text)
        if decided.status_code == 409:
            assert decided.json()["error"]["code"] in ("CHANGES_SINCE_PROPOSAL", "CHANGES_NOT_SEEN")
            approve(owner, reviewer, True, revision + 1)
        else:
            assert retired.json()["error"]["code"] == "HOLD_RELEASE_BEFORE_ASSET_RETIREMENT"
        revision += 2


# ---------------------------------------------------------------- the list that the second administrator reads

def test_member_changes_never_push_a_retirement_or_a_profile_change_out_of_the_list(held, tenants, monkeypatch):
    owner, reviewer, asset = held
    monkeypatch.setattr(tenant_registry, "REVIEW_LIMIT", 3)
    retire(owner, asset)
    admin = tenants[5](tenants[0], "admin", structured_enabled=True)
    revision = admin.get(PREFIX + "/organization").json()["registry_revision"]
    assert admin.post(PREFIX + "/organization/inspection", json={
        "profile": "rs-enterprise-structured-v2", "expected_revision": revision}).status_code == 200
    for number in range(5):
        role = "ANALYST" if number % 2 else "OPERATOR"
        assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": role, "enabled": True}).status_code == 200
    shown = reviewer.get(POLICY).json()["since_approval"]
    assert [row["action"] for row in shown["changes"]] == ["ASSET_RETIRED", "INSPECTION_SELECTED"] + ["MEMBER_CHANGED"] * 3
    assert (shown["total"], shown["hidden_members"]) == (7, 2)
    assert shown["changes"][2]["detail"]["role"] == "OPERATOR"  # the newest of the member changes come first


def test_every_retirement_is_listed_however_many_there_are(held, tenants, monkeypatch):
    owner, reviewer, _ = held
    monkeypatch.setattr(tenant_registry, "REVIEW_LIMIT", 2)
    jobs, user = tenants[4], owner.get(PREFIX + "/session").json()["user_id"]
    with jobs.database.transaction() as s:
        jobs._scope(s, tenants[0])
        jobs._tenant_lock(s, tenants[0])
        for _ in range(12):
            tenant_registry.record(jobs, s, tenants[0], user, "ASSET_RETIRED", str(uuid4()))
            s.flush()
    shown = reviewer.get(POLICY).json()["since_approval"]
    assert (len(shown["changes"]), shown["total"], shown["hidden_members"]) == (12, 12, 0)


@pytest.mark.parametrize("kind", ["member", "profile"])
def test_changes_of_one_administrator_are_limited_and_leave_the_others_alone(held, tenants, kind):
    owner, reviewer, _ = held
    first, second = (tenants[5](tenants[0], name, structured_enabled=True) for name in ("admin", "reviewer"))

    def change(client, number):
        if kind == "member":
            role = "ANALYST" if number % 2 else "OPERATOR"
            return client.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": role, "enabled": True}).status_code
        revision = client.get(PREFIX + "/organization").json()["registry_revision"]
        profile = "rs-enterprise-exact-v1" if number % 2 else "rs-enterprise-structured-v2"
        return client.post(PREFIX + "/organization/inspection", json={"profile": profile, "expected_revision": revision}).status_code

    codes = [change(first, number) for number in range(12)]  # a minute may end in between
    assert codes[0] == 200 and codes[-1] == 429
    assert change(second, 0) == 200


def test_an_operator_does_not_get_the_number(delivery, tenants):
    owner = delivery[0]
    assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": "OPERATOR", "enabled": True}).status_code == 200
    service = delivery[4].service
    operator = tenants[5](tenants[0], "analyst", lambda flow: tenant_release.TenantRelease(flow, service.signing, service.witness))
    assert "newest_action" not in operator.get(POLICY).json()


def test_the_blocked_file_stays_blocked_in_the_reported_order(delivery):
    """The steps of the finding: the reviewer reads, the owner retires, the reviewer proposes, the owner approves."""
    owner, reviewer, _, scan, _, _ = delivery
    assert owner.get(scan(PROTECTED)).json()["decision"] == "BLOCK"
    asset = protected_asset(owner)
    approve(reviewer, owner, False, 1)
    page = reviewer.get(POLICY).json()
    retire(owner, asset)
    refused(propose(reviewer, page))
    assert upload(owner, "/transfers", PROTECTED, str(uuid4())).json()["error"]["code"] == "TENANT_RELEASE_POLICY_HOLD"


def test_proposals_to_allow_release_never_use_up_the_places_for_a_hold(delivery):
    owner, reviewer = delivery[:2]
    page = owner.get(POLICY).json()
    assert [propose(owner, page).status_code for _ in range(10)] == [201] * 10
    refused(propose(owner, page), "POLICY_PROPOSAL_LIMIT", 429)
    # Neither the other administrator nor the one with ten open proposals is kept from a hold.
    assert propose(reviewer, page).status_code == 201
    assert propose(owner, page, allow=False).status_code == 201
    hold = propose(reviewer, page, allow=False)
    assert hold.status_code == 201
    assert decide(owner, hold.json()["id"], page).status_code == 200
    assert owner.get(POLICY).json()["allow"] is False


def test_holds_have_a_small_limit_of_their_own_for_each_administrator(delivery):
    owner, reviewer = delivery[:2]
    page = owner.get(POLICY).json()
    holds = [propose(owner, page, allow=False) for _ in range(tenant_release.HOLD_PROPOSAL_LIMIT)]
    assert {answer.status_code for answer in holds} == {201}
    refused(propose(owner, page, allow=False), "POLICY_PROPOSAL_LIMIT", 429)
    assert propose(owner, page).status_code == 201 and propose(reviewer, page, allow=False).status_code == 201
    # A hold that was made for an earlier revision can never be approved, so it does not take a place from a new one.
    assert decide(reviewer, holds[0].json()["id"], page).status_code == 200
    approve(owner, reviewer, True, page["revision"] + 1)
    assert propose(owner, owner.get(POLICY).json(), allow=False).status_code == 201
