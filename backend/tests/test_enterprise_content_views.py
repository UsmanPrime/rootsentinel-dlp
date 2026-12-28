from dataclasses import replace
from hashlib import sha256

import pytest

from app import content_views, transforms
from app.content_views import InspectionStatus, Limits, evaluate_required
from app.crypto import fingerprint_bytes
from app.errors import DomainError, Indeterminate
from app.policy import RULE_SET_V6
from app.profile_readiness import check_readiness, verify_original
from app.schemas import DecisionView

from .test_gateway import release, submit
from .test_profiles import use_rule_set


RAW = b"ABCD"
ALLOW = DecisionView(outcome="ALLOW", reason="ALLOW_CONTROL", qualifying_versions=[])
LIMITS = Limits(derived_bytes=4, depth=2, objects=2, work=11, evidence=2)


def extract(inspection):
    first = inspection.derive(inspection.root, "rs-probe-v1", 0, 2, lambda size: RAW[:size], parent_span=(0, 2))
    inspection.derive(first, "rs-nested-v1", 0, 2, lambda size: first.data[:size], parent_span=(0, 2))
    return InspectionStatus.COMPLETE


def match(_views, charge):
    charge(work=3, evidence=2)
    return ALLOW


def test_deterministic_provenance_distinguishes_equal_byte_occurrences():
    def run():
        inspection = content_views.Inspection(RAW, LIMITS)
        extract(inspection)
        return [view.provenance for view in inspection.views]

    root, first, second = run()
    assert run() == [root, first, second]
    assert root.id == "b647fd4fbd14e7697ded1ee7132e4ab6e3d924d4a397667c4bf998475a72aa33"
    assert root.sha256 == sha256(RAW).hexdigest()
    assert first.parent_id == root.id and second.parent_id == first.id
    assert first.parent_span == second.parent_span == (0, 2)
    assert (root.depth, first.depth, second.depth) == (0, 1, 2)
    assert first.sha256 == second.sha256 and first.id != second.id
    assert evaluate_required(ALLOW, RAW, LIMITS, extract, match) == ALLOW


@pytest.mark.parametrize("dimension", ["derived_bytes", "depth", "objects", "work", "evidence"])
def test_budget_is_aggregate_and_fails_closed(dimension):
    limits = replace(LIMITS, **{dimension: getattr(LIMITS, dimension) - 1})
    decision = evaluate_required(ALLOW, RAW, limits, extract, match)
    assert (decision.outcome, decision.reason) == ("INDETERMINATE", "INSPECTION_EXHAUSTED")


@pytest.mark.parametrize("status", [InspectionStatus.UNSUPPORTED, InspectionStatus.MALFORMED,
                                    InspectionStatus.EXHAUSTED, InspectionStatus.INCOMPLETE, None, "COMPLETE"])
def test_only_explicit_completion_reaches_matcher(status):
    def unexpected_match(*_):
        pytest.fail("incomplete extraction reached the matcher")

    decision = evaluate_required(ALLOW, RAW, LIMITS, lambda _: status, unexpected_match)
    reason = status if isinstance(status, InspectionStatus) else InspectionStatus.INCOMPLETE
    assert (decision.outcome, decision.reason) == ("INDETERMINATE", f"INSPECTION_{reason}")
    assert evaluate_required(ALLOW, RAW, LIMITS, extract, lambda *_: None).reason == "INSPECTION_INCOMPLETE"


def test_prior_block_never_enters_required_inspection():
    def unexpected(*_):
        pytest.fail("an earlier block must be final")

    blocked = DecisionView(outcome="BLOCK", reason="EXACT_PROTECTED_FILE", qualifying_versions=["version"])
    assert evaluate_required(blocked, RAW, LIMITS, unexpected, unexpected) is blocked


def test_failed_reservation_is_sticky_and_prevents_output_producer():
    def denied_producer(_):
        pytest.fail("materialized a view before reserving its bytes")

    def swallowed(inspection):
        with pytest.raises(Indeterminate):
            inspection.derive(inspection.root, "rs-probe-v1", 0, 5, denied_producer)
        return InspectionStatus.COMPLETE

    assert evaluate_required(ALLOW, RAW, LIMITS, swallowed, match).reason == "INSPECTION_EXHAUSTED"


def test_invalid_provenance_and_incomplete_output_refuse():
    inspection = content_views.Inspection(RAW, LIMITS)
    foreign = content_views.Inspection(RAW, LIMITS).root
    with pytest.raises(Indeterminate, match="INSPECTION_INCOMPLETE"):
        inspection.derive(foreign, "rs-probe-v1", 0, 1, lambda size: b"X")
    inspection = content_views.Inspection(RAW, LIMITS)
    with pytest.raises(Indeterminate, match="INSPECTION_INCOMPLETE"):
        inspection.derive(inspection.root, "rs-probe-v1", 0, 1, lambda size: b"")
    decision = evaluate_required(ALLOW, bytearray(RAW), LIMITS, extract, match)
    assert decision.reason == "INSPECTION_INCOMPLETE"


def test_readiness_pins_profile_and_registry_revision_and_verifies_original_bytes():
    manifest = fingerprint_bytes(RAW).manifest
    verify_original(manifest, RAW)
    for version, data in ((manifest, b"DCBA"), (manifest, b"ABC"),
                          (replace(manifest, merkle_root="0" * 64), RAW)):
        with pytest.raises(DomainError, match="ASSET_CONTENT_MISMATCH"):
            verify_original(version, data)
    profile = "rs-future-v1"
    pending = check_readiness(profile, 7, ["current"], ["old"])
    assert pending.missing_version_ids == ("current",) and not pending.ready_at(profile, 7)
    ready = check_readiness(profile, 7, ["current"], ["current", "old"])
    assert ready.ready_at(profile, 7) and not ready.ready_at(profile, 8) and not ready.ready_at("rs-other-v1", 7)


@pytest.mark.parametrize("status", list(InspectionStatus)[1:])
def test_required_refusal_is_never_eligible_at_transfer_boundary(status, system, client, login, monkeypatch):
    use_rule_set(system, RULE_SET_V6)
    login(client)

    def contract_adapter(_session, data, _revision, _policy, prior):
        limits = replace(LIMITS, work=len(data))
        return evaluate_required(prior, data, limits, lambda _: status, match), []

    # Exercise the real submission and release path with a test-local policy adapter.
    monkeypatch.setattr(transforms, "evaluate", contract_adapter)
    response = submit(client, b"Benign synthetic gateway control\n")
    assert response.status_code == 201
    transfer = response.json()
    assert (transfer["state"], transfer["reason"]) == ("ERROR", f"INSPECTION_{status}")
    assert transfer["release_eligible"] is False
    assert release(client, transfer["id"]).status_code == 409
    assert client.post("/api/v1/audit/verify").json()["valid"]
