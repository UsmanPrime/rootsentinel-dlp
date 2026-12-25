"""Persist a complete evaluation atomically; failures cannot persist ALLOW."""
from hmac import compare_digest

from sqlalchemy import select

from . import canaries, enterprise_encoded, enterprise_inspect, profiles, source_registry, transforms, winnowing_eval
from .canaries import CANARY_ID
from .crypto import fingerprint_bytes
from .detection import detect
from .errors import DomainError, Indeterminate
from .models import MatchEvidence, PolicyDecision, PolicyVersion, RegistryState, ScanEvaluation
from .policy import (DETECTORS, ENTERPRISE_RULE_SETS, RULE_SET_V4, RULE_SET_V5, RULE_SET_V6, RULE_SET_V8, WINNOWING_RULE_SETS,
                     active_policy, evaluate, policy_view, profiles_for)
from .rescan_eval import MAX_DECODED_ENTRIES, Decoded, decode_upload, rescan_upload
from .registry import lock_state
from .schemas import DecisionView, DetectionView, MatchView, ProfileEvidence, ScanView
from .synthetic import require_consistent_seeds


def predecode(snapshot) -> Decoded:
    """The decode step of rs-policy-v4 on the upload alone: pure CPU, no database, no lock. The callers that scan an upload
    run it before they open the transaction that takes the registry lock, and pass the result to ``run_scan``. Without it
    ``run_scan`` decodes by itself, after taking the lock (tests, other callers). A policy that is not rs-policy-v4 ignores it."""
    return decode_upload(snapshot.data)


def needs_winnowing(s):
    return s.scalar(select(PolicyVersion.rule_set).join(RegistryState, RegistryState.policy_id == PolicyVersion.id)
                    .where(RegistryState.id == 1)) in WINNOWING_RULE_SETS


def _shown_decoded(legacy, winnowed, omitted):
    # Keep the highest-precedence decoded evidence visible when winnowing adds many entries.
    canary = [entry for entry in legacy if entry.profile_id == CANARY_ID]
    combined = [*canary, *winnowed, *(entry for entry in legacy if entry.profile_id != CANARY_ID)]
    shown = [
        entry.model_copy(update={"encoding": entry.encoding.model_copy(update={"omitted_after": 0})})
        if entry.encoding.omitted_after else entry
        for entry in combined[:MAX_DECODED_ENTRIES]
    ]
    omitted += len(combined) - len(shown)
    if omitted and shown:
        encoding = shown[-1].encoding.model_copy(update={"omitted_after": omitted})
        shown[-1] = shown[-1].model_copy(update={"encoding": encoding})
    return shown


def run_scan(s, principal, filename, snapshot, decoded: Decoded | None = None, *, winnowing=None,
             enterprise_enabled=False, document_extractor=None):
    principal.require("ADMIN", "ANALYST", "EMPLOYEE", "VISITOR")
    if principal.role == "VISITOR":
        s.info["synthetic_only"] = True
    fp = fingerprint_bytes(snapshot.data)
    if snapshot.file_sha256 is not None and not compare_digest(fp.manifest.file_sha256, snapshot.file_sha256):
        raise Indeterminate("SNAPSHOT_INTEGRITY_FAILURE")
    state = lock_state(s)
    policy = active_policy(s, state)
    if policy.rule_set in ENTERPRISE_RULE_SETS and not enterprise_enabled:
        raise Indeterminate("ENTERPRISE_POLICY_DISABLED")
    if principal.role == "VISITOR":
        require_consistent_seeds(s)
    use_winnowing = policy.rule_set in WINNOWING_RULE_SETS
    if use_winnowing and winnowing is None:
        raise winnowing_eval.PreparationRequired
    # The policy's rule set names the profiles to evaluate. rs-policy-v1 evaluates the fixed profile only.
    detection = detect(s, fp, state.revision)
    profile_ids = profiles_for(policy.rule_set)
    detection = profiles.extend(s, snapshot.data, detection, (p for p in profile_ids if p != profiles.WINNOWING_ID)
                                if use_winnowing else profile_ids)
    # Detectors that read the upload alone (rs-policy-v3: canary tokens). Their evidence is stored with the scan.
    if CANARY_ID in DETECTORS.get(policy.rule_set, ()):
        detection = canaries.extend(s, snapshot.data, detection)
    if policy.rule_set == RULE_SET_V4 or use_winnowing:
        # rs-policy-v4 also judges what is encoded inside the upload. The decoded evidence is added after the decision
        # (the rules read the upload's own evidence by profile id) and is stored with the scan like the rest.
        earlier = None
        if policy.rule_set in ENTERPRISE_RULE_SETS:
            decoded = decode_upload(snapshot.data) if decoded is None else decoded
            earlier = enterprise_encoded.reusable(decoded.segments, enterprise_inspect.wanted_text(policy.rule_set == RULE_SET_V8))
        rescan = rescan_upload(s, snapshot.data, state.revision, decoded=decoded)
        winnowed, error = [], None
        if use_winnowing and not rescan.limit_exceeded:
            try:
                winnowed = winnowing_eval.evaluate_layers(s, winnowing)
            except Indeterminate as exc:
                error = exc.code
        legacy_policy = policy_view(policy)
        if policy.rule_set in (RULE_SET_V6, *ENTERPRISE_RULE_SETS):
            legacy_policy = legacy_policy.model_copy(update={"rule_set": RULE_SET_V5})
        decision = evaluate(detection, legacy_policy, rescan=rescan, winnowed=winnowed, winnowing_error=error)
        evidence = ([*winnowed[:1], *_shown_decoded(rescan.evidence, winnowed[1:], rescan.omitted)]
                    if use_winnowing else rescan.evidence)
        if policy.rule_set == RULE_SET_V6 and decision.outcome == "ALLOW":
            decision, transformed_evidence = transforms.evaluate(s, snapshot.data, state.revision, legacy_policy, decision)
            evidence = [*evidence, *transformed_evidence]
        if policy.rule_set in ENTERPRISE_RULE_SETS and decision.outcome == "ALLOW":
            source_enabled = policy.rule_set == RULE_SET_V8
            if source_enabled and source_registry.readiness(s, state.revision).missing_version_ids:
                decision = DecisionView(outcome="INDETERMINATE", reason="SOURCE_BACKFILL_REQUIRED", qualifying_versions=[])
            else:
                decision, enterprise_evidence = enterprise_inspect.evaluate(
                    s, snapshot.data, state.revision, legacy_policy, decision, source_enabled=source_enabled,
                    filename=filename, document_extractor=document_extractor if principal.role != "VISITOR" else None,
                    earlier=earlier)
                evidence = [*evidence, *enterprise_evidence]
        detection = detection.model_copy(update={"profiles": [*detection.profiles, *evidence]})
    else:
        decision = evaluate(detection, policy_view(policy))
    additional = [e.model_dump(mode="json") for e in detection.profiles
                  if e.profile_id != profiles.FIXED_ID or e.encoding is not None or e.transform is not None or e.view is not None]
    scan = ScanEvaluation(actor_id=principal.id, filename=filename, snapshot_id=snapshot.id,
                          manifest=fp.manifest.to_dict(), registry_revision=state.revision, policy_id=policy.id,
                          profiles=additional or None)
    s.add(scan)
    s.flush()
    for match in detection.matches:
        s.add(MatchEvidence(scan_id=scan.id, **match.model_dump()))
    s.add(PolicyDecision(scan_id=scan.id, **decision.model_dump()))
    s.flush()
    return ScanView(id=scan.id, actor_id=scan.actor_id, filename=filename, snapshot_id=scan.snapshot_id,
                    created_at=scan.created_at, policy_id=policy.id, detection=detection, decision=decision)


def get_scan(s, principal, scan_id):
    scan = s.get(ScanEvaluation, scan_id)
    if scan is None or (principal.own_only and scan.actor_id != principal.id):
        raise DomainError("NOT_FOUND", 404)
    matches = [MatchView(**{k: getattr(m, k) for k in MatchView.model_fields}) for m in s.scalars(
        select(MatchEvidence).where(MatchEvidence.scan_id == scan.id).order_by(MatchEvidence.version_id))]
    decision = s.scalar(select(PolicyDecision).where(PolicyDecision.scan_id == scan.id))
    detection = DetectionView(manifest=scan.manifest, registry_revision=scan.registry_revision, matches=matches)
    # The fixed profile's evidence is derived from its stored rows; the other profiles' evidence was stored whole.
    evidence = [profiles.fixed_evidence(detection)] + [ProfileEvidence(**e) for e in scan.profiles or []]
    return ScanView(id=scan.id, actor_id=scan.actor_id, filename=scan.filename, snapshot_id=scan.snapshot_id,
                    created_at=scan.created_at, policy_id=scan.policy_id,
                    detection=detection.model_copy(update={"profiles": evidence}),
                    decision=DecisionView(**{k: getattr(decision, k) for k in DecisionView.model_fields}))
