"""Deterministic decisions, separate from matching and from future release."""
from . import profiles, source_registry, winnowing_match
from .canaries import CANARY_ID
from .errors import DomainError, Indeterminate
from .models import PolicyVersion
from .registry import lock_state
from .schemas import DecisionView, DetectionView, PolicyInput, PolicyOptionsView, PolicyView

# A rule set is a versioned evaluator. It names the detection profiles a scan must evaluate. A policy version
# stores the rule set it was written for, so an old policy is always judged by its own rules.
RULE_SET_V1 = "rs-policy-v1"
RULE_SET_V2 = "rs-policy-v2"
RULE_SET_V3 = "rs-policy-v3"
RULE_SET_V4 = "rs-policy-v4"
RULE_SET_V5 = "rs-policy-v5"
RULE_SET_V6 = "rs-policy-v6"
RULE_SET_V7 = "rs-policy-v7"
RULE_SET_V8 = "rs-policy-v8"
ENTERPRISE_RULE_SETS = (RULE_SET_V7, RULE_SET_V8)
WINNOWING_RULE_SETS = (RULE_SET_V5, RULE_SET_V6, *ENTERPRISE_RULE_SETS)
RULE_SETS = {RULE_SET_V1: (profiles.FIXED_ID,), RULE_SET_V2: (profiles.FIXED_ID, profiles.CDC_ID),
             RULE_SET_V3: (profiles.FIXED_ID, profiles.CDC_ID), RULE_SET_V4: (profiles.FIXED_ID, profiles.CDC_ID),
             **dict.fromkeys(WINNOWING_RULE_SETS, (profiles.FIXED_ID, profiles.CDC_ID, profiles.WINNOWING_ID))}
# Rule sets that evaluate the content-defined profile and so carry a cdc_threshold.
CDC_RULE_SETS = (RULE_SET_V2, RULE_SET_V3, RULE_SET_V4, *WINNOWING_RULE_SETS)
# Detectors that look at the upload alone (no asset fingerprints). rs-policy-v3 adds the canary token check.
DETECTORS = dict.fromkeys((RULE_SET_V3, RULE_SET_V4, *WINNOWING_RULE_SETS), (CANARY_ID,))
# The nominal average chunk size and twice the fixed profile's default threshold: no chunk below the normal
# size blocks on its own. A starting value, to be tuned by the detection evaluation.
DEFAULT_CDC_THRESHOLD = 2048
DEFAULT_WINNOWING_THRESHOLD = 2048
MIN_WINNOWING_DIGESTS = 4


def policy_view(policy) -> PolicyView:
    return PolicyView(**{k: getattr(policy, k) for k in PolicyView.model_fields if k != "unindexed_assets"})


def valid_threshold(value) -> bool:
    return type(value) is int and 1 <= value <= 10485760


def profiles_for(rule_set) -> tuple[str, ...]:
    if rule_set not in RULE_SETS:
        raise Indeterminate("POLICY_UNAVAILABLE")
    return RULE_SETS[rule_set]


def active_policy(s, state):
    policy = s.get(PolicyVersion, state.policy_id)
    if policy is None or type(policy.threshold) is not int or not 1 <= policy.threshold <= 10485760:
        raise Indeterminate("POLICY_UNAVAILABLE")
    if policy.rule_set not in RULE_SETS or (policy.rule_set in CDC_RULE_SETS) != (policy.cdc_threshold is not None) \
            or (policy.cdc_threshold is not None and not valid_threshold(policy.cdc_threshold)):
        raise Indeterminate("POLICY_UNAVAILABLE")
    if (policy.rule_set in WINNOWING_RULE_SETS) != (policy.winnowing_threshold is not None) or (
        policy.winnowing_threshold is not None and not 128 <= policy.winnowing_threshold <= 2097152
    ):
        raise Indeterminate("POLICY_UNAVAILABLE")
    return policy


def evaluate(detection: DetectionView | None, policy: PolicyView | None, *, authorized=True, rescan=None,
             winnowed=None, winnowing_error=None) -> DecisionView:
    if not authorized or detection is None or policy is None or not 1 <= policy.threshold <= 10485760:
        return DecisionView(outcome="INDETERMINATE", reason="INVALID_EVALUATION_CONTEXT", qualifying_versions=[])
    if policy.rule_set == RULE_SET_V5:
        legacy = evaluate_v4(detection, policy.model_copy(update={"rule_set": RULE_SET_V4}), rescan)
        return evaluate_v5(legacy, policy, winnowed, winnowing_error)
    if policy.rule_set == RULE_SET_V4:
        return evaluate_v4(detection, policy, rescan)
    if policy.rule_set == RULE_SET_V3:
        return evaluate_v3(detection, policy)
    if policy.rule_set != RULE_SET_V1:
        return evaluate_v2(detection, policy)
    exact = sorted(m.version_id for m in detection.matches if m.exact)
    if exact:
        return DecisionView(outcome="BLOCK", reason="EXACT_PROTECTED_FILE", qualifying_versions=exact)
    blocks = sorted(m.version_id for m in detection.matches if m.matched_bytes >= policy.threshold)
    if policy.block_enabled and blocks:
        return DecisionView(outcome="BLOCK", reason="BLOCK_THRESHOLD_MET", qualifying_versions=blocks)
    return DecisionView(outcome="ALLOW", reason="NO_QUALIFYING_MATCH", qualifying_versions=[])


def evaluate_v2(detection: DetectionView, policy: PolicyView) -> DecisionView:
    """rs-policy-v2: the rs-policy-v1 rules in the same order, then the content-defined profile.

    The decision needs evidence of every profile the rule set names. Missing evidence is never read as "no match"."""
    evidence = {e.profile_id: e for e in detection.profiles}
    if policy.rule_set != RULE_SET_V2 or not valid_threshold(policy.cdc_threshold) or set(RULE_SETS[RULE_SET_V2]) - set(evidence):
        return DecisionView(outcome="INDETERMINATE", reason="INVALID_EVALUATION_CONTEXT", qualifying_versions=[])
    exact = sorted(m.version_id for m in detection.matches if m.exact)
    if exact:
        return DecisionView(outcome="BLOCK", reason="EXACT_PROTECTED_FILE", qualifying_versions=exact)
    if policy.block_enabled:
        blocks = sorted(m.version_id for m in detection.matches if m.matched_bytes >= policy.threshold)
        if blocks:
            return DecisionView(outcome="BLOCK", reason="BLOCK_THRESHOLD_MET", qualifying_versions=blocks)
        chunks = sorted(m.version_id for m in evidence[profiles.CDC_ID].matches if m.matched_bytes >= policy.cdc_threshold)
        if chunks:
            return DecisionView(outcome="BLOCK", reason="CDC_THRESHOLD_MET", qualifying_versions=chunks)
    return DecisionView(outcome="ALLOW", reason="NO_QUALIFYING_MATCH", qualifying_versions=[])


def evaluate_v3(detection: DetectionView, policy: PolicyView) -> DecisionView:
    """rs-policy-v3: the canary token rule first, then the rs-policy-v2 rules unchanged.

    A registered canary found in the content is a confirmed leak signal: BLOCK with CANARY_TOKEN_MATCHED. The rule
    ignores block_enabled and every threshold, and nothing overrides it. Without canary evidence the decision is
    INDETERMINATE, never ALLOW. ``qualifying_versions`` keeps its meaning (the protected asset versions that
    qualified under the v2 rules) and is empty when none did; the canary ids are in the profile evidence."""
    canary = next((e for e in detection.profiles if e.profile_id == CANARY_ID), None)
    if policy.rule_set != RULE_SET_V3 or canary is None:
        return DecisionView(outcome="INDETERMINATE", reason="INVALID_EVALUATION_CONTEXT", qualifying_versions=[])
    asset_rules = evaluate_v2(detection, policy.model_copy(update={"rule_set": RULE_SET_V2}))
    if canary.matches:
        return DecisionView(outcome="BLOCK", reason="CANARY_TOKEN_MATCHED",
                            qualifying_versions=asset_rules.qualifying_versions if asset_rules.outcome == "BLOCK" else [])
    return asset_rules


def evaluate_v4(detection: DetectionView, policy: PolicyView, rescan) -> DecisionView:
    """rs-policy-v4: the rs-policy-v3 rules on the upload, then the same rules on everything decoded from it.

    ``rescan`` holds the layers: the distinct base64-decoded segments that matched something, each with the evidence
    v3 reads, and per decode depth one aggregate, the matches of all runs at that depth combined per protected
    version (see rescan_eval). ``evaluate_v3`` judges every one of them, so each layer is held to the v3
    thresholds on its own and nothing is summed across depths or between the upload and a decoded layer.

    Precedence: a canary in any layer (BLOCK, CANARY_TOKEN_MATCHED, whatever the thresholds), then the first layer
    that qualifies in the order upload, single segments, depth aggregates. The reason is that layer's v3 reason;
    ``qualifying_versions`` is the sorted union over all qualifying layers. When the decoder hit its bound the
    content is not fully scanned, so the decision is BLOCK with RESCAN_LIMIT_EXCEEDED unless a layer already blocked.
    Without a rescan the context is invalid: this rule set never decides on the upload alone."""
    if policy.rule_set != RULE_SET_V4 or rescan is None:
        return DecisionView(outcome="INDETERMINATE", reason="INVALID_EVALUATION_CONTEXT", qualifying_versions=[])
    v3 = policy.model_copy(update={"rule_set": RULE_SET_V3})
    decisions = [evaluate_v3(detection, v3), *(evaluate_v3(layer.view, v3) for layer in rescan.layers),
                 *(evaluate_v3(view, v3) for view in rescan.aggregates)]
    blocks = [d for d in decisions if d.outcome == "BLOCK"]
    if blocks:
        chosen = next((d for d in blocks if d.reason == "CANARY_TOKEN_MATCHED"), blocks[0])
        return DecisionView(outcome="BLOCK", reason=chosen.reason,
                            qualifying_versions=sorted({v for d in blocks for v in d.qualifying_versions}))
    if rescan.limit_exceeded:
        return DecisionView(outcome="BLOCK", reason="RESCAN_LIMIT_EXCEEDED", qualifying_versions=[])
    if any(d.outcome != "ALLOW" for d in decisions):
        return DecisionView(outcome="INDETERMINATE", reason="INVALID_EVALUATION_CONTEXT", qualifying_versions=[])
    return DecisionView(outcome="ALLOW", reason="NO_QUALIFYING_MATCH", qualifying_versions=[])


def evaluate_v5(legacy, policy, evidence, error):
    # Preserve canary precedence, exact matches, other v4 blockers and fail-closed decoder semantics.
    if legacy.outcome != "ALLOW":
        return legacy
    if not evidence or policy.winnowing_threshold is None:
        return DecisionView(outcome="INDETERMINATE", reason=error or "INVALID_EVALUATION_CONTEXT", qualifying_versions=[])
    qualified = sorted({match.version_id for profile in evidence for match in profile.matches
                        if match.matched_bytes >= policy.winnowing_threshold
                        and (match.distinct_fingerprints or 0) >= MIN_WINNOWING_DIGESTS})
    if policy.block_enabled and qualified:
        return DecisionView(outcome="BLOCK", reason="WINNOWING_THRESHOLD_MET", qualifying_versions=qualified)
    return legacy


def new_policy(s, state, previous, actor_id, *, threshold, block_enabled, rule_set=None, cdc_threshold=None,
               winnowing_threshold=None):
    """Append a policy version and make it active. The caller holds the registry lock."""
    rule_set = rule_set or previous.rule_set
    if rule_set in CDC_RULE_SETS:
        cdc_threshold = cdc_threshold or previous.cdc_threshold or DEFAULT_CDC_THRESHOLD
    elif cdc_threshold is not None:
        raise DomainError("INVALID_REQUEST", 422)  # rs-policy-v1 does not evaluate the content-defined profile
    if rule_set in WINNOWING_RULE_SETS:
        if winnowing_match.missing_current(s):
            raise DomainError("WINNOWING_BACKFILL_REQUIRED", 409)
        winnowing_threshold = winnowing_threshold or previous.winnowing_threshold or DEFAULT_WINNOWING_THRESHOLD
    elif winnowing_threshold is not None:
        raise DomainError("INVALID_REQUEST", 422)
    new = PolicyVersion(number=previous.number + 1, threshold=threshold, block_enabled=block_enabled,
                        actor_id=actor_id, rule_set=rule_set, cdc_threshold=cdc_threshold,
                        winnowing_threshold=winnowing_threshold)
    s.add(new)
    s.flush()
    state.policy_id = new.id
    return new


def change_policy(s, principal, request: PolicyInput, *, enterprise_enabled=False, confirmation=False):
    """``confirmation`` is set for a request of a person: selecting rs-policy-v8 then needs the number of assets that it
    cannot compare as source. The evaluation scripts build their own registry and call this directly."""
    principal.require("ADMIN")
    state = lock_state(s)
    previous = active_policy(s, state)
    if previous.id != request.expected_version:
        raise DomainError("POLICY_VERSION_CONFLICT", 409)
    target = request.rule_set or previous.rule_set
    if target in ENTERPRISE_RULE_SETS and not enterprise_enabled:
        raise DomainError("ENTERPRISE_POLICY_DISABLED", 409)
    if target == RULE_SET_V8 and source_registry.readiness(s, state.revision).missing_version_ids:
        raise DomainError("SOURCE_BACKFILL_REQUIRED", 409)
    unindexed = source_registry.unindexed(s) if target == RULE_SET_V8 else None
    if unindexed is None and request.confirm_unindexed_assets is not None:
        raise DomainError("INVALID_REQUEST", 422)
    if confirmation and unindexed and request.confirm_unindexed_assets != unindexed:
        raise DomainError("SOURCE_UNINDEXED_CONFIRMATION_REQUIRED", 409)
    return policy_view(new_policy(s, state, previous, principal.id, threshold=request.threshold,
        block_enabled=request.block_enabled, rule_set=request.rule_set, cdc_threshold=request.cdc_threshold,
        winnowing_threshold=request.winnowing_threshold)).model_copy(update={"unindexed_assets": unindexed})


def policy_options(s, principal, *, enterprise_enabled=False):
    principal.require("ADMIN")
    return PolicyOptionsView(rule_sets=[name for name in RULE_SETS if enterprise_enabled or name not in ENTERPRISE_RULE_SETS],
                             unindexed_assets=source_registry.unindexed(s) if enterprise_enabled else None)
