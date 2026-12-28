from collections import defaultdict
from pathlib import Path
import sys
from uuid import uuid4

import pytest

from app import winnowing_eval
from app.canaries import PATTERN
from app.intake import FrozenInput
from app.policy import RULE_SET_V6
from app.scans import predecode, run_scan

from .rescan_support import add_canary
from .test_profiles import add, use_rule_set

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from evaluate_enterprise import MANIFEST, corpus, manifest_bytes, observe_decision, report  # noqa: E402


def test_manifest_is_frozen_and_splits_do_not_share_source_or_case_bytes():
    assert MANIFEST.read_bytes() == manifest_bytes()
    sources, cases = corpus()
    assert len({case.id for case in cases}) == len(cases) == 34
    membership = {identifier: split for identifier, split, _, _ in sources}
    payloads = defaultdict(set)
    for identifier, split, _, raw in sources:
        payloads[split].add(raw)
    for case in cases:
        payloads[membership[case.source_id]].add(case.data)
    assert payloads["development"].isdisjoint(payloads["held_out"])


def test_reporting_separates_accuracy_from_defensive_refusals():
    _, cases = corpus()
    observations = {case.id: case.expected for case in cases}
    observations.update({"kiln-plain": "refuse", "kiln-wrapped-hex": "allow", "museum-plain": "detect",
                         "museum-zip-malformed": "allow", "kiln-zip-malformed": "detect"})
    summary = report(observations)
    rows = {row["id"]: row["classification"] for row in summary["rows"]}
    assert rows["kiln-plain"] == "defensive_refusal"
    assert rows["kiln-wrapped-hex"] == "false_negative"
    assert rows["museum-plain"] == "false_block"
    assert rows["museum-zip-malformed"] == "missed_refusal"
    assert rows["kiln-zip-malformed"] == "unexpected_detection"
    assert observe_decision("BLOCK", "RESCAN_LIMIT_EXCEEDED") == "refuse"
    assert observe_decision("BLOCK", "CANARY_TOKEN_MATCHED") == "detect"
    assert observe_decision("INDETERMINATE", "INSPECTION_MALFORMED") == "refuse"
    assert summary["totals"]["held_out"] == {"true_detection": 8, "true_clear": 7, "defensive_refusal": 2}
    with pytest.raises(ValueError, match="every frozen case"):
        report({})


def test_existing_v6_results_on_enterprise_corpus(system):
    sources, cases = corpus()
    for identifier, _, kind, raw in sources:
        if kind == "protected":
            add(system, identifier, raw)
        elif kind == "canary":
            add_canary(system, PATTERN.search(raw).group(), synthetic=False)
    use_rule_set(system, RULE_SET_V6)
    _, db, actors, _ = system
    observations = {}
    for case in cases:
        snapshot = FrozenInput(str(uuid4()), case.data)
        decoded = predecode(snapshot)
        prepared = winnowing_eval.prepare(snapshot.data, decoded)
        with db.transaction() as session:
            decision = run_scan(session, actors["employee"], "candidate.bin", snapshot, decoded,
                                winnowing=prepared).decision
        observations[case.id] = observe_decision(decision.outcome, decision.reason)
        if case.category == "exact-canary":
            assert decision.reason == "CANARY_TOKEN_MATCHED"
    assert report(observations)["totals"] == {
        split: {"true_detection": 4, "true_clear": 7, "false_negative": 4, "defensive_refusal": 2}
        for split in ("development", "held_out")
    }
