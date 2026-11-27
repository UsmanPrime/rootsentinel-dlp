from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from evaluate_security import audit_demo, evaluate_database, fixtures, measure, summarize  # noqa: E402


def test_fixture_bytes_and_ground_truth_match_the_bundled_run():
    report = json.loads((ROOT / "frontend/src/features/evaluation/results.json").read_text(encoding="utf-8"))
    protected, cases = fixtures()
    assert len(protected) == report["assets_registered"]
    assert len({case.name for case in cases}) == len(cases)
    assert [{"name": case.name, "category": case.category, "positive": case.positive,
             "sha256": sha256(case.data).hexdigest()} for case in cases] == report["cases"]


def test_budget_block_is_not_a_detection_and_undefined_metrics_remain_null():
    _, cases = fixtures()
    positive = next(case for case in cases if case.positive)
    row = measure(positive, 2, lambda _: ("BLOCK", "RESCAN_LIMIT_EXCEEDED"))
    counts = summarize([row])
    assert counts["tp"] == counts["fn"] == 0
    assert counts["indeterminate"] == counts["budget_exhausted"] == counts["positive_cases"] == 1
    assert counts["precision"] is counts["recall"] is counts["f1"] is None
    assert counts["detection_rate"] == 0
    assert counts["samples"] == 2 and counts["p95_ms"] >= counts["p50_ms"] >= 0


def test_policy_and_raw_profile_results_reproduce_the_bundled_counts(system):
    report = json.loads((ROOT / "frontend/src/features/evaluation/results.json").read_text(encoding="utf-8"))
    measured = evaluate_database(system[1], 1)
    for kind in ("profiles", "policies"):
        for identifier, result in measured[kind].items():
            assert result["cases"] == report[kind][identifier]["cases"]
    demo = audit_demo()
    assert demo == report["audit_tampering"]
    assert demo["intact_valid"] and not demo["changed_valid"] and demo["first_invalid_sequence"] == 2
