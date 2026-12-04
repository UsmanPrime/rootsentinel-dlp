"""Measure the existing scan pipeline on independently labeled synthetic inputs."""
import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
from math import ceil
from pathlib import Path
import platform
from statistics import median
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from alembic import command
from alembic.config import Config

import base64_fixtures
import source_corpus
from fixtures import synthetic_inputs
from app import profiles, winnowing_eval
from app.audit import canonical, verify_records
from app.auth import Principal
from app.canaries import SYNTHETIC_LABEL, SYNTHETIC_TOKEN, token_hash
from app.config import StoragePaths
from app.db import Database
from app.errors import Indeterminate
from app.intake import FrozenInput
from app.models import CanaryToken, RegistryState, User
from app.policy import (MIN_WINNOWING_DIGESTS, RULE_SET_V1, RULE_SET_V2, RULE_SET_V3, RULE_SET_V4, RULE_SET_V5,
                        active_policy, change_policy)
from app.registry import register
from app.scans import predecode, run_scan
from app.schemas import PolicyInput
from app.settings import Settings
from tests.test_audit import records
from tests.test_winnowing_policy import EXCERPTS, SOURCE

THRESHOLDS = {profiles.FIXED_ID: 1024, profiles.CDC_ID: 2048, profiles.WINNOWING_ID: 2048}
RAW_CATEGORIES = {"exact", "shifted", "modified", "partial", "benign"}


@dataclass(frozen=True)
class Case:
    name: str
    category: str
    positive: bool
    data: bytes


def fixtures():
    corpus = source_corpus.corpus()
    protected = {name: data for name, data in corpus.items() if name.startswith("protected/")}
    plain = synthetic_inputs()
    protected.update({name: plain[name] for name in base64_fixtures.PROTECTED if plain[name] not in protected.values()})
    protected["winnowing-regression"] = SOURCE
    cases = [Case(name, "benign", False, data) for name, data in corpus.items() if name.startswith("benign/")]
    variants = {
        "exact_renamed": "exact", "shifted": "shifted", "inserted": "modified", "crlf": "modified",
        "aligned_partial": "partial", "sub_threshold_tail": "partial", "utf16": "unsupported",
    }
    for name, data in corpus.items():
        if name.startswith("protected/"):
            cases.extend(Case(f"{name}.{variant}", variants[variant], True, payload)
                         for variant, payload in source_corpus.variants(data).items() if variant in variants)
            archive = BytesIO()
            entry = ZipInfo("copy.py")
            entry.create_system = 0  # Preserve the measured ZIP header across Windows and POSIX.
            with ZipFile(archive, "w") as bundle:
                bundle.writestr(entry, data, compress_type=ZIP_DEFLATED)
            cases.append(Case(f"{name}.zipped", "unsupported", True, archive.getvalue()))
    cases.append(Case("synthetic-canary-v1", "canary", True, SYNTHETIC_TOKEN.encode("ascii")))
    cases.append(Case("winnowing-regression.excerpts", "partial", True, EXCERPTS))
    for name, (data, meta) in base64_fixtures.all_fixtures().items():
        if meta["kind"] == "benign":
            cases.append(Case(name, "benign", False, data))
        elif meta["variant"] in {"standard", "mime76_lf", "double", "php"}:
            category = "canary" if meta["kind"] == "canary" else "encoded"
            cases.append(Case(name, category, True, data))
    return protected, cases


def ratio(num, den):
    return num / den if den else None


def summarize(rows):
    counts = Counter(row["classification"] for row in rows)
    tp, tn, fp, fn = (counts[k] for k in ("tp", "tn", "fp", "fn"))
    applicable_positives = sum(row["positive"] for row in rows if row["classification"] != "unsupported")
    times = sorted(t for row in rows for t in row["times_ms"])
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn, "indeterminate": counts["indeterminate"],
        "unsupported": counts["unsupported"], "budget_exhausted": sum(row["budget_exhausted"] for row in rows),
        "unsupported_attempted": sum(row["category"] == "unsupported" and row["outcome"] != "NOT_RUN" for row in rows),
        "positive_cases": applicable_positives, "cases": len(rows), "classified": tp + tn + fp + fn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "detection_rate": ratio(tp, applicable_positives), "samples": len(times),
        "p50_ms": round(median(times), 3) if times else None,
        "p95_ms": round(times[ceil(.95 * len(times)) - 1], 3) if times else None,
    }


def measure(case, samples, observe):
    times, observations = [], []
    for _ in range(samples):
        start = perf_counter_ns()
        try:
            outcome, reason = observe(case)
        except Indeterminate as error:
            outcome, reason = "INDETERMINATE", error.code
        times.append((perf_counter_ns() - start) / 1_000_000)
        observations.append((outcome, reason))
    if len(set(observations)) != 1:
        raise RuntimeError(f"Inconsistent results for {case.name}")
    outcome, reason = observations[0]
    exhausted = "LIMIT" in reason or "BUDGET" in reason
    if exhausted or outcome == "INDETERMINATE":
        classification = "indeterminate"
    elif outcome in {"MATCH", "BLOCK"}:
        classification = "tp" if case.positive else "fp"
    else:
        classification = "fn" if case.positive else "tn"
    return {"name": case.name, "category": case.category, "positive": case.positive,
            "classification": classification, "outcome": outcome, "reason": reason,
            "budget_exhausted": exhausted, "times_ms": times}


def compare(cases, samples, observe, supported):
    rows = []
    for case in cases:
        if supported(case):
            rows.append(measure(case, samples, observe))
        else:
            rows.append({"name": case.name, "category": case.category, "positive": case.positive,
                         "classification": "unsupported", "outcome": "NOT_RUN",
                         "reason": "OUTSIDE_RAW_PROFILE_SCOPE", "budget_exhausted": False, "times_ms": []})
    groups = {category: summarize([row for row in rows if row["category"] == category])
              for category in sorted({case.category for case in cases})}
    total = summarize(rows)
    for row in rows:
        del row["times_ms"]
    return {"metrics": groups, "total": total, "cases": rows}


def audit_demo():
    rows, keys, stream, tail = records()
    intact = verify_records(rows, keys, stream, len(rows), tail)
    body = json.loads(rows[1].canonical)
    body["details"] = {"reason": "ALTERED"}
    rows[1].canonical = canonical(body)
    changed = verify_records(rows, keys, stream, len(rows), tail)
    return {"intact_valid": intact["valid"], "changed_valid": changed["valid"],
            "first_invalid_sequence": changed["first_invalid_sequence"], "reason": changed["reason"]}


def evaluate(root, samples):
    paths = StoragePaths(root / "runtime", root / "artifacts")
    paths.database.parent.mkdir(parents=True)
    settings = Settings(paths, f"sqlite:///{paths.database.as_posix()}", "local")
    cfg = Config(str(ROOT / "backend/alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["settings"] = settings
    command.upgrade(cfg, "head")
    database = Database(settings.database_url)
    try:
        return evaluate_database(database, samples)
    finally:
        database.engine.dispose()


def evaluate_database(database, samples):
    protected, cases = fixtures()
    with database.transaction() as session:
        user = User(username="synthetic-evaluation", role="ADMIN", password_hash="!disabled")
        session.add(user)
        session.flush()
        actor = Principal(user.id, user.username, user.role, "offline-evaluation")
        for number, data in enumerate(protected.values(), 1):
            register(session, actor, f"Synthetic evaluation asset {number}", data)
        session.add(CanaryToken(label=SYNTHETIC_LABEL, token_hash=token_hash(SYNTHETIC_TOKEN),
                                synthetic=True, created_by=actor.id))

    def match_profile(profile, case):
        with database.transaction() as session:
            evidence = profile.match(session, profile.fingerprint(case.data))
            minimum_keys = MIN_WINNOWING_DIGESTS if profile.id == profiles.WINNOWING_ID else 0
            found = any(match.matched_bytes >= THRESHOLDS[profile.id] and
                        (match.distinct_fingerprints or 0) >= minimum_keys for match in evidence.matches)
        return ("MATCH" if found else "NO_MATCH"), "RAW_PROFILE_THRESHOLD"

    profile_results = {
        profile.id: compare(cases, samples, lambda case: match_profile(profile, case),
                            lambda case: case.category in RAW_CATEGORIES)
        for profile in profiles.registered()
    }

    def scan_policy(case):
        snapshot = FrozenInput(str(uuid4()), case.data)
        decoded = predecode(snapshot)
        prepared = winnowing_eval.prepare(snapshot.data, decoded) if rule_set == RULE_SET_V5 else None
        with database.transaction() as session:
            result = run_scan(session, actor, "synthetic.bin", snapshot, decoded, winnowing=prepared)
        return result.decision.outcome, result.decision.reason

    policy_results = {}
    for rule_set in (RULE_SET_V1, RULE_SET_V2, RULE_SET_V3, RULE_SET_V4, RULE_SET_V5):
        with database.transaction() as session:
            previous = active_policy(session, session.get(RegistryState, 1))
            change_policy(session, actor, PolicyInput(expected_version=previous.id, rule_set=rule_set))
        policy_results[rule_set] = compare(cases, samples, scan_policy, lambda _: True)
    return {
        "schema_version": 1, "samples_per_case": samples, "platform": platform.system(),
        "python": platform.python_version(), "database": "SQLite", "assets_registered": len(protected),
        "thresholds_bytes": THRESHOLDS, "winnowing_minimum_keys": MIN_WINNOWING_DIGESTS, "block_enabled": True,
        "fixture_manifests": {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in (
            "fixtures/manifest.json", "fixtures/source-corpus-manifest.json",
            "fixtures/base64/manifest.json", "fixtures/canary/manifest.json")},
        "cases": [{"name": case.name, "category": case.category, "positive": case.positive,
                   "sha256": sha256(case.data).hexdigest()} for case in cases],
        "profiles": profile_results, "policies": policy_results, "audit_tampering": audit_demo(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", type=int, choices=range(1, 11), default=3)
    options = parser.parse_args()
    with TemporaryDirectory(dir=options.work_dir, prefix="rs-evaluation-") as temporary:
        result = evaluate(Path(temporary), options.samples)
    options.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
