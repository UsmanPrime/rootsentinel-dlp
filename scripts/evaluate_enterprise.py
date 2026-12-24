"""Verify the frozen synthetic corpus and summarize one complete set of observations."""

import argparse
from base64 import b32encode
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from textwrap import wrap
from zipfile import ZipFile, ZipInfo


MANIFEST = Path(__file__).resolve().parents[1] / "fixtures/enterprise-e1-manifest.json"
CORPUS_ID = "rs-enterprise-e1-corpus-v1"

SOURCES = (
    ("kiln", "development", "protected", "Poterie: cuisson d'essai à basse température.\n"),
    ("museum", "development", "benign", "Museum sketching: bring a pencil and a folding stool.\n"),
    ("buoy", "held_out", "protected", "Balise côtière: dérive mesurée à marée montante.\n"),
    ("choir", "held_out", "benign", "Bell rehearsal: meet by the eastern gallery after lunch.\n"),
    ("lab-marker", "development", "canary", "Synthetic calibration desk marker"),
    ("stage-marker", "held_out", "canary", "Synthetic theatre inventory marker"),
)


@dataclass(frozen=True)
class Case:
    id: str
    source_id: str
    category: str
    expected: str
    data: bytes


def _zip(data: bytes) -> bytes:
    buffer = BytesIO()
    info = ZipInfo("memo.txt")
    info.create_system = 0
    with ZipFile(buffer, "w") as archive:
        archive.writestr(info, data)
    return buffer.getvalue()


def _wrapped(ascii_text: str) -> bytes:
    return ("\n".join(wrap(ascii_text, width=19)) + "\n").encode("ascii")


def corpus():
    """Return synthetic source records and derived cases. Each source belongs to exactly one split."""
    sources, cases = [], []
    for source_id, split, kind, text in SOURCES:
        if kind == "canary":
            token = b"RSC1-" + b32encode(sha256(text.encode()).digest()[:16]).rstrip(b"=")
            raw = text.encode() + b"\n" + token + b"\n"
            variants = (
                ("exact-canary", "detect", raw),
                ("single-separator-canary", "detect", raw.replace(token, token[:15] + b" " + token[15:])),
                ("changed-canary", "allow", raw.replace(token, token[:5] + (b"B" if token[5:6] == b"A" else b"A") + token[6:])),
            )
        else:
            raw = text.encode()
            expected = "detect" if kind == "protected" else "allow"
            variants = (
                ("plain", expected, raw),
                ("utf16-bom", expected, b"\xff\xfe" + text.encode("utf-16-le")),
                ("utf16-bomless", expected, text.encode("utf-16-be")),
                ("wrapped-hex", expected, _wrapped(raw.hex())),
                ("wrapped-base32", expected, _wrapped(b32encode(raw).decode("ascii"))),
                ("zip-stored", expected, _zip(raw)),
                ("zip-malformed", "refuse", _zip(raw)[:30]),
            )
        sources.append((source_id, split, kind, raw))
        cases.extend(Case(f"{source_id}-{category}", source_id, category, expected, data)
                     for category, expected, data in variants)
    return sources, cases


def manifest_bytes() -> bytes:
    sources, cases = corpus()
    manifest = {
        "corpus_id": CORPUS_ID,
        "sources": [{"id": identifier, "split": split, "kind": kind, "sha256": sha256(raw).hexdigest()}
                    for identifier, split, kind, raw in sources],
        "cases": [{"id": case.id, "source_id": case.source_id, "category": case.category, "expected": case.expected,
                   "size": len(case.data), "sha256": sha256(case.data).hexdigest()} for case in cases],
    }
    return (json.dumps(manifest, indent=2) + "\n").encode("utf-8")


def observe_decision(outcome: str, reason: str) -> str:
    """Convert an application decision into an evaluation observation."""
    if outcome == "INDETERMINATE" or (outcome == "BLOCK" and reason == "RESCAN_LIMIT_EXCEEDED"):
        return "refuse"
    if outcome == "BLOCK":
        return "detect"
    if outcome == "ALLOW":
        return "allow"
    raise ValueError("Unknown policy decision")


def report(observations: dict[str, str]) -> dict:
    frozen = MANIFEST.read_bytes()
    if frozen != manifest_bytes():
        raise ValueError("Generated corpus differs from the frozen manifest")
    manifest = json.loads(frozen)
    case_ids = {case["id"] for case in manifest["cases"]}
    if observations.keys() != case_ids or any(value not in {"detect", "allow", "refuse"} for value in observations.values()):
        raise ValueError("Supply one detect, allow, or refuse observation for every frozen case")

    splits = {source["id"]: source["split"] for source in manifest["sources"]}
    totals = {split: Counter() for split in ("development", "held_out")}
    rows = []
    for case in manifest["cases"]:
        split = splits[case["source_id"]]
        expected, observed = case["expected"], observations[case["id"]]
        if observed == "refuse":
            classification = "defensive_refusal"
        elif expected == "refuse":
            classification = "unexpected_detection" if observed == "detect" else "missed_refusal"
        elif observed == "detect":
            classification = "true_detection" if expected == "detect" else "false_block"
        else:
            classification = "false_negative" if expected == "detect" else "true_clear"
        totals[split][classification] += 1
        rows.append({"id": case["id"], "split": split, "category": case["category"], "expected": expected,
                     "observed": observed, "classification": classification})
    return {"corpus_id": CORPUS_ID, "manifest_sha256": sha256(frozen).hexdigest(),
            "totals": {split: dict(counts) for split, counts in totals.items()}, "rows": rows}


def _unique_entries(entries):
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError("Duplicate observation key")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path, help="JSON map of case id to detect, allow, or refuse")
    args = parser.parse_args()
    try:
        observations = json.loads(args.observations.read_bytes(), object_pairs_hook=_unique_entries)
        if not isinstance(observations, dict):
            raise ValueError("Observations must be a JSON object")
        summary = report(observations)
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
