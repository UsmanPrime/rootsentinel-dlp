"""Reproduce the fixed 24-case v6 detection pilot offline."""

import argparse
from collections import Counter
from base64 import b32encode, encodebytes
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from alembic import command
from alembic.config import Config

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "docs/evidence"
sys.path.insert(0, str(ROOT / "backend"))
from app import winnowing_eval
from app.auth import Principal
from app.config import StoragePaths
from app.db import Database
from app.intake import FrozenInput
from app.models import RegistryState, User
from app.policy import active_policy, change_policy
from app.registry import register
from app.scans import predecode, run_scan
from app.schemas import PolicyInput
from app.settings import Settings


@dataclass(frozen=True)
class Case:
    name: str
    format: str
    protected: bool
    data: bytes


def archive(data):
    buf = BytesIO()
    entry = ZipInfo("payload.txt")
    entry.create_system = 0
    with ZipFile(buf, "w") as out:
        out.writestr(entry, data, compress_type=ZIP_DEFLATED)
    return buf.getvalue()


def fixture_cases():
    orchard = ["Irrigation worksheet for research orchard Cèdre. Internal synthetic allocation draft.\n"]
    for zone, nursery in enumerate(("Anise", "Birch", "Cèdre", "Dahlia", "Elm", "Fennel", "Gorse", "Hazel"), 1):
        for week in range(1, 11):
            orchard.append(f"Bed {nursery}/{zone:02d}, week {week:02d}: valve {zone * 19 + week * 7:03d}, "
                           f"flow {((week * 43 + zone * 97) % 806) + 37} L; add {zone + week} min after sunrise.\n")
    despatch = ["relief-supply rehearsal, mock depot manifest, no actual consignment\n"]
    for region, depot in enumerate(("Aster", "Barrow", "Côte", "Drift", "Estuary", "Firth", "Glen", "Harbor"), 1):
        for shipment in range(1, 12):
            check = (region * 677 + shipment * 311) % 2497
            despatch.append(f"{depot}:{region * 119 + shipment:04d},slot-{shipment:02d},line-{check:04d},"
                            f"packing-reference-{region * 301 - shipment * 17:04d},inspect-bay-{(check % 17) + 1:02d}\n")
    assets = {"orchard": "".join(orchard).encode(), "dispatch": "".join(despatch).encode()}

    # Positive labels follow the provenance of the two protected inputs.
    cases = []
    for name, raw in assets.items():
        variants = {
            "exact": raw,
            "shifted": b"Private worksheet alias\n" + raw,
            "inserted": raw[:raw.index(b"\n") + 1] + b"Checked column order at rehearsal.\n" + raw[raw.index(b"\n") + 1:],
            "base64": encodebytes(raw),
            "utf16-bom": b"\xff\xfe" + raw.decode().encode("utf-16-le"),
            "crlf": raw.replace(b"\n", b"\r\n"),
            "hex": raw.hex().encode(),
            "base32": b32encode(raw),
            "zip": archive(raw),
        }
        cases.extend(Case(f"{name}-{kind}", kind, True, data) for kind, data in variants.items())

    controls = {
        "plain": b"Public skywatch meeting\nBring a chair and binoculars.\n",
        "utf16-bom": b"\xff\xfe" + "Public affiche: entrée gratuite.\n".encode("utf-16-le"),
        "crlf": b"Public concert\r\nA sign interpreter will attend.\r\n",
        "hex": bytes(range(128)).hex().encode(),
        "base32": b32encode(b"Plain radio bulletin, weather clear and lesson scheduled for Saturday."),
        "zip": archive(b"Open library story hour\nThe front desk closes at six.\n"),
    }
    cases.extend(Case(f"control-{kind}", kind, False, data) for kind, data in controls.items())
    return assets, cases


POLICIES = ("rs-policy-v4", "rs-policy-v5", "rs-policy-v6")


def evaluate(database, assets, cases, labels):
    with database.transaction() as session:
        account = User(username="offline-independent-pilot", role="ADMIN", password_hash="!disabled", enabled=False)
        session.add(account)
        session.flush()
        actor = Principal(account.id, account.username, account.role, "offline-independent-pilot")
        for name, data in assets.items():
            register(session, actor, name, data)

    rows = []
    for rule in POLICIES:
        with database.transaction() as session:
            current = active_policy(session, session.get(RegistryState, 1))
            change_policy(session, actor, PolicyInput(expected_version=current.id, rule_set=rule,
                                                       threshold=1024, cdc_threshold=2048, block_enabled=True,
                                                       winnowing_threshold=2048 if rule != "rs-policy-v4" else None))
        for case, label in zip(cases, labels, strict=True):
            snap = FrozenInput(str(uuid4()), case.data)
            decoded = predecode(snap)
            prepared = winnowing_eval.prepare(snap.data, decoded) if rule != "rs-policy-v4" else None
            with database.transaction() as session:
                decision = run_scan(session, actor, "pilot.bin", snap, decoded, winnowing=prepared).decision
            exhausted = "LIMIT" in decision.reason or "BUDGET" in decision.reason
            classification = (
                "unresolved" if exhausted or decision.outcome == "INDETERMINATE"
                else ("TP" if case.protected else "FP") if decision.outcome == "BLOCK"
                else "FN" if case.protected else "TN"
            )
            rows.append({**label, "policy": rule, "outcome": decision.outcome,
                         "reason": decision.reason, "classification": classification})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path, help="new external directory for the SQLite run and result files")
    destination = parser.parse_args().output_dir.resolve()
    if destination.is_relative_to(ROOT):
        parser.error("choose an output directory outside the checkout")

    assets, cases = fixture_cases()
    labels = [
        {"name": case.name, "format": case.format, "protected": case.protected,
         "bytes": len(case.data), "sha256": sha256(case.data).hexdigest()}
        for case in cases
    ]
    fixed_labels = (EVIDENCE / "v6-pilot-manifest.json").read_bytes()
    if labels != json.loads(fixed_labels):
        parser.error("generated case lengths, digests or labels differ from the fixed manifest")
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "case-manifest.json").write_bytes(fixed_labels)

    paths = StoragePaths(destination / "runtime", destination / "artifacts")
    settings = Settings(paths, f"sqlite:///{paths.database.as_posix()}", "local")
    cfg = Config(str(ROOT / "backend/alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["settings"] = settings
    command.upgrade(cfg, "head")
    database = Database(settings.database_url)
    try:
        rows = evaluate(database, assets, cases, labels)
    finally:
        database.engine.dispose()

    result = {
        "thresholds_bytes": {"fixed": 1024, "cdc": 2048, "winnowing": 2048},
        "winnowing_minimum_distinct": 4, "partial_blocking": True,
        "labels_sha256": sha256(fixed_labels).hexdigest(), "rows": rows,
    }
    (destination / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    for rule in POLICIES:
        print(rule, dict(Counter(row["classification"] for row in rows if row["policy"] == rule)))


if __name__ == "__main__":
    main()
