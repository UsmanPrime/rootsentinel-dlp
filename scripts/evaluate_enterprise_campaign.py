"""Evaluate one frozen synthetic split against an opt-in enterprise policy."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from alembic import command
from alembic.config import Config

from evaluate_enterprise import MANIFEST, corpus, manifest_bytes, observe_decision

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app import winnowing_eval
from app.auth import Principal
from app.canaries import PATTERN, token_hash
from app.config import StoragePaths
from app.db import Database
from app.intake import FrozenInput
from app.models import CanaryToken, RegistryState, User
from app.policy import RULE_SET_V7, RULE_SET_V8, active_policy, change_policy
from app.registry import register
from app.scans import predecode, run_scan
from app.schemas import PolicyInput
from app.settings import Settings


def _verify_freeze(expected):
    if expected is None or re.fullmatch(r"[0-9a-f]{40}", expected) is None:
        raise ValueError("Held-out evaluation requires --frozen-commit with the full frozen SHA")
    actual = subprocess.check_output(("git", "rev-parse", "HEAD"), cwd=ROOT, text=True).strip()
    tracked = ("backend/app", "backend/migrations", "fixtures/enterprise-e1-manifest.json",
               "scripts/evaluate_enterprise.py", "scripts/evaluate_enterprise_campaign.py")
    status = subprocess.check_output(("git", "status", "--porcelain=v1", "--untracked-files=all", "--", *tracked),
                                     cwd=ROOT, text=True)
    if actual != expected or status:
        raise ValueError("Check out the frozen commit with clean evaluation and implementation paths")


def _evaluate(settings, rule, sources, cases):
    cfg = Config(str(ROOT / "backend/alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "backend/migrations"))
    cfg.attributes["settings"] = settings
    command.upgrade(cfg, "head")
    database = Database(settings.database_url)
    try:
        with database.transaction() as session:
            account = User(username="enterprise-evaluation", role="ADMIN", password_hash="!disabled", enabled=False)
            session.add(account)
            session.flush()
            actor = Principal(account.id, account.username, account.role, "enterprise-evaluation")
            for name, _, kind, raw in sources:
                if kind == "protected":
                    register(session, actor, name, raw)
                elif kind == "canary":
                    candidate = PATTERN.search(raw)
                    if candidate is None:
                        raise ValueError("Synthetic canary fixture has no token")
                    session.add(CanaryToken(label=name, token_hash=token_hash(candidate.group()),
                                            synthetic=True, created_by=actor.id))
            current = active_policy(session, session.get(RegistryState, 1))
            change_policy(session, actor, PolicyInput(expected_version=current.id, rule_set=rule), enterprise_enabled=True)
        counts = defaultdict(Counter)
        for case in cases:
            snap = FrozenInput(str(uuid4()), case.data)
            decoded = predecode(snap)
            prepared = winnowing_eval.prepare(snap.data, decoded)
            with database.transaction() as session:
                decision = run_scan(session, actor, "synthetic.bin", snap, decoded, winnowing=prepared,
                                    enterprise_enabled=True).decision
            observed = observe_decision(decision.outcome, decision.reason)
            counts[case.category][f"expected_{case.expected}_observed_{observed}"] += 1
        return counts
    finally:
        database.engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path, help="existing external private development directory")
    parser.add_argument("--split", choices=("development", "held_out"), default="development")
    parser.add_argument("--policy", choices=(RULE_SET_V7, RULE_SET_V8), default=RULE_SET_V7)
    parser.add_argument("--frozen-commit")
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    if not scratch.is_dir() or scratch.is_relative_to(ROOT):
        parser.error("choose an existing scratch directory outside the checkout")
    if args.split == "held_out":
        try:
            _verify_freeze(args.frozen_commit)
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            parser.error(str(error))
    frozen = MANIFEST.read_bytes()
    if frozen != manifest_bytes():
        parser.error("the generated corpus and frozen labels differ")
    sources, cases = corpus()
    selected = [row for row in sources if row[1] == args.split]
    source_ids = {row[0] for row in selected}
    with TemporaryDirectory(prefix="enterprise-eval-", dir=scratch) as directory:
        paths = StoragePaths(Path(directory) / "runtime", Path(directory) / "artifacts")
        settings = Settings(paths, f"sqlite:///{paths.database.as_posix()}", "local")
        counts = _evaluate(settings, args.policy, selected, (case for case in cases if case.source_id in source_ids))
    print(json.dumps({"manifest_sha256": sha256(frozen).hexdigest(), "split": args.split,
                      "policy": args.policy, "categories": counts}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
