"""Shared helpers of the rs-policy-v4 tests: the registered protected files, the synthetic canary and scans."""
from pathlib import Path
import sys

from sqlalchemy import select

from app.canaries import SYNTHETIC_LABEL, SYNTHETIC_TOKEN, token_hash
from app.models import CanaryToken
from app.policy import RULE_SET_V3, RULE_SET_V4

from .test_profiles import add, scan, use_rule_set

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import base64_fixtures  # noqa: E402
from fixtures import synthetic_inputs  # noqa: E402

PLAIN = synthetic_inputs()
PROTECTED = base64_fixtures.PROTECTED
FIXTURES = base64_fixtures.all_fixtures()


def register_protected(system, names=PROTECTED):
    """The five protected test files of fixtures/manifest.json, each as a protected asset."""
    for name in names:
        add(system, f"protected-{name}", PLAIN[name])


def add_canary(system, token=SYNTHETIC_TOKEN, synthetic=True):
    _, db, actors, _ = system
    with db.transaction() as s:
        if s.scalar(select(CanaryToken.id).where(CanaryToken.token_hash == token_hash(token))) is None:
            s.add(CanaryToken(label=SYNTHETIC_LABEL if synthetic else "decoy-one", token_hash=token_hash(token),
                              synthetic=synthetic, created_by=actors["admin"].id))


def _carry(system, rule_set, values):
    """Change the rule set and keep the active policy's thresholds and switch unless a value is given."""
    from app.models import RegistryState
    from app.policy import active_policy
    _, db, _, _ = system
    with db.transaction() as s:
        current = active_policy(s, s.get(RegistryState, 1))
        kept = {"threshold": current.threshold, "block_enabled": current.block_enabled}
        if current.cdc_threshold is not None:
            kept["cdc_threshold"] = current.cdc_threshold
    return use_rule_set(system, rule_set, **{**kept, **values})


def use_v3(system, **values):
    return _carry(system, RULE_SET_V3, values)


def use_v4(system, **values):
    return _carry(system, RULE_SET_V4, values)


def decoded(result):
    """The decoded evidence entries of a scan: those that carry the encoding field."""
    return [e for e in result.detection.profiles if e.encoding is not None]


def segment_entries(result):
    return [e for e in decoded(result) if not e.encoding.aggregate]


def aggregate_entries(result):
    return [e for e in decoded(result) if e.encoding.aggregate]


