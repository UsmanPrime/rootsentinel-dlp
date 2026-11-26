"""Deterministic SYNTHETIC sample content for the hosted seed assets. Nothing here is real source code.

``source_sample`` is source-shaped text with enough variety for content-defined chunking to find cut points.
The interface builds the same bytes in ``frontend/src/api.ts`` (fixture "source"); a test on each side pins
the SHA-256 below, so the two generators cannot drift apart.
"""
from functools import cache
from hashlib import sha256

from sqlalchemy import and_, or_, select

from .errors import Indeterminate
from .models import Asset, AssetVersion
SOURCE_SAMPLE_SHA256 = "80d5bd83e3aedc3f3c183f950d7e8233b13c511bb0e1202080cde6747713939e"
SOURCE_SAMPLE_STEPS = 56


def _xorshift32(state: int) -> int:
    state ^= (state << 13) & 0xFFFFFFFF
    state ^= state >> 17
    state ^= (state << 5) & 0xFFFFFFFF
    return state


def source_sample() -> bytes:
    lines = ["# SYNTHETIC RootSentinel demo source sample: pricing/quote_engine.py\n",
             "# Generated deterministically. Not real intellectual property.\n"]
    state = 0x52535344
    for step in range(SOURCE_SAMPLE_STEPS):
        words = []
        for _ in range(4):
            state = _xorshift32(state)
            words.append(f"{state:08x}")
        lines.append(f"\ndef quote_engine_step_{step}(value):\n    # synthetic rule {words[0]}\n"
                     f"    return (value * 0x{words[1]} + 0x{words[2]}) % 0x{words[3]}\n")
    return "".join(lines).encode("ascii")


def protected_sample() -> bytes:
    """The first seed. Repetitive on purpose: it has one content-defined chunk (see docs/detection-spec.md)."""
    return b"SYNTHETIC-PROTECTED-" * 128


@cache
def seed_manifests():
    return tuple((label, len(data), sha256(data).hexdigest()) for label, data in (
        ("synthetic-protected-sample", protected_sample()),
        ("synthetic-source-sample", source_sample()),
    ))


def seed_content():
    return or_(*(and_(Asset.label == label, AssetVersion.file_size == size, AssetVersion.file_sha256 == digest)
                 for label, size, digest in seed_manifests()))


def visitor_scope(s):
    return (Asset.synthetic.is_(True), seed_content()) if s.info.get("synthetic_only") else ()


def require_consistent_seeds(s):
    if s.scalar(select(Asset.id).outerjoin(AssetVersion, and_(
        AssetVersion.asset_id == Asset.id, Asset.current_version == AssetVersion.number,
    )).where(
        Asset.synthetic.is_(True), Asset.retired.is_(False), or_(AssetVersion.id.is_(None), ~seed_content()),
    ).limit(1)):
        raise Indeterminate("VISITOR_FIXTURES_UNAVAILABLE")
