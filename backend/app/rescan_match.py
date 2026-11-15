"""Match many decoded layers against the registry with a constant number of queries.

The per-layer matchers (``detection.detect``, the content-defined matcher in ``profiles`` and ``canaries.scan``)
each cost several queries, and an upload can hold tens of thousands of decoded segments. This module collects the
keys of all layers (exact size and SHA-256, fixed chunk keys, content-defined chunk hashes, canary candidate
hashes), fetches the matching registry rows in one query per kind under the same scope filters (a visitor's scan
sees synthetic assets and the synthetic canary only), and then builds each layer's evidence in memory.

The result for a layer is the same as the per-layer matchers give for that layer's bytes: same matches, same
intervals, same versions. tests/test_rescan_match.py compares the two on every fixture. The original upload does
not go through this module: it keeps the unchanged per-layer path.
"""
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256

from sqlalchemy import String, any_, bindparam, select
from sqlalchemy.dialects.postgresql import ARRAY

from . import canaries, detection
from .crypto import PROFILE_ID, cdc, fingerprint_bytes
from .crypto.models import CHUNK_SIZE
from .errors import Indeterminate
from .models import Asset, AssetCdcChunk, AssetChunk, AssetVersion, CanaryToken
from .profiles import CDC_ID, FIXED_ID, merged, synthetic_scope
from .schemas import Coverage, MatchView, ProfileEvidence, ProfileMatch

# Rows fetched for all layers together. The per-layer limits of the per-layer matchers still apply to each layer.
BATCH_ROW_LIMIT = 400000
SQLITE_BINDS = 900


@dataclass(frozen=True, slots=True)
class LayerKeys:
    size: int
    sha256: str
    fixed: tuple[tuple[int, int, str], ...]        # (index, length, sha256) of the fixed 1,024-byte chunks
    cdc: tuple[tuple[int, int, str], ...]          # (offset, length, sha256) of the content-defined chunks
    candidates: dict                               # canary-shaped strings: bytes -> start offsets


def layer_keys(data: bytes) -> LayerKeys:
    """The lookup keys of one layer. Content up to one chunk of a profile is that profile's single chunk, whose
    hash is the hash of the whole content; larger content goes through the profile's own chunking code."""
    size = len(data)
    if size <= CHUNK_SIZE:
        digest = sha256(data).hexdigest()
        fixed = ((0, size, digest),) if size else ()
    else:
        fingerprint = fingerprint_bytes(data)
        digest = fingerprint.manifest.file_sha256
        fixed = tuple((c.index, c.length, c.sha256) for c in fingerprint.chunks)
    if size <= cdc.MIN_SIZE:
        content = ((0, size, digest),) if size else ()
    else:
        content = tuple((c.offset, c.length, c.sha256) for c in cdc.cdc_chunks(data))
    candidates: dict = {}
    if b"RSC1-" in data:
        for found in canaries.PATTERN.finditer(data):
            candidates.setdefault(found.group(), []).append(found.start())
            if len(candidates) > canaries.MAX_CANDIDATES:
                raise Indeterminate("EVIDENCE_LIMIT")
    return LayerKeys(size, digest, fixed, content, candidates)


@dataclass(frozen=True, slots=True)
class Rows:
    exact: dict          # sha256 -> [(version_id, asset_id, file_size)]
    fixed: dict          # sha256 -> [(version_id, index, length, asset_id)]
    cdc: dict            # sha256 -> [(version_id, asset_id, length)]
    canary: dict         # token hash -> canary id


def _fetch(s, column, keys, build):
    """Run ``build(predicate)`` for the keys. On PostgreSQL the keys are one array parameter, so the number of
    round trips does not depend on the number of keys. SQLite limits the bound variables of a statement, so
    there the keys go in batches of SQLITE_BINDS."""
    keys = sorted(keys)
    if not keys:
        return []
    remaining = BATCH_ROW_LIMIT + 1
    if s.get_bind().dialect.name == "postgresql":
        predicate = column == any_(bindparam("keys", keys, type_=ARRAY(String(64))))
        rows = s.execute(build(predicate).limit(remaining)).all()
    else:
        rows = []
        for start in range(0, len(keys), SQLITE_BINDS):
            rows.extend(s.execute(build(column.in_(keys[start:start + SQLITE_BINDS])).limit(remaining - len(rows))).all())
            if len(rows) >= remaining:
                break
    if len(rows) > BATCH_ROW_LIMIT:
        raise Indeterminate("EVIDENCE_LIMIT")
    return rows


def fetch_rows(s, layers: list[LayerKeys]) -> Rows:
    exact_keys = {k.sha256 for k in layers}
    fixed_keys = {c[2] for k in layers for c in k.fixed}
    cdc_keys = {c[2] for k in layers for c in k.cdc}
    canary_keys = {canaries.token_hash(token) for k in layers for token in k.candidates}
    live = (Asset.retired.is_(False), Asset.current_version == AssetVersion.number, *synthetic_scope(s))
    fixed_scope = (*live, AssetVersion.profile_id == PROFILE_ID)
    exact: dict = defaultdict(list)
    for version_id, asset_id, size, digest in _fetch(s, AssetVersion.file_sha256, exact_keys, lambda p: select(
            AssetVersion.id, AssetVersion.asset_id, AssetVersion.file_size, AssetVersion.file_sha256).join(Asset)
            .where(*fixed_scope, p).order_by(AssetVersion.id)):
        exact[digest].append((version_id, asset_id, size))
    fixed: dict = defaultdict(list)
    for version_id, index, length, digest, asset_id in _fetch(s, AssetChunk.sha256, fixed_keys, lambda p: select(
            AssetChunk.version_id, AssetChunk.index, AssetChunk.length, AssetChunk.sha256, AssetVersion.asset_id)
            .join(AssetVersion).join(Asset).where(*fixed_scope, p).order_by(AssetChunk.version_id, AssetChunk.index)):
        fixed[digest].append((version_id, index, length, asset_id))
    content: dict = defaultdict(list)
    for version_id, asset_id, digest, length in _fetch(s, AssetCdcChunk.sha256, cdc_keys, lambda p: select(
            AssetCdcChunk.version_id, AssetVersion.asset_id, AssetCdcChunk.sha256, AssetCdcChunk.length)
            .select_from(AssetCdcChunk).join(AssetVersion, AssetCdcChunk.version_id == AssetVersion.id)
            .join(Asset, AssetVersion.asset_id == Asset.id).where(*live, p).distinct()
            .order_by(AssetCdcChunk.version_id, AssetCdcChunk.sha256)):
        content[digest].append((version_id, asset_id, length))
    scope = (CanaryToken.synthetic.is_(True),) if s.info.get("synthetic_only") else ()
    canary = {digest: canary_id for canary_id, digest in _fetch(s, CanaryToken.token_hash, canary_keys, lambda p: select(
        CanaryToken.id, CanaryToken.token_hash).where(CanaryToken.revoked_at.is_(None), *scope, p))}
    return Rows(exact, fixed, content, canary)


# ------------------------------------------------------------------------------------------------ per layer
def fixed_matches(keys: LayerKeys, rows: Rows) -> list[MatchView]:
    """What ``detection.detect`` returns as ``matches`` for this layer's bytes."""
    grouped = {version: {"asset": asset, "exact": True, "blocks": []}
               for version, asset, size in rows.exact.get(keys.sha256, ()) if size == keys.size}
    if len(grouped) > detection.MAX_MATCHED_VERSIONS:
        raise Indeterminate("EVIDENCE_LIMIT")
    outbound = defaultdict(list)
    for index, length, digest in keys.fixed:
        outbound[(digest, length)].append(index)
    sources = defaultdict(list)          # (version, sha256, length) -> indices of the protected chunks
    references = 0
    for digest, length in outbound:
        for version, index, size, asset in rows.fixed.get(digest, ()):
            if size == length:
                references += 1
                sources[(version, digest, length)].append(index)
                grouped.setdefault(version, {"asset": asset, "exact": False, "blocks": []})
    if len(grouped) > detection.MAX_MATCHED_VERSIONS:
        raise Indeterminate("EVIDENCE_LIMIT")
    for (version, digest, length), indices in sorted(sources.items()):
        destinations = outbound[(digest, length)]
        references += len(destinations)
        grouped[version]["blocks"].append({"sha256": digest, "length": length,
                                           "source_indices": sorted(indices), "outbound_indices": destinations})
    if references > detection.MAX_REFERENCES:
        raise Indeterminate("EVIDENCE_LIMIT")
    matches = []
    for version, item in sorted(grouped.items()):
        intervals = sorted({(i * CHUNK_SIZE, i * CHUNK_SIZE + block["length"])
                            for block in item["blocks"] for i in block["outbound_indices"]})
        matched = sum(end - begin for begin, end in intervals)
        matches.append(MatchView(asset_id=item["asset"], version_id=version, exact=item["exact"],
            matched_bytes=matched, coverage=Coverage(numerator=matched, denominator=keys.size),
            intervals=intervals, blocks=sorted(item["blocks"], key=lambda b: (b["sha256"], b["length"]))))
    return matches


def cdc_evidence(keys: LayerKeys, rows: Rows) -> ProfileEvidence:
    """What the content-defined matcher returns for this layer's bytes."""
    chunks = keys.cdc
    outbound = defaultdict(list)
    for position, (offset, length, digest) in enumerate(chunks):
        outbound[digest].append(position)
    grouped: dict = {}
    references = 0
    for digest in sorted(outbound):
        for version, asset, length in rows.cdc.get(digest, ()):
            positions = [p for p in outbound[digest] if chunks[p][1] == length]
            references += 1 + len(positions)
            if references > detection.MAX_REFERENCES:
                raise Indeterminate("EVIDENCE_LIMIT")
            if not positions:
                continue
            grouped.setdefault(version, (asset, set()))[1].update(positions)
            if len(grouped) > detection.MAX_MATCHED_VERSIONS:
                raise Indeterminate("EVIDENCE_LIMIT")
    matches = []
    for version, (asset, positions) in sorted(grouped.items()):
        runs = merged((chunks[p][0], chunks[p][0] + chunks[p][1]) for p in positions)
        matched = sum(end - begin for begin, end in runs)
        matches.append(ProfileMatch(asset_id=asset, version_id=version, matched_bytes=matched, matched_chunks=len(positions),
            coverage=Coverage(numerator=matched, denominator=keys.size), intervals=runs))
    return ProfileEvidence(profile_id=CDC_ID, chunk_count=len(chunks), matches=matches)


def canary_evidence(keys: LayerKeys, rows: Rows) -> ProfileEvidence:
    """What ``canaries.scan`` returns for this layer's bytes."""
    by_hash = {canaries.token_hash(token): offsets for token, offsets in keys.candidates.items()}
    matches = []
    for digest in sorted(by_hash):
        canary_id = rows.canary.get(digest)
        if canary_id is None:
            continue
        offsets = sorted(by_hash[digest])
        matched = canaries.TOKEN_LENGTH * len(offsets)
        matches.append(ProfileMatch(asset_id=canary_id, version_id=canary_id, matched_bytes=matched, matched_chunks=len(offsets),
            coverage=Coverage(numerator=matched, denominator=keys.size),
            intervals=[(o, o + canaries.TOKEN_LENGTH) for o in offsets[:canaries.MAX_OFFSETS_SHOWN]]))
    matches.sort(key=lambda m: m.asset_id)
    return ProfileEvidence(profile_id=canaries.CANARY_ID, chunk_count=len(keys.candidates), matches=matches)


__all__ = ["FIXED_ID", "CDC_ID", "LayerKeys", "Rows", "layer_keys", "fetch_rows", "fixed_matches", "cdc_evidence", "canary_evidence"]
