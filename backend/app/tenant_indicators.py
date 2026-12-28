"""Immutable tenant indicator backfill and bounded indexed lookup."""

from bisect import bisect_right
from collections import defaultdict
from itertools import accumulate
from typing import NamedTuple

from sqlalchemy import ForeignKeyConstraint, Index, String, func, select
from sqlalchemy.orm import Mapped, mapped_column

from . import canaries, source_fingerprints as source, winnowing
from .crypto import fingerprint_bytes
from .crypto.cdc import cdc_chunks
from .db import Base
from .enterprise_inspect import _repaired_candidates, covered_bytes_needed
from .enterprise_jobs import Organization, ScanResult, TenantAsset
from .errors import DomainError, Indeterminate
from .policy import DEFAULT_WINNOWING_THRESHOLD, MIN_WINNOWING_DIGESTS
from .profiles import merged
from .winnowing_match import for_registry

LOOKUP_BATCH = 256
ROW_LIMIT = 16_384


class TenantIndicator(Base):
    __tablename__ = "enterprise_tenant_indicators"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    kind: Mapped[str] = mapped_column(String(12), primary_key=True)
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "asset_id"), ("enterprise_assets.tenant_id", "enterprise_assets.id")),
        Index("ix_enterprise_indicator_lookup", "tenant_id", "kind", "digest"),
    )


def backfill(jobs, tenant, actor, asset_id, raw, kind):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        jobs._authorize(s, tenant, actor, ("TENANT_ADMIN",))
    try:
        if kind == "python":
            fingerprint = source.fingerprint(raw)
            tokens = {window.digest for window in fingerprint.windows}
            if len(tokens) < source.MIN_DISTINCT:
                raise Indeterminate("SOURCE_PROFILE_UNREADY")
            indicators = {("TOKEN", digest) for digest in tokens} | {("AST", digest) for digest in fingerprint.structures}
            families = ("TOKEN", "AST")
        elif kind == "canary" and canaries.PATTERN.fullmatch(raw):
            indicators = {("CANARY", canaries.token_hash(raw))}
            families = ("CANARY",)
        elif kind == "winnowing":
            keys = for_registry(raw)
            if len(keys) < MIN_WINNOWING_DIGESTS:
                raise Indeterminate("WINNOWING_PROFILE_UNREADY")
            indicators = {("WINNOW", digest) for digest in keys}
            families = ("WINNOW",)
        elif kind == "cdc":
            keys = {chunk.sha256 for chunk in cdc_chunks(raw)}
            if len(keys) < 2:
                raise Indeterminate("CDC_PROFILE_UNREADY")
            indicators = {("CDC", digest) for digest in keys}
            families = ("CDC",)
        else:
            raise Indeterminate("INDICATOR_UNSUPPORTED")
        committed = fingerprint_bytes(raw).manifest
    except Indeterminate as error:
        raise DomainError(error.code, 422) from None
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        if not jobs._tenant_lock(s, tenant):
            raise DomainError("NOT_FOUND", 404)
        jobs._authorize(s, tenant, actor, ("TENANT_ADMIN",))
        asset = s.get(TenantAsset, (tenant, asset_id))
        if asset is None or asset.retired:
            raise DomainError("NOT_FOUND", 404)
        if (asset.sha256, asset.merkle_root, asset.size) != (committed.file_sha256, committed.merkle_root, committed.file_size):
            raise DomainError("ORIGINAL_COMMITMENT_MISMATCH", 409)
        prior = set(s.execute(select(TenantIndicator.kind, TenantIndicator.digest).where(
            TenantIndicator.tenant_id == tenant, TenantIndicator.asset_id == asset_id,
            TenantIndicator.kind.in_(families))).all())
        if prior and prior != indicators:
            raise DomainError("INDICATOR_PROFILE_CONFLICT", 409)
        org = s.get(Organization, tenant)
        if not prior:
            used = s.scalar(select(func.count()).select_from(TenantIndicator).where(TenantIndicator.tenant_id == tenant))
            if used + len(indicators) > winnowing.MAX_REGISTRY_KEYS:
                raise DomainError("INDICATOR_REGISTRY_LIMIT", 409)
            s.add_all(TenantIndicator(tenant_id=tenant, asset_id=asset_id, kind=name, digest=digest)
                      for name, digest in sorted(indicators))
            org.registry_revision += 1
        return {"asset_id": asset_id, "ready": True, "registry_revision": org.registry_revision}


class Pieces:
    """Which decoded results belong to which Base64 run of a view. One file in several values has too little in each of them."""

    def __init__(self):
        self.views = {}  # digest of the searched view: its identifier and the digests of the results of each run
        self.pools = {}  # digest of a view that small results share: the size and digest of each of them in their order


class Part(NamedTuple):
    covered: int
    digests: frozenset
    runs: int = 1


def _together(pieces, found, charge):
    """For each searched view, what its runs contain of each asset together. A run counts with its best result, which can
    itself consist of runs."""
    totals = {}

    def walk(digest):  # a result is shorter than its run, and the depth of the views is limited
        if digest not in pieces.views or digest in totals:
            return totals.get(digest, {})
        runs, total = pieces.views[digest][1], {}
        for alternatives in runs:
            best = {}
            for result in alternatives:
                for option in (found.get(result, {}), walk(result)):
                    charge(work=len(option))
                    for asset, part in option.items():
                        if asset not in best or (part.covered, len(part.digests)) > (best[asset].covered, len(best[asset].digests)):
                            best[asset] = part
            for asset, part in best.items():
                old = total.get(asset)
                charge(work=len(part.digests))
                total[asset] = part if old is None else Part(old.covered + part.covered, old.digests | part.digests, old.runs + part.runs)
        totals[digest] = total
        return total

    for digest in pieces.views:
        walk(digest)
    return totals


def _part(hits):
    hits = list(hits)
    return Part(sum(end - start for start, end in merged(span for span, _ in hits)), frozenset(key for _, key in hits))


def _enough(kind, part, transform_id=None):
    if kind == "CDC":
        return len(part.digests) >= 2 and part.covered >= DEFAULT_WINNOWING_THRESHOLD
    return len(part.digests) >= MIN_WINNOWING_DIGESTS and part.covered >= covered_bytes_needed(transform_id, DEFAULT_WINNOWING_THRESHOLD)


def _lookup(query, session, keys, charge, check_time):
    groups, remaining = defaultdict(lambda: defaultdict(set)), ROW_LIMIT
    for name, values in keys.items():
        digests = sorted(values)
        for start in range(0, len(digests), LOOKUP_BATCH):
            check_time()
            batch = digests[start:start + LOOKUP_BATCH]
            rows = session.execute(query.where(TenantIndicator.kind == name,
                                               TenantIndicator.digest.in_(batch)).limit(remaining + 1)).all()
            charge(work=len(batch) + len(rows))
            remaining -= len(rows)
            if remaining < 0:
                raise Indeterminate("INDICATOR_LOOKUP_EXHAUSTED")
            for asset, kind, digest in rows:
                groups[asset][kind].add(digest)
    return groups


def match_indicators(session, tenant, views, charge, check_time, required_source, pieces):
    query = select(TenantIndicator.asset_id, TenantIndicator.kind, TenantIndicator.digest).join(
        TenantAsset, (TenantAsset.tenant_id == TenantIndicator.tenant_id) & (TenantAsset.id == TenantIndicator.asset_id),
    ).where(TenantIndicator.tenant_id == tenant, TenantAsset.retired.is_(False))

    def ready(kind):
        return bool(session.execute(query.where(TenantIndicator.kind == kind).limit(1)).first())

    def parts(kind, sha, data):
        """Find what a view, and each result in a view that small results share, has of each asset."""
        charge(work=len(data) * 4)
        places = defaultdict(list)
        if kind == "CDC":
            for chunk in cdc_chunks(data):
                places[chunk.sha256].append((chunk.offset, chunk.offset + chunk.length))
        else:
            places = winnowing.fingerprint(data).spans
        ends = list(accumulate(size + 1 for size, _ in pieces.pools.get(sha, ())))
        result = found[kind][sha] = {}
        for asset, hits in _lookup(query, session, {kind: places}, charge, check_time).items():
            charge(work=sum(len(places[key]) for key in hits[kind]))
            result[asset] = _part((span, key) for key in hits[kind] for span in places[key])
            single = defaultdict(list)
            for key in hits[kind] if ends else ():
                for span in places[key]:
                    number = bisect_right(ends, span[0])
                    if span[1] < ends[number]:
                        single[number].append((span, key))
            for number, spans in single.items():
                found[kind].setdefault(pieces.pools[sha][number][1], {})[asset] = _part(spans)
        return result

    kinds = [kind for kind in ("CDC", "WINNOW") if ready(kind)]
    found, unique = {kind: {} for kind in kinds}, {}
    for view in views:
        unique.setdefault(view.provenance.sha256, view)
    for sha, view in unique.items():
        check_time()
        data = view.data
        charge(work=len(data))
        tokens = set(_repaired_candidates(data, charge))
        for candidate in canaries.PATTERN.finditer(data):
            charge(evidence=1)
            tokens.add(candidate.group())
        canary_hits = _lookup(query, session, {"CANARY": {canaries.token_hash(token) for token in tokens}}, charge, check_time)
        if canary_hits:
            return ScanResult("BLOCK", min(canary_hits), view_id=view.provenance.id)
        for kind in kinds:
            check_time()
            for asset, part in sorted(parts(kind, sha, data).items()):
                if _enough(kind, part, view.provenance.transform_id):
                    return ScanResult("BLOCK", asset, view_id=view.provenance.id)
    for kind in kinds:
        check_time()
        for sha, total in _together(pieces, found[kind], charge).items():
            for asset, part in sorted(total.items()):
                if part.runs > 1 and _enough(kind, part):
                    return ScanResult("BLOCK", asset, view_id=pieces.views[sha][0])
    compared = ready("TOKEN")
    for view in unique.values():
        check_time()
        declared = view.provenance.id in required_source
        if not declared and not (compared and source.looks_like_python(view.data)):
            continue
        charge(work=len(view.data) * 8)
        candidate = source.fingerprint(view.data) if declared else source.fingerprint_text(view.data)
        if candidate is None:
            continue
        groups = _lookup(query, session, {"TOKEN": {window.digest for window in candidate.windows},
                                         "AST": candidate.structures}, charge, check_time)
        for identifier, digests in sorted(groups.items()):
            charge(work=len(candidate.windows))
            if source.match(candidate, digests["TOKEN"], digests["AST"]).qualifies(candidate.tokens):
                return ScanResult("BLOCK", identifier, view_id=view.provenance.id)
    return None
