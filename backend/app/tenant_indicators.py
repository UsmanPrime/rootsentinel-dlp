"""Immutable tenant indicator backfill and bounded indexed lookup."""

from collections import defaultdict

from sqlalchemy import ForeignKeyConstraint, Index, String, func, select
from sqlalchemy.orm import Mapped, mapped_column

from . import canaries, source_fingerprints as source, winnowing
from .crypto import fingerprint_bytes
from .crypto.cdc import cdc_chunks
from .db import Base
from .enterprise_inspect import _repaired_candidates
from .enterprise_jobs import Organization, ScanResult, TenantAsset
from .errors import DomainError, Indeterminate
from .policy import DEFAULT_WINNOWING_THRESHOLD, MIN_WINNOWING_DIGESTS
from .profiles import merged
from .winnowing_match import for_registry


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
            if len(tokens) < source.MIN_DISTINCT or not fingerprint.structures:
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


def _lookup(query, session, keys, charge, check_time):
    groups = defaultdict(lambda: defaultdict(set))
    for name, values in keys.items():
        digests = sorted(values)
        for start in range(0, len(digests), 256):
            check_time()
            batch = digests[start:start + 256]
            charge(work=len(batch))
            rows = session.execute(query.where(TenantIndicator.kind == name,
                                               TenantIndicator.digest.in_(batch)).limit(1025)).all()
            if len(rows) > 1024:
                raise Indeterminate("INDICATOR_LOOKUP_EXHAUSTED")
            charge(evidence=len(rows))
            for asset, kind, digest in rows:
                groups[asset][kind].add(digest)
    return groups


def match_indicators(session, tenant, views, charge, check_time, required_source):
    query = select(TenantIndicator.asset_id, TenantIndicator.kind, TenantIndicator.digest).join(
        TenantAsset, (TenantAsset.tenant_id == TenantIndicator.tenant_id) & (TenantAsset.id == TenantIndicator.asset_id),
    ).where(TenantIndicator.tenant_id == tenant, TenantAsset.retired.is_(False))
    ready = bool(session.execute(query.where(TenantIndicator.kind == "TOKEN").limit(1)).first())
    byte_profile_ready = bool(session.execute(query.where(TenantIndicator.kind == "WINNOW").limit(1)).first())
    cdc_ready = bool(session.execute(query.where(TenantIndicator.kind == "CDC").limit(1)).first())
    seen = set()
    for view in views:
        check_time()
        if view.provenance.sha256 in seen:
            continue
        seen.add(view.provenance.sha256)
        data = view.data
        charge(work=len(data))
        tokens = set(_repaired_candidates(data, charge))
        for candidate in canaries.PATTERN.finditer(data):
            charge(evidence=1)
            tokens.add(candidate.group())
        canary_hits = _lookup(query, session, {"CANARY": {canaries.token_hash(token) for token in tokens}}, charge, check_time)
        if canary_hits:
            return ScanResult("BLOCK", min(canary_hits), view_id=view.provenance.id)
        if cdc_ready:
            charge(work=len(data) * 4)
            chunks = cdc_chunks(data)
            keys = {chunk.sha256 for chunk in chunks}
            groups = _lookup(query, session, {"CDC": keys}, charge, check_time)
            for identifier, hits in sorted(groups.items()):
                selected = hits["CDC"]
                charge(work=len(chunks))
                if len(selected) >= 2 and sum(chunk.length for chunk in chunks if chunk.sha256 in selected) >= 2048:
                    return ScanResult("BLOCK", identifier, view_id=view.provenance.id)
        if byte_profile_ready:
            charge(work=len(data) * 4)
            byte_keys = winnowing.fingerprint(data)
            groups = _lookup(query, session, {"WINNOW": byte_keys.spans}, charge, check_time)
            for identifier, hits in sorted(groups.items()):
                coverage_keys = hits["WINNOW"]
                if len(coverage_keys) < MIN_WINNOWING_DIGESTS:
                    continue
                charge(evidence=sum(len(byte_keys.spans[key]) for key in coverage_keys))
                runs = merged(span for key in coverage_keys for span in byte_keys.spans[key])
                if sum(end - start for start, end in runs) >= DEFAULT_WINNOWING_THRESHOLD:
                    return ScanResult("BLOCK", identifier, view_id=view.provenance.id)
            check_time()
        declared = view.provenance.id in required_source
        if not declared and not (ready and source.looks_like_python(data)):
            continue
        charge(work=len(data) * 8)
        candidate = source.fingerprint(data)
        groups = _lookup(query, session, {"TOKEN": {window.digest for window in candidate.windows},
                                         "AST": candidate.structures}, charge, check_time)
        for identifier, digests in sorted(groups.items()):
            charge(work=len(candidate.windows))
            match = source.match(candidate, digests["TOKEN"], digests["AST"])
            if match.structural_matches and match.qualifies(candidate.tokens):
                return ScanResult("BLOCK", identifier, view_id=view.provenance.id)
    return None
