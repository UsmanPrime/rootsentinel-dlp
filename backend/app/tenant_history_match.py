"""Explicitly activate signed fixed-profile anchors for current tenant commitments."""

from hashlib import sha256
import json

from sqlalchemy import Boolean, ForeignKeyConstraint, Index, String, select
from sqlalchemy.orm import Mapped, mapped_column

from .crypto import CHUNK_SIZE, PROFILE_ID, Chunk
from .crypto.merkle import tree_root
from .db import Base
from .enterprise_jobs import Organization, ScanResult, TenantAsset
from .errors import DomainError


PROFILE = "rs-enterprise-history-fixed-v1"
MIN_BYTES = CHUNK_SIZE * 4


class HistoryProfile(Base):
    __tablename__ = "enterprise_history_profiles"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    version_id: Mapped[str] = mapped_column(String(36))
    archive_id: Mapped[str] = mapped_column(String(36))
    anchor: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "asset_id"), ("enterprise_assets.tenant_id", "enterprise_assets.id")),
        Index("ix_enterprise_history_anchor", "tenant_id", "anchor"),
    )


def _records(archive, kind):
    scanned = 0
    for item in archive.artifacts.values():
        if item.kind != kind:
            continue
        _, raw = archive.capture(item.id)
        scanned += len(raw)
        if scanned > 16 * 1024 * 1024:
            raise DomainError("HISTORY_PROFILE_CAPACITY", 409)
        for line in raw.splitlines():
            yield json.loads(line)


def archive_profile(archive, asset, version):
    assets, versions = [], []
    for row in _records(archive, "registry-history"):
        record = row["row"]
        if row["table"] == "assets" and record["id"] == asset:
            assets.append(record)
        if row["table"] == "asset_versions" and record["id"] == version and record["asset_id"] == asset:
            versions.append(record)
    if len(assets) != 1 or len(versions) != 1:
        raise DomainError("HISTORY_VERSION_UNAVAILABLE", 409)
    asset_record, entry = assets[0], versions[0]
    if (asset_record["retired"] or asset_record["synthetic"] or asset_record["current_version"] != entry["number"]
            or entry["profile_id"] != PROFILE_ID or entry["file_size"] < MIN_BYTES):
        raise DomainError("HISTORY_VERSION_UNAVAILABLE", 409)
    chunks = []
    for row in _records(archive, "fingerprint-history"):
        c = row["row"]
        if row["table"] == "asset_chunks" and c["version_id"] == version:
            chunks.append(Chunk(c["index"], c["length"], c["sha256"]))
    chunks.sort(key=lambda c: c.index)
    size = entry["file_size"]
    if (len(chunks) != entry["chunk_count"] or len(chunks) != (size + CHUNK_SIZE - 1) // CHUNK_SIZE
            or any(c.index != index or c.length != min(CHUNK_SIZE, size - index * CHUNK_SIZE)
                   for index, c in enumerate(chunks)) or tree_root(chunks).hex() != entry["merkle_root"]):
        raise DomainError("HISTORY_PROFILE_UNREADY", 409)
    return entry, chunks[0].sha256


def _selected(version, enable, org):
    return dict(profile=PROFILE, legacy_version=version, enabled=enable, registry_revision=org.registry_revision)


def select_profile(jobs, tenant, actor, archive, asset, version, enable):
    from .tenant_registry import record, require_hold

    if archive.tenant != tenant:
        raise DomainError("NOT_FOUND", 404)
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        jobs._authorize(s, tenant, actor, ("TENANT_ADMIN",))
    try:
        entry, anchor = archive_profile(archive, asset, version) if enable else (None, None)
    except (ValueError, KeyError, TypeError):
        raise DomainError("HISTORY_PROFILE_UNREADY", 409) from None
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        if not jobs._tenant_lock(s, tenant):
            raise DomainError("NOT_FOUND", 404)
        jobs._authorize(s, tenant, actor, ("TENANT_ADMIN",))
        live = s.get(TenantAsset, (tenant, asset))
        row = s.get(HistoryProfile, (tenant, asset))
        if live is None or (not enable and row is None):
            raise DomainError("NOT_FOUND", 404)
        if enable and (live.retired or (live.sha256, live.merkle_root, live.size)
                       != (entry["file_sha256"], entry["merkle_root"], entry["file_size"])):
            raise DomainError("HISTORY_VERSION_UNAVAILABLE", 409)
        if row is not None and (row.version_id, row.archive_id) != (version, archive.id):
            raise DomainError("HISTORY_PROFILE_CONFLICT", 409)
        org = s.get(Organization, tenant)
        if row is None:
            row = HistoryProfile(tenant_id=tenant, asset_id=asset, version_id=version, archive_id=archive.id,
                                 anchor=anchor, sha256=live.sha256, enabled=True)
            s.add(row)
        elif row.enabled != enable:
            if not enable:
                require_hold(s, tenant, "HOLD_RELEASE_BEFORE_PROFILE_CHANGE")
            row.enabled = enable
        else:
            return _selected(version, enable, org)
        org.registry_revision += 1
        record(jobs, s, tenant, actor, "HISTORY_PROFILE_ENABLED" if enable else "HISTORY_PROFILE_DISABLED", asset,
               org.registry_revision, version=version)
        return _selected(version, enable, org)


def match_history(s, tenant, data):
    if len(data) < MIN_BYTES:
        return None
    enabled = (HistoryProfile.tenant_id == tenant, HistoryProfile.enabled.is_(True),
               TenantAsset.retired.is_(False), TenantAsset.sha256 == HistoryProfile.sha256)
    joined = select(HistoryProfile, TenantAsset.size).join(
        TenantAsset, (TenantAsset.tenant_id == HistoryProfile.tenant_id) & (TenantAsset.id == HistoryProfile.asset_id)
    ).where(*enabled)
    if s.execute(joined.limit(1)).first() is None:
        return None
    offsets = {}
    for start in range(0, len(data) - MIN_BYTES + 1, CHUNK_SIZE):
        offsets.setdefault(sha256(data[start:start + CHUNK_SIZE]).hexdigest(), []).append(start)
    anchors = list(offsets)
    work = 0
    for batch in range(0, len(anchors), 256):
        rows = s.execute(joined.where(HistoryProfile.anchor.in_(anchors[batch:batch + 256]))
                         .order_by(HistoryProfile.asset_id).limit(513)).all()
        if len(rows) > 512:
            return ScanResult("INDETERMINATE")
        for profile, size in rows:
            for start in offsets[profile.anchor]:
                if start + size > len(data):
                    continue
                work += size
                if work > 8 * 1024 * 1024:
                    return ScanResult("INDETERMINATE")
                if sha256(memoryview(data)[start:start + size]).hexdigest() == profile.sha256:
                    return ScanResult("BLOCK", profile.asset_id, profile.version_id)
    return None
