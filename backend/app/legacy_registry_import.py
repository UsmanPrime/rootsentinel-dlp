"""Operator-only import of live legacy commitments from an isolated restored database."""

from hashlib import sha256
import json
import re
from uuid import UUID

from sqlalchemy import ForeignKey, Integer, String, Text, select, text
from sqlalchemy.orm import Mapped, mapped_column

from .crypto import PROFILE_ID
from .db import Base
from .enterprise_jobs import Membership, Organization, TenantAsset
from .errors import DomainError
from .models import Asset, AssetVersion, RegistryState, User


class LegacyRegistryImport(Base):
    __tablename__ = "enterprise_legacy_registry_imports"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    legacy_revision: Mapped[int] = mapped_column(Integer)
    inventory_sha256: Mapped[str] = mapped_column(String(64))
    inventory: Mapped[str] = mapped_column(Text)


def run_import(database, tenant, principal_map, *, apply_digest=None):
    if database.engine.dialect.name != "postgresql" or str(UUID(tenant)) != tenant:
        raise ValueError("Use an isolated PostgreSQL restore and explicit tenant")
    with database.transaction() as s:
        # Lock the registry before locking the destination. Neither lock changes a row in dry-run mode.
        source = s.scalar(select(RegistryState).where(RegistryState.id == 1).with_for_update(read=True))
        s.execute(text("SELECT set_config('rootsentinel.tenant_id', :tenant, true)"), {"tenant": tenant})
        organization = s.scalar(select(Organization).where(Organization.id == tenant).with_for_update())
        if source is None or organization is None:
            raise DomainError("LEGACY_IMPORT_SCOPE_REQUIRED", 409)
        eligible = (Asset.retired.is_(False), Asset.synthetic.is_(False))
        assets = s.scalars(select(Asset).where(*eligible).order_by(Asset.id).limit(2049)).all()
        if len(assets) > 2048:
            raise DomainError("TENANT_ASSET_LIMIT", 409)
        versions = dict(s.execute(select(Asset.id, AssetVersion).join(
            AssetVersion, (Asset.id == AssetVersion.asset_id) & (Asset.current_version == AssetVersion.number))
            .where(*eligible)).all())
        if len(assets) != len(versions):
            raise DomainError("LEGACY_IMPORT_INCOMPLETE", 409)
        inventory = []
        for asset in assets:
            version = versions[asset.id]
            owner = principal_map.get(version.actor_id)
            member = s.get(Membership, (tenant, owner)) if owner else None
            user = s.get(User, owner) if member else None
            if user is None or not user.enabled or user.role == "VISITOR" or not member.enabled:
                raise DomainError("LEGACY_PRINCIPAL_UNMAPPED", 409)
            if (version.profile_id != PROFILE_ID or not 0 < version.file_size
                    or not all(re.fullmatch(r"[a-f0-9]{64}", value) for value in (version.file_sha256, version.merkle_root))):
                raise DomainError("LEGACY_IMPORT_UNSUPPORTED", 409)
            inventory.append(dict(id=asset.id, label=asset.label, legacy_version_id=version.id,
                                  version_number=version.number, registered_by=owner,
                                  legacy_actor=version.actor_id, registry_revision=version.registry_revision,
                                  created_at=version.created_at.isoformat(), sha256=version.file_sha256,
                                  merkle_root=version.merkle_root, size=version.file_size))
        canonical = json.dumps(dict(policy=source.policy_id, revision=source.revision, assets=inventory),
                               sort_keys=True, separators=(",", ":"))
        fingerprint = sha256(canonical.encode("ascii")).hexdigest()
        if apply_digest is not None and apply_digest != fingerprint:
            raise DomainError("LEGACY_IMPORT_PLAN_CHANGED", 409)
        prior = s.get(LegacyRegistryImport, tenant)
        copied = {row.id: row for row in s.scalars(select(TenantAsset).where(TenantAsset.tenant_id == tenant).limit(2049))}
        columns = ("id", "label", "sha256", "merkle_root", "size")
        if prior is not None:
            if (prior.inventory != canonical or prior.inventory_sha256 != fingerprint or len(copied) != len(assets)
                    or organization.registry_revision != source.revision):
                raise DomainError("LEGACY_IMPORT_CONFLICT", 409)
            for entry in inventory:
                row = copied.get(entry["id"])
                if row is None or row.retired or any(getattr(row, name) != entry[name] for name in columns):
                    raise DomainError("LEGACY_IMPORT_CONFLICT", 409)
        elif copied or organization.registry_revision != 0:
            raise DomainError("LEGACY_IMPORT_CONFLICT", 409)
        elif apply_digest is not None:
            for entry in inventory:
                s.add(TenantAsset(tenant_id=tenant, retired=False, **{name: entry[name] for name in columns}))
            organization.registry_revision = source.revision
            s.add(LegacyRegistryImport(tenant_id=tenant, legacy_revision=source.revision,
                                       inventory_sha256=fingerprint, inventory=canonical))
        return dict(imported=prior is not None or apply_digest is not None, assets=len(inventory),
                    revision=source.revision, inventory_sha256=fingerprint)
