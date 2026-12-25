from uuid import uuid4

import pytest

from app.enterprise_jobs import Membership, Organization, TenantAsset
from app.errors import DomainError
from app.legacy_registry_import import run_import
from app.legacy_archive_export import export_history
from app.registry import register


def test_legacy_import_has_a_pinned_idempotent_plan_on_an_isolated_restore(system):
    _, db, actors, _ = system
    if db.engine.dialect.name != "postgresql":
        pytest.skip("Isolated PostgreSQL restore required")
    tenant = str(uuid4())
    user = actors["admin"]
    with db.transaction() as s:
        version = register(s, user, "Synthetic migration sample", b"Source bytes remain private")
        s.add(Organization(id=tenant, name="Synthetic migration"))
        s.flush()
        s.add(Membership(tenant_id=tenant, user_id=user.id, role="TENANT_ADMIN"))
    with pytest.raises(DomainError, match="LEGACY_PRINCIPAL_UNMAPPED"):
        run_import(db, tenant, {})
    mapping = {user.id: user.id}
    plan = run_import(db, tenant, mapping)
    assert plan["assets"] == 1 and not plan["imported"]
    with pytest.raises(DomainError, match="LEGACY_IMPORT_PLAN_CHANGED"):
        run_import(db, tenant, mapping, apply_digest="0" * 64)
    applied = run_import(db, tenant, mapping, apply_digest=plan["inventory_sha256"])
    assert applied["imported"] and run_import(db, tenant, mapping) == applied
    with db.transaction() as s:
        copied = s.get(TenantAsset, (tenant, version.asset_id))
        assert (copied.sha256, copied.merkle_root, copied.size) == (version.manifest.file_sha256,
                                                                   version.manifest.merkle_root, version.manifest.file_size)


def test_historical_export_includes_prior_versions_and_pins_the_restore(system, tmp_path):
    _, db, actors, _ = system
    if db.engine.dialect.name != "postgresql":
        pytest.skip("Isolated PostgreSQL restore required")
    user = actors["admin"]
    with db.transaction() as s:
        initial = register(s, user, "Synthetic archive", b"synthetic evidence")
        register(s, user, "Synthetic archive", b"updated synthetic evidence", initial.asset_id, expected_version=1)
    identifiers = str(uuid4()), str(uuid4())
    with pytest.raises(ValueError, match="explicit mapped"):
        export_history(db.engine, *identifiers, {})
    mapping = {actor.id: None for actor in actors.values()}
    plan = export_history(db.engine, *identifiers, mapping)
    assert plan["table_counts"]["asset_versions"] >= 2
    assert plan["table_counts"]["asset_chunks"] >= 1
    assert plan["table_counts"]["policy_versions"] >= 1
    path = tmp_path / "archive"
    for _ in range(2):
        staged = export_history(db.engine, *identifiers, mapping, directory=path, expected=plan["inventory_sha256"])
        assert staged == plan
    with pytest.raises(ValueError, match="archive conflict|inventory changed"):
        export_history(db.engine, *identifiers, {**mapping, user.id: str(uuid4())},
                       directory=path, expected=plan["inventory_sha256"])
