from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from alembic import command
import pytest
from sqlalchemy import cast, func, inspect, select, text
from sqlalchemy.exc import IntegrityError, DatabaseError

from app.models import Asset, AssetVersion, PolicyVersion, RegistryState
from app.registry import register
from app.errors import DomainError
from app.db import UTCDateTime


def test_migration_indexes_constraints_and_repeatability(system):
    _, db, actors, cfg = system
    command.upgrade(cfg, "head")
    inspector = inspect(db.engine)
    assert set(inspector.get_table_names()) == {
        "alembic_version", "users", "sessions", "assets", "asset_versions", "asset_chunks",
        "registry_revisions", "registry_state", "policy_versions", "scan_evaluations",
        "matching_evidence", "policy_decisions",
        "transfers", "release_attempts", "incidents", "incident_history", "audit_heads", "audit_events",
        "transparency_heads", "asset_cdc_chunks", "visitor_sessions", "canary_tokens",
        "asset_winnowing_profiles", "asset_winnowing_digests", "asset_source_profiles", "asset_source_digests",
        "enterprise_organizations", "enterprise_memberships", "enterprise_scan_jobs", "enterprise_rate_buckets",
        "enterprise_federated_identities", "enterprise_oidc_attempts", "enterprise_sessions",
        "enterprise_assets", "enterprise_job_findings",
        "enterprise_incidents", "enterprise_incident_events", "enterprise_incident_filters", "enterprise_history_profiles",
        "enterprise_tenant_indicators", "enterprise_retained_objects", "enterprise_admin_actions", "enterprise_release_mac_starts",
        "enterprise_release_policies", "enterprise_transfers", "enterprise_release_attempts", "enterprise_snapshot_objects",
        "enterprise_legacy_registry_imports", "enterprise_managed_connectors", "enterprise_connector_grants",
        "enterprise_connector_receipts",
    }
    assert "ix_exact_match" in {i["name"] for i in inspector.get_indexes("asset_versions")}
    assert "ix_block_match" in {i["name"] for i in inspector.get_indexes("asset_chunks")}
    assert [(i["name"], i["column_names"]) for i in inspector.get_indexes("asset_cdc_chunks")] == [("ix_cdc_match", ["sha256"])]
    assert [(i["name"], i["column_names"]) for i in inspector.get_indexes("asset_winnowing_digests")] == [
        ("ix_winnowing_match", ["digest", "version_id"])]
    assert [(i["name"], i["column_names"]) for i in inspector.get_indexes("asset_source_digests")] == [
        ("ix_source_digest_lookup", ["profile_id", "kind", "digest", "version_id"])]
    assert inspector.get_foreign_keys("asset_versions")
    assert "enterprise_member_directory" in inspector.get_view_names()
    with db.transaction() as s:
        assert s.get(RegistryState, 1).revision == 0
        assert s.scalar(select(PolicyVersion)).threshold == 1024
    # Downgrade only this isolated disposable test database; never operator data.
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")
    assert "asset_versions" in inspect(db.engine).get_table_names()


def test_postgresql_orm_normalizes_non_utc_session_timestamps(system):
    _, db, _, _ = system
    if db.engine.dialect.name != "postgresql":
        pytest.skip("PostgreSQL session time-zone check")
    with db.transaction() as s:
        s.execute(text("SET LOCAL TIME ZONE 'Asia/Karachi'"))
        assert s.scalar(select(func.current_timestamp())).utcoffset() == timedelta(hours=5)
        assert s.scalar(select(cast(func.current_timestamp(), UTCDateTime()))).utcoffset() == timedelta(0)


def test_database_immutability_and_fk(system):
    _, db, actors, _ = system
    with db.transaction() as s:
        version = register(s, actors["admin"], "Immutable", b"abc")
    for sql in ("UPDATE asset_versions SET file_sha256 = 'changed'", "DELETE FROM asset_versions",
                "UPDATE asset_chunks SET sha256 = 'changed'", "DELETE FROM policy_versions"):
        with pytest.raises(DatabaseError), db.transaction() as s:
            s.execute(text(sql))
    with pytest.raises(IntegrityError), db.transaction() as s:
        s.add(AssetVersion(asset_id="missing", number=1, registry_revision=1, actor_id=actors["admin"].id,
                           profile_id="rs-fixed-sha256-v1", file_size=1, file_sha256="0"*64, merkle_root="0"*64, chunk_count=1))


def test_transaction_rollback(system):
    _, db, actors, _ = system
    with pytest.raises(RuntimeError), db.transaction() as s:
        register(s, actors["admin"], "Rollback", b"bytes")
        raise RuntimeError("simulated downstream failure")
    with db.transaction() as s:
        assert s.get(RegistryState, 1).revision == 0
        assert not s.scalars(select(Asset)).all()


def test_concurrent_registration_conflict(system):
    _, db, actors, _ = system
    def attempt(_):
        try:
            with db.transaction() as s:
                register(s, actors["admin"], "Same label", b"bytes")
            return "created"
        except DomainError as exc:
            return exc.code
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, range(2)))
    assert sorted(results) == ["DUPLICATE_ASSET_LABEL", "created"]
    with db.transaction() as s:
        assert s.get(RegistryState, 1).revision == 1
