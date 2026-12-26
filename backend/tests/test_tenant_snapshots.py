from hashlib import sha256
from uuid import uuid4

import pytest
from sqlalchemy.exc import IntegrityError

from app.intake import FrozenInput
from app.errors import DomainError
from app.object_snapshots import ObjectSnapshots
from app.tenant_snapshots import TenantSnapshots

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401


def test_shared_snapshot_is_private_version_pinned_and_write_once(tenants):
    first, other, _, _, jobs, _ = tenants
    sqlite = jobs.database.engine.dialect.name == "sqlite"
    store = TenantSnapshots(jobs.database, first, sqlite_for_tests=sqlite)
    reader = TenantSnapshots(jobs.database, first, sqlite_for_tests=sqlite)
    stranger = TenantSnapshots(jobs.database, other, sqlite_for_tests=sqlite)
    version = str(uuid4())
    raw, altered = b"Synthetic private transfer", b"Different synthetic content"
    store.save(FrozenInput(version, raw, sha256(raw).hexdigest()))
    with pytest.raises(IntegrityError):
        reader.save(FrozenInput(version, altered))
    assert reader.capture(version) == raw
    assert not stranger.candidates()
    with pytest.raises(FileNotFoundError):
        stranger.capture(version)
    stranger.remove(version)
    assert reader.capture(version) == raw
    reader.remove(version)
    with pytest.raises(FileNotFoundError):
        store.capture(version)


def test_object_snapshot_reconciles_interrupted_write_without_using_a_mutable_alias(tenants):
    first, other, _, _, jobs, _ = tenants
    sqlite = jobs.database.engine.dialect.name == "sqlite"

    class Provider:
        namespace = "synthetic/retained"
        version = "2026-12-16T03:04:05Z"

        def __init__(self):
            self.objects = {}
            self.interrupted = False

        def create(self, key, raw, marker):
            assert key not in self.objects
            self.objects[key] = (raw, marker)
            if self.interrupted:
                raise DomainError("SNAPSHOT_WRITE_UNCONFIRMED", 503)
            return self.version

        def read(self, key, version, size, digest, marker):
            assert version is None or version == self.version
            if key not in self.objects:
                return None, None
            raw, expected_marker = self.objects[key]
            assert expected_marker == marker
            return raw, self.version

        def delete(self, key, version):
            assert version == self.version
            del self.objects[key]

    provider = Provider()
    writer = ObjectSnapshots(jobs.database, first, provider, sqlite_for_tests=sqlite)
    reader = ObjectSnapshots(jobs.database, first, provider, sqlite_for_tests=sqlite)
    foreign = ObjectSnapshots(jobs.database, other, provider, sqlite_for_tests=sqlite)
    raw, identity = b"synthetic object snapshot", str(uuid4())
    snapshot = FrozenInput(identity, raw, sha256(raw).hexdigest())
    writer.save(snapshot)
    assert reader.capture(identity) == raw
    with pytest.raises(DomainError, match="SNAPSHOT_ALREADY_EXISTS"):
        writer.save(snapshot)
    with pytest.raises(DomainError, match="SNAPSHOT_VERSION_UNAVAILABLE"):
        foreign.capture(identity)
    foreign.remove(identity)
    key = f"retained/v1/{first}/{identity}"
    _, marker = provider.objects[key]
    provider.objects[key] = (b"tampered", marker)
    with pytest.raises(DomainError, match="SNAPSHOT_INTEGRITY_FAILURE"):
        reader.capture(identity)
    writer.remove(identity)
    provider.interrupted = True
    with pytest.raises(DomainError, match="SNAPSHOT_WRITE_UNCONFIRMED"):
        writer.save(snapshot)
    with pytest.raises(DomainError, match="SNAPSHOT_VERSION_UNAVAILABLE"):
        reader.capture(identity)
    reader.remove(identity)
    assert not provider.objects
