"""Azure retained snapshots with durable, tenant-scoped version metadata."""

from datetime import timedelta
from hashlib import sha256
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, select
from sqlalchemy.orm import Mapped, mapped_column

from .cloud_quarantine import AzureQuarantine, VERSION_ID
from .db import Base, UTCDateTime, now
from .errors import DomainError
from .provider_calls import LOCKED_CONTENT_SECONDS, bounded
from .settings import MAX_UPLOAD_BYTES
from .snapshots import SnapshotRef
from .tenant_snapshots import TenantSnapshots


class ObjectSnapshot(Base):
    __tablename__ = "enterprise_retained_objects"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    namespace: Mapped[str] = mapped_column(String(96))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    version: Mapped[str | None] = mapped_column(String(32))
    created_at = mapped_column(UTCDateTime(), nullable=False, default=now)
    __table_args__ = (
        CheckConstraint("size BETWEEN 0 AND 2097152 AND length(sha256) = 64", name="ck_enterprise_retained_commitment"),
        Index("ix_enterprise_retained_age", "tenant_id", "created_at"),
    )


class AzureRetainedProvider(AzureQuarantine):
    def create(self, key, data, marker):
        return self._create(key, data, marker)

    def read(self, key, version, size, digest, marker):
        return self._read(key, version, size, digest, marker)

    def delete(self, key, version):
        import httpx

        try:
            with self._client() as client:
                response = client.delete(self._base + key + ".blob", params={"versionid": version}, headers=self._headers())
            if response.status_code != 202 and not (
                response.status_code == 404 and response.headers.get("x-ms-error-code") in {"BlobNotFound", "BlobVersionNotFound"}
            ):
                raise DomainError("SNAPSHOT_DELETE_UNCONFIRMED", 503)
        except (httpx.HTTPError, OSError):
            raise DomainError("SNAPSHOT_DELETE_UNCONFIRMED", 503) from None


class ObjectSnapshots(TenantSnapshots):
    table_name = ObjectSnapshot.__tablename__
    staged = True  # the reservation must be committed before the PUT, so it cannot join the admission transaction

    def __init__(self, database, tenant, provider, *, sqlite_for_tests=False, max_age_hours=24):
        super().__init__(database, tenant, sqlite_for_tests=sqlite_for_tests)
        if type(max_age_hours) is not int or not 1 <= max_age_hours <= 168:
            raise ValueError("Invalid retained object lifetime")
        self.provider = provider
        self.max_age = timedelta(hours=max_age_hours)

    def _key(self, identifier):
        if str(UUID(identifier)) != identifier:
            raise ValueError("Invalid snapshot identity")
        return f"retained/v1/{self.tenant}/{identifier}"

    def _marker(self, ref):
        return sha256(f"rs-retained-v1:{self._key(ref.id)}:{ref.size}:{ref.sha256}".encode("ascii")).hexdigest()

    def _reference(self, row):
        if row.namespace != self.provider.namespace:
            raise DomainError("SNAPSHOT_NAMESPACE_MISMATCH", 503)
        return SnapshotRef(row.id, row.size, row.sha256)

    def save(self, snapshot):
        if self._joined is not None:
            raise ValueError("Object snapshots are stored before the admission transaction")
        raw = snapshot.data
        if type(raw) is not bytes or len(raw) > MAX_UPLOAD_BYTES:
            raise DomainError("INPUT_TOO_LARGE", 413)
        ref = SnapshotRef(snapshot.id, len(raw), snapshot.file_sha256 or sha256(raw).hexdigest())
        ref.verify(raw)
        key, marker = self._key(ref.id), self._marker(ref)
        with self._transaction() as s:
            self._scope(s)
            if s.get(ObjectSnapshot, (self.tenant, ref.id)) is not None:
                raise DomainError("SNAPSHOT_ALREADY_EXISTS", 409)
            s.add(ObjectSnapshot(tenant_id=self.tenant, id=ref.id, namespace=self.provider.namespace,
                                 size=ref.size, sha256=ref.sha256))
        # A durable pending record survives an interrupted PUT or lost response.
        with self._transaction() as s:
            self._scope(s)
            row = s.get(ObjectSnapshot, (self.tenant, ref.id), with_for_update=True)
            if row is None or row.version is not None:
                raise DomainError("SNAPSHOT_ADMISSION_CONFLICT", 503)
            version = self.provider.create(key, raw, marker)
            if not isinstance(version, str) or not VERSION_ID.fullmatch(version):
                raise DomainError("SNAPSHOT_WRITE_UNCONFIRMED", 503)
            row.version = version

    def _provider(self, call, *args):
        """Within a caller's transaction the tenant row is locked, so the provider gets a short hard limit there."""
        return bounded(LOCKED_CONTENT_SECONDS if self._joined is not None else 15.0, "CLOUD_SNAPSHOT_UNAVAILABLE", call, *args)

    def capture(self, identifier):
        key = self._key(identifier)
        with self._transaction() as s:
            self._scope(s)
            row = s.get(ObjectSnapshot, (self.tenant, identifier))
            if row is None or row.version is None:
                raise DomainError("SNAPSHOT_VERSION_UNAVAILABLE", 503)
            if now() - row.created_at >= self.max_age:
                raise DomainError("SNAPSHOT_EXPIRED", 409)
            ref, version = self._reference(row), row.version
        data, actual = self._provider(self.provider.read, key, version, ref.size, ref.sha256, self._marker(ref))
        if actual != version:
            raise DomainError("SNAPSHOT_VERSION_UNAVAILABLE", 503)
        return ref.verify(data)

    def remove(self, identifier):
        key = self._key(identifier)
        with self._transaction() as s:
            self._scope(s)
            row = s.get(ObjectSnapshot, (self.tenant, identifier), with_for_update=True)
            if row is None:
                return
            ref = self._reference(row)
            version = row.version
            if version is None:
                data, version = self._provider(self.provider.read, key, None, ref.size, ref.sha256, self._marker(ref))
                if version is not None:
                    ref.verify(data)
            if version is not None:
                self._provider(self.provider.delete, key, version)
            s.delete(row)

    def candidates(self, limit=100):
        if not 1 <= limit <= 1000:
            raise ValueError("Invalid snapshot inventory limit")
        with self._transaction() as s:
            self._scope(s)
            rows = s.execute(select(ObjectSnapshot.id, ObjectSnapshot.created_at).where(
                ObjectSnapshot.tenant_id == self.tenant, ObjectSnapshot.namespace == self.provider.namespace,
            ).order_by(ObjectSnapshot.created_at, ObjectSnapshot.id).limit(limit))
            return [(identifier, stamp.timestamp()) for identifier, stamp in rows]

    def orphan_candidates(self, scoped_session, cutoff):
        from .enterprise_jobs import ScanJob

        referenced = select(ScanJob.id).where(ScanJob.tenant_id == self.tenant, ScanJob.snapshot_id == ObjectSnapshot.id)
        return list(scoped_session.scalars(select(ObjectSnapshot.id).where(
            ObjectSnapshot.tenant_id == self.tenant, ObjectSnapshot.namespace == self.provider.namespace,
            ObjectSnapshot.created_at < cutoff, ~referenced.exists(),
        ).order_by(ObjectSnapshot.created_at, ObjectSnapshot.id).limit(50)))
