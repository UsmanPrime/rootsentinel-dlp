"""Tenant-scoped immutable byte storage for hosts sharing an isolated database."""

from contextlib import contextmanager
from copy import copy
from hashlib import sha256
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, LargeBinary, String, delete, select, text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, UTCDateTime, now
from .errors import DomainError
from .snapshots import SnapshotRef
from .settings import MAX_UPLOAD_BYTES


class TenantSnapshot(Base):
    __tablename__ = "enterprise_snapshot_objects"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    version: Mapped[str] = mapped_column(String(36), primary_key=True)
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    payload: Mapped[bytes] = mapped_column(LargeBinary)
    created_at = mapped_column(UTCDateTime(), nullable=False, default=now)
    __table_args__ = (
        Index("ix_enterprise_snapshot_age", "tenant_id", "created_at"),
        CheckConstraint("size BETWEEN 0 AND 2097152 AND length(payload) = size AND length(sha256) = 64",
                        name="ck_enterprise_object_commitment"),
    )


class TenantSnapshots:
    """A generated UUID is the immutable object version. There is no mutable object alias."""
    table_name = "enterprise_snapshot_objects"
    staged = False  # True when content must be stored before the admission transaction starts
    _joined = None

    def __init__(self, database, tenant, *, sqlite_for_tests=False):
        if str(UUID(tenant)) != tenant:
            raise ValueError("Invalid snapshot tenant")
        dialect = database.engine.dialect.name
        if dialect != "postgresql" and not (dialect == "sqlite" and sqlite_for_tests):
            raise ValueError("Shared snapshots require PostgreSQL")
        self.database, self.tenant, self.postgres = database, tenant, dialect == "postgresql"

    def within(self, session, tenant):
        """This store on the caller's open transaction, so that it needs no second pool connection."""
        if tenant != self.tenant:
            raise ValueError("Snapshot storage belongs to another tenant")
        joined = copy(self)
        joined._joined = session
        return joined

    @contextmanager
    def _transaction(self):
        if self._joined is not None:
            yield self._joined
            self._joined.flush()
        else:
            with self.database.transaction() as s:
                yield s

    def _scope(self, s):
        if self.postgres:
            if not s.scalar(text("SELECT NOT (rolsuper OR rolbypassrls) AND NOT pg_has_role("
                                 "(SELECT relowner FROM pg_class WHERE oid = to_regclass(:table)), "
                                 "'MEMBER') FROM pg_roles WHERE rolname = current_user"), {"table": self.table_name}):
                raise DomainError("SNAPSHOT_ROLE_UNSAFE", 503)
            s.execute(text("SELECT set_config('rootsentinel.tenant_id', :tenant, true)"), {"tenant": self.tenant})

    def save(self, snapshot):
        data = snapshot.data
        if type(data) is not bytes or len(data) > MAX_UPLOAD_BYTES:
            raise DomainError("INPUT_TOO_LARGE", 413)
        ref = SnapshotRef(snapshot.id, len(data), snapshot.file_sha256 or sha256(data).hexdigest())
        ref.verify(data)
        with self._transaction() as s:
            self._scope(s)
            s.add(TenantSnapshot(tenant_id=self.tenant, version=ref.id, size=ref.size, sha256=ref.sha256, payload=data))

    def capture(self, identifier):
        if str(UUID(identifier)) != identifier:
            raise ValueError("Invalid snapshot version")
        with self._transaction() as s:
            self._scope(s)
            item = s.get(TenantSnapshot, (self.tenant, identifier))
            if item is None:
                raise FileNotFoundError("Snapshot version unavailable")
            return SnapshotRef(identifier, item.size, item.sha256).verify(item.payload)

    def remove(self, identifier):
        if str(UUID(identifier)) != identifier:
            raise ValueError("Invalid snapshot version")
        with self._transaction() as s:
            self._scope(s)
            s.execute(delete(TenantSnapshot).where(TenantSnapshot.tenant_id == self.tenant,
                                                   TenantSnapshot.version == identifier))

    def candidates(self, limit=100):
        if not 1 <= limit <= 1000:
            raise ValueError("Invalid snapshot inventory limit")
        with self._transaction() as s:
            self._scope(s)
            rows = s.execute(select(TenantSnapshot.version, TenantSnapshot.created_at).where(TenantSnapshot.tenant_id == self.tenant)
                             .order_by(TenantSnapshot.created_at, TenantSnapshot.version).limit(limit))
            return [(version, stamp.timestamp()) for version, stamp in rows]

    def pending(self):
        return bool(self.candidates(1))

    def orphan_candidates(self, scoped_session, cutoff):
        from .enterprise_jobs import ScanJob

        reference = select(ScanJob.id).where(ScanJob.tenant_id == self.tenant, ScanJob.snapshot_id == TenantSnapshot.version)
        return list(scoped_session.scalars(select(TenantSnapshot.version).where(
            TenantSnapshot.tenant_id == self.tenant, TenantSnapshot.created_at < cutoff, ~reference.exists())
            .order_by(TenantSnapshot.created_at, TenantSnapshot.version).limit(50)))
