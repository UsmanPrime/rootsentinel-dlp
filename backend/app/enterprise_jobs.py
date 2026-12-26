"""Isolated tenant job service. It creates no routes, workers, timers or polling threads."""

import contextlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Protocol
from uuid import UUID

from sqlalchemy import BigInteger, Boolean, CheckConstraint, ForeignKey, ForeignKeyConstraint, Index, Integer, JSON, String, UniqueConstraint, and_, column, exists, func, not_, or_, select, table, text, update
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, UTCDateTime, now, uid
from .errors import DomainError
from .enterprise_metrics import EnterpriseMetrics
from .intake import FrozenInput
from .settings import MAX_UPLOAD_BYTES
from .snapshots import RetainedSnapshots, SnapshotRef


MAX_ATTEMPTS = 3
LEASE_SECONDS = 45
LEASE_LIMIT_SECONDS = 180  # renewals never carry one attempt past this, by the database clock
PENDING_LIMIT = 20
MEMBER_PENDING_LIMIT = 10  # one member leaves half of the places to the others
TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
ROLES = ("TENANT_ADMIN", "ANALYST", "OPERATOR")
# Every table that holds rows of one tenant. Row security must be on and forced on each of them.
TENANT_TABLES = (
    "enterprise_organizations", "enterprise_memberships", "enterprise_scan_jobs", "enterprise_federated_identities",
    "enterprise_oidc_attempts", "enterprise_sessions", "enterprise_assets", "enterprise_job_findings",
    "enterprise_incidents", "enterprise_incident_events", "enterprise_release_policies", "enterprise_transfers",
    "enterprise_release_attempts", "enterprise_snapshot_objects", "enterprise_managed_connectors",
    "enterprise_connector_grants", "enterprise_connector_receipts", "enterprise_history_profiles",
    "enterprise_legacy_registry_imports", "enterprise_incident_filters", "enterprise_tenant_indicators",
    "enterprise_retained_objects", "enterprise_admin_actions",
    "enterprise_release_mac_starts")
# The one policy that each of these tables has, as PostgreSQL prints it. Any other or additional policy could show more rows.
_POLICY = "(({column})::text = current_setting('rootsentinel.tenant_id'::text, true))"
_ROLE_AND_TABLES = text(
    "SELECT NOT (rolsuper OR rolbypassrls) AND NOT has_any_column_privilege(to_regclass('users'), 'SELECT') AND NOT EXISTS ("
    "SELECT 1 FROM pg_class WHERE oid IN (SELECT to_regclass(name) FROM unnest(CAST(:owned AS text[])) AS name) "
    "AND pg_has_role(relowner, 'MEMBER')), "
    "(SELECT count(*) FROM pg_class WHERE oid IN (SELECT to_regclass(name) FROM unnest(CAST(:tables AS text[])) AS name) "
    "AND relrowsecurity AND relforcerowsecurity) = cardinality(CAST(:tables AS text[])) AND "
    "(SELECT count(*) = cardinality(CAST(:tables AS text[])) AND bool_and(polname = 'tenant_scope' AND polpermissive "
    "AND polcmd = '*' AND polroles = CAST('{0}' AS oid[]) AND pg_get_expr(polqual, polrelid) = pg_get_expr(polwithcheck, polrelid) "
    "AND pg_get_expr(polqual, polrelid) = CASE WHEN polrelid = to_regclass('enterprise_organizations') THEN :own_row ELSE :own_rows END) "
    "FROM pg_policy WHERE polrelid IN (SELECT to_regclass(name) FROM unnest(CAST(:tables AS text[])) AS name)) "
    "FROM pg_roles WHERE rolname = current_user")
MEMBER_DIRECTORY = table("enterprise_member_directory", column("tenant_id", String), column("user_id", String),
                         column("role", String), column("membership_enabled", Boolean),
                         column("username", String), column("account_enabled", Boolean)).c


class Organization(Base):
    __tablename__ = "enterprise_organizations"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    registry_revision: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    inspection_profile: Mapped[str] = mapped_column(String(40), server_default="rs-enterprise-exact-v1")
    incident_cursor = mapped_column(BigInteger(), nullable=False, server_default="0")


class Membership(Base):
    __tablename__ = "enterprise_memberships"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    created_at = mapped_column(UTCDateTime(), nullable=True, default=now)
    __table_args__ = (CheckConstraint("role IN ('TENANT_ADMIN','ANALYST','OPERATOR')", name="ck_enterprise_membership_role"),
                      Index("ix_enterprise_member_newest", "tenant_id", "created_at", "user_id"))


class ScanJob(Base):
    __tablename__ = "enterprise_scan_jobs"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36))
    submission_key: Mapped[str] = mapped_column(String(36))
    registry_revision: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    inspection_profile: Mapped[str] = mapped_column(String(40), server_default="rs-enterprise-exact-v1")
    inspection_format: Mapped[str | None] = mapped_column(String(8))
    inspection_completed: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    snapshot_id: Mapped[str] = mapped_column(String(36), unique=True)
    snapshot_backend: Mapped[str] = mapped_column(String(16), default="local", server_default="local")
    snapshot_size: Mapped[int] = mapped_column(Integer)
    snapshot_hash: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(12), default="PENDING")
    fence: Mapped[int] = mapped_column(Integer, default=0)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    lease_until = mapped_column(UTCDateTime(), nullable=True)
    decision: Mapped[str | None] = mapped_column(String(16))
    admitted_at = mapped_column(UTCDateTime())
    uninspected_images: Mapped[int | None] = mapped_column(Integer)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "user_id"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        UniqueConstraint("tenant_id", "user_id", "submission_key", name="uq_enterprise_job_submission"),
        Index("ix_enterprise_job_admission", "tenant_id", "state"),
        Index("ix_enterprise_job_newest", "tenant_id", "admitted_at", "id"),
        Index("ix_enterprise_job_owner_newest", "tenant_id", "user_id", "admitted_at", "id"),
        CheckConstraint("snapshot_size BETWEEN 0 AND 2097152 AND length(snapshot_hash) = 64", name="ck_enterprise_snapshot"),
        CheckConstraint("fence >= 0 AND attempts BETWEEN 0 AND 3", name="ck_enterprise_job_attempts"),
        CheckConstraint("state IN ('PENDING','LEASED','SUCCEEDED','FAILED','CANCELLED')", name="ck_enterprise_job_state"),
        CheckConstraint("(state = 'LEASED') = (lease_until IS NOT NULL)", name="ck_enterprise_job_lease"),
        CheckConstraint("(state = 'SUCCEEDED') = (decision IS NOT NULL) AND "
                        "(decision IS NULL OR decision IN ('ALLOW','BLOCK','INDETERMINATE'))", name="ck_enterprise_job_decision"),
    )


class TenantAsset(Base):
    __tablename__ = "enterprise_assets"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    label: Mapped[str] = mapped_column(String(120))
    sha256: Mapped[str] = mapped_column(String(64))
    merkle_root: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    retired: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at = mapped_column(UTCDateTime(), nullable=True, default=now)
    __table_args__ = (Index("ix_enterprise_asset_exact", "tenant_id", "sha256", "size", "retired"),
                      Index("ix_enterprise_asset_newest", "tenant_id", "created_at", "id"))


class JobFinding(Base):
    __tablename__ = "enterprise_job_findings"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(36))
    legacy_version: Mapped[str | None] = mapped_column(String(36))
    view_id: Mapped[str | None] = mapped_column(String(64))
    view_lineage = mapped_column(JSON)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_scan_jobs.tenant_id", "enterprise_scan_jobs.id")),
        ForeignKeyConstraint(("tenant_id", "asset_id"), ("enterprise_assets.tenant_id", "enterprise_assets.id")),
    )


@dataclass(frozen=True)
class ScanResult:
    decision: str
    matched_asset: str | None = None
    legacy_version: str | None = None
    view_id: str | None = None
    inspected_profile: str | None = None
    view_lineage: list[dict] | None = None
    uninspected_images: int | None = None  # pictures whose bytes were matched and whose visible content was not read


@dataclass(frozen=True)
class Wake:
    tenant_id: str
    job_id: str


class DurableWakePublisher(Protocol):
    def publish(self, wake: Wake) -> None:
        """Return after durable enqueue or raise. The transport must impose a bounded deadline."""


@dataclass(frozen=True)
class JobState:
    wake: Wake
    state: str
    decision: str | None
    matched_asset: str | None = None
    registry_revision: int | None = None
    legacy_version: str | None = None
    view_id: str | None = None
    inspection_profile: str = "rs-enterprise-exact-v1"
    view_lineage: list[dict] | None = None
    admitted_at: datetime | None = None
    uninspected_images: int | None = None

    @property
    def acknowledge(self) -> bool:
        return self.state in (*TERMINAL, "MISSING")


@dataclass(frozen=True)
class Lease:
    wake: Wake
    fence: int
    snapshot: SnapshotRef
    deadline: datetime
    queue_wait_ms: int | None = None


class JobService:
    """Publisher and worker are trusted service adapters. Web callers cannot submit snapshot references."""

    def __init__(self, database, snapshots: RetainedSnapshots, publisher: DurableWakePublisher, *,
                 sqlite_test_clock: Callable | None = None, snapshot_backend: str = "local"):
        self.database, self.snapshots, self.publisher = database, snapshots, publisher
        self.metrics = EnterpriseMetrics()
        dialect = database.engine.dialect.name
        if dialect not in ("postgresql", "sqlite") or (dialect == "sqlite") != (sqlite_test_clock is not None):
            raise ValueError("Enterprise jobs require PostgreSQL; SQLite is allowed only in explicit tests")
        if snapshot_backend not in ("local", "postgresql", "azure"):
            raise ValueError("Invalid job snapshot backend")
        self.clock = sqlite_test_clock
        self.snapshot_backend = snapshot_backend

    def require_backend(self, job):
        if job.snapshot_backend != self.snapshot_backend:
            raise DomainError("SNAPSHOT_BACKEND_MISMATCH", 503)

    def _scope(self, s, tenant):
        try:
            valid = str(UUID(tenant)) == tenant
        except (TypeError, ValueError, AttributeError):
            valid = False
        if not valid:
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        if self.clock is None:
            role_safe, isolated = s.execute(_ROLE_AND_TABLES, {
                "owned": [*TENANT_TABLES, "enterprise_rate_buckets", "enterprise_member_directory"], "tables": [*TENANT_TABLES],
                "own_row": _POLICY.format(column="id"), "own_rows": _POLICY.format(column="tenant_id")}).one()
            if not role_safe:
                raise DomainError("TENANT_RUNTIME_ROLE_UNSAFE", 503)
            if not isolated:
                raise DomainError("TENANT_ISOLATION_UNSAFE", 503)
            s.execute(text("SELECT set_config('rootsentinel.tenant_id', :tenant, true)"), {"tenant": tenant})

    def _tenant_lock(self, s, tenant):
        # SQLite test serialization and PostgreSQL admission/early-wake handshake use the same row.
        return s.execute(update(Organization).where(Organization.id == tenant).values(name=Organization.name)).rowcount == 1

    def _authorize(self, s, tenant, user, roles):
        role = s.scalar(select(MEMBER_DIRECTORY.role).where(
            MEMBER_DIRECTORY.tenant_id == tenant, MEMBER_DIRECTORY.user_id == user,
            MEMBER_DIRECTORY.account_enabled.is_(True), MEMBER_DIRECTORY.membership_enabled.is_(True)))
        if role not in roles:
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        return role

    def _time(self, s):
        return s.scalar(select(func.clock_timestamp())) if self.clock is None else self.clock()

    def _current(self, when):
        return func.clock_timestamp() if self.clock is None else when

    @staticmethod
    def _state(wake, job, finding=None):
        return (JobState(wake, job.state, job.decision, finding.asset_id if finding is not None else None, job.registry_revision,
                         finding.legacy_version if finding is not None else None,
                         finding.view_id if finding is not None else None, job.inspection_profile,
                         finding.view_lineage if finding is not None else None, job.admitted_at, job.uninspected_images)
                if job is not None else JobState(wake, "MISSING", None))

    def admit(self, tenant: str, user: str, key: UUID, data: bytes | FrozenInput, *, bind_transfer=None, format_hint=None) -> JobState:
        from .tenant_inspection import FORMATS

        received_digest = None
        if isinstance(data, FrozenInput):
            received_digest, data = data.file_sha256, data.data
        if (not isinstance(key, UUID) or type(data) is not bytes or len(data) > MAX_UPLOAD_BYTES
                or format_hint not in (None, *FORMATS)):
            raise DomainError("INVALID_JOB_SUBMISSION", 422)
        digest = received_digest or sha256(data).hexdigest()
        if received_digest is not None and self.snapshot_backend == "local":
            SnapshotRef(uid(), len(data), digest).verify(data)
        if not getattr(self.snapshots, "staged", False):
            with self.database.transaction() as s:
                return self._admit(s, tenant, user, key, data, digest, bind_transfer, format_hint)
        staged, admitted = self._stage(tenant, user, key, data, digest), False
        try:
            with self.database.transaction() as s:
                state = self._admit(s, tenant, user, key, data, digest, bind_transfer, format_hint, staged=staged)
                admitted = staged is not None and s.get(ScanJob, (tenant, state.wake.job_id)).snapshot_id == staged.id
            return state
        finally:
            # An uncertain commit keeps the content. Everything refused before the commit removes it.
            if staged is not None and not admitted:
                with contextlib.suppress(Exception):
                    self.snapshots.remove(staged.id)

    def _submission(self, s, tenant, user, key):
        return s.scalar(select(ScanJob).where(ScanJob.tenant_id == tenant, ScanJob.user_id == user,
                                              ScanJob.submission_key == str(key)))

    def _abandoned(self, s, tenant):
        """Unfinished jobs that no worker holds and whose transfer has expired. Their result could never be released."""
        from .tenant_release import TenantTransfer

        when = self._time(s)
        return (ScanJob.tenant_id == tenant,
                or_(ScanJob.state == "PENDING", and_(ScanJob.state == "LEASED", ScanJob.lease_until <= when)),
                exists().where(TenantTransfer.tenant_id == ScanJob.tenant_id, TenantTransfer.job_id == ScanJob.id,
                               TenantTransfer.expires_at <= when))

    def _cancel_abandoned(self, s, tenant):
        """The caller holds the tenant lock. The content goes with the expired transfer."""
        s.execute(update(ScanJob).where(*self._abandoned(s, tenant)).values(
            state="CANCELLED", lease_until=None, fence=ScanJob.fence + 1).execution_options(synchronize_session=False))

    def _require_capacity(self, s, tenant, user):
        waiting = select(ScanJob.user_id, func.count()).where(
            ScanJob.tenant_id == tenant, ScanJob.state.in_(("PENDING", "LEASED")), not_(and_(*self._abandoned(s, tenant))))
        counts = dict(s.execute(waiting.group_by(ScanJob.user_id)).tuples().all())
        if sum(counts.values()) >= PENDING_LIMIT:
            raise DomainError("JOB_ADMISSION_LIMIT", 429)
        if counts.get(user, 0) >= MEMBER_PENDING_LIMIT:
            raise DomainError("JOB_MEMBER_LIMIT", 429)

    def _stage(self, tenant, user, key, data, digest):
        """Store the content while no connection is held. The admission transaction repeats every check."""
        with self.database.transaction() as s:
            self._scope(s, tenant)
            self._authorize(s, tenant, user, ("TENANT_ADMIN", "OPERATOR"))
            if self._submission(s, tenant, user, key) is not None:
                return None
            self._require_capacity(s, tenant, user)
        ref = SnapshotRef(uid(), len(data), digest)
        self.snapshots.save(FrozenInput(ref.id, data, digest))
        return ref

    def storage(self, s, tenant):
        """Snapshot storage that uses the open transaction when the store shares this database."""
        within = getattr(self.snapshots, "within", None)
        return self.snapshots if within is None else within(s, tenant)

    def _admit(self, s, tenant, user, key, data, digest, bind_transfer, format_hint, *, staged=None):
        from .tenant_release import TenantTransfer

        self._scope(s, tenant)
        self._authorize(s, tenant, user, ("TENANT_ADMIN", "OPERATOR"))
        if not self._tenant_lock(s, tenant):
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        self._authorize(s, tenant, user, ("TENANT_ADMIN", "OPERATOR"))
        existing = self._submission(s, tenant, user, key)
        if existing is not None:
            if (len(data), digest, format_hint) != (existing.snapshot_size, existing.snapshot_hash, existing.inspection_format):
                raise DomainError("IDEMPOTENCY_CONFLICT", 409)
            if bind_transfer is not None:
                bind_transfer(s, existing, True)
            elif s.get(TenantTransfer, (tenant, existing.id)) is not None:
                raise DomainError("IDEMPOTENCY_CONFLICT", 409)
            return self._state(Wake(tenant, existing.id), existing, s.get(JobFinding, (tenant, existing.id)))
        self._cancel_abandoned(s, tenant)
        self._require_capacity(s, tenant, user)
        storage = self.storage(s, tenant)
        if staged is None and getattr(storage, "staged", False):
            raise DomainError("JOB_ADMISSION_UNAVAILABLE", 503)
        ref = staged or SnapshotRef(uid(), len(data), digest)
        wake = Wake(tenant, uid())
        organization = s.get(Organization, tenant)
        job = ScanJob(tenant_id=tenant, id=wake.job_id, user_id=user, submission_key=str(key), snapshot_id=ref.id,
                      snapshot_backend=self.snapshot_backend,
                      snapshot_size=ref.size, snapshot_hash=ref.sha256, state="PENDING", fence=0, attempts=0,
                      registry_revision=organization.registry_revision, inspection_profile=organization.inspection_profile,
                      inspection_format=format_hint, admitted_at=self._time(s))
        s.add(job)
        s.flush()
        if bind_transfer is not None:
            bind_transfer(s, job, False)
            s.flush()
        if staged is None:
            storage.save(FrozenInput(ref.id, data, digest))
        try:
            # A wake delivered before commit waits on the tenant row; a failed commit leaves only an orphan wake.
            self.publisher.publish(wake)
        except Exception:
            if staged is None:
                storage.remove(ref.id)
            raise DomainError("JOB_ADMISSION_UNAVAILABLE", 503) from None
        # If the DB commit outcome is uncertain, retain the snapshot for operator reconciliation.
        return self._state(wake, job)

    def status(self, wake: Wake, user: str, roles=ROLES) -> JobState:
        with self.database.transaction() as s:
            self._scope(s, wake.tenant_id)
            role = self._authorize(s, wake.tenant_id, user, roles)
            job = s.get(ScanJob, (wake.tenant_id, wake.job_id))
            if job is None or (role == "OPERATOR" and job.user_id != user):
                raise DomainError("NOT_FOUND", 404)
            return self._state(wake, job, s.get(JobFinding, (wake.tenant_id, wake.job_id)))

    def cancel(self, wake: Wake, user: str) -> JobState:
        # An unknown job, a job of someone else and a finished job are answered without the tenant lock.
        known = self.status(wake, user, ("TENANT_ADMIN", "OPERATOR"))
        if known.state in TERMINAL:
            return known
        with self.database.transaction() as s:
            self._scope(s, wake.tenant_id)
            if not self._tenant_lock(s, wake.tenant_id):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            role = self._authorize(s, wake.tenant_id, user, ("TENANT_ADMIN", "OPERATOR"))
            job = s.scalar(select(ScanJob).where(ScanJob.tenant_id == wake.tenant_id, ScanJob.id == wake.job_id).with_for_update())
            if job is None or (role != "TENANT_ADMIN" and job.user_id != user):
                raise DomainError("NOT_FOUND", 404)
            if job.state not in TERMINAL:
                job.state, job.lease_until, job.fence = "CANCELLED", None, job.fence + 1
            return self._state(wake, job)

    def claim(self, wake: Wake) -> Lease | JobState:
        """A consumer acknowledges only MISSING or terminal results and redelivers outstanding leases."""
        with self.database.transaction() as s:
            self._scope(s, wake.tenant_id)
            if not self._tenant_lock(s, wake.tenant_id):
                return self._state(wake, None)
            job = s.scalar(select(ScanJob).where(ScanJob.tenant_id == wake.tenant_id,
                                                 ScanJob.id == wake.job_id).with_for_update())
            if job is not None:
                self.require_backend(job)
            if job is None or job.state in TERMINAL:
                return self._state(wake, job, s.get(JobFinding, (wake.tenant_id, wake.job_id)) if job is not None else None)
            when = self._time(s)
            if job.state == "LEASED" and job.lease_until > when:
                return self._state(wake, job)
            job.fence += 1
            if job.attempts == MAX_ATTEMPTS:
                job.state, job.lease_until = "FAILED", None
                return self._state(wake, job)
            job.attempts += 1
            job.state, job.lease_until = "LEASED", when + timedelta(seconds=LEASE_SECONDS)
            wait_ms = None if job.admitted_at is None else max(0, int((when - job.admitted_at).total_seconds() * 1000))
            return Lease(wake, job.fence, SnapshotRef(job.snapshot_id, job.snapshot_size, job.snapshot_hash),
                         when + timedelta(seconds=LEASE_LIMIT_SECONDS), wait_ms)

    def read(self, lease: Lease) -> bytes:
        return lease.snapshot.verify(self.snapshots.capture(lease.snapshot.id))

    def reap_snapshot(self, wake: Wake) -> None:
        """Remove retained bytes after a committed terminal outcome. A failed cleanup leaves the wake pending."""
        from .tenant_release import ReleaseAttempt, TenantTransfer

        with self.database.transaction() as s:
            self._scope(s, wake.tenant_id)
            self._tenant_lock(s, wake.tenant_id)
            job = s.get(ScanJob, (wake.tenant_id, wake.job_id))
            if job is None:
                return
            self.require_backend(job)
            if job.state not in TERMINAL:
                raise DomainError("JOB_NOT_TERMINAL", 409)
            transfer = s.get(TenantTransfer, (wake.tenant_id, wake.job_id))
            if transfer is not None:
                if (job.decision == "ALLOW" and transfer.expires_at > self._time(s)
                        and s.get(ReleaseAttempt, (wake.tenant_id, wake.job_id)) is None):
                    return
                transfer.purged = True
            self.storage(s, wake.tenant_id).remove(job.snapshot_id)

    def recover_wakes(self, tenant: str) -> int:
        """Republish outstanding committed jobs on explicit recovery or distributed worker startup."""
        with self.database.transaction() as s:
            self._scope(s, tenant)
            if not self._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            outstanding = s.scalars(select(ScanJob).where(
                ScanJob.tenant_id == tenant, ScanJob.state.in_(("PENDING", "LEASED")),
                ScanJob.snapshot_backend == self.snapshot_backend).order_by(ScanJob.id).limit(PENDING_LIMIT)).all()
        # Publication happens after the DB read transaction. A concurrent terminal result is safe to redeliver.
        for job in outstanding:
            self.publisher.publish(Wake(tenant, job.id))
        return len(outstanding)

    def reap_orphans(self, tenant: str) -> int:
        """Remove aged versions only after proving their admission did not commit."""
        from .tenant_snapshots import TenantSnapshots

        if not isinstance(self.snapshots, TenantSnapshots) or self.snapshots.tenant != tenant:
            raise DomainError("SNAPSHOT_RECOVERY_REQUIRES_SCOPED_STORAGE", 409)
        with self.database.transaction() as s:
            self._scope(s, tenant)
            if not self._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            orphan_ids = self.snapshots.orphan_candidates(s, self._time(s) - timedelta(minutes=10))
            for identifier in orphan_ids:
                self.storage(s, tenant).remove(identifier)
            return len(orphan_ids)

    def finish(self, lease: Lease, decision: str | None, *, matched_asset: str | None = None, legacy_version=None,
               view_id=None, inspected_profile=None, view_lineage=None, uninspected_images=None) -> None:
        if decision not in ("ALLOW", "BLOCK", "INDETERMINATE", None):
            raise ValueError("Invalid scan result")
        if (matched_asset is not None and decision != "BLOCK") or ((legacy_version or view_id) and matched_asset is None):
            raise ValueError("Only a BLOCK can carry a matching asset")
        # A retry is still driven by the unacknowledged durable wake.
        self._lease_update(lease, matched_asset=matched_asset, legacy_version=legacy_version, view_id=view_id,
                           inspected_profile=inspected_profile, view_lineage=view_lineage,
                           state="SUCCEEDED" if decision is not None else "PENDING",
                           lease_until=None, decision=decision,
                           **({} if uninspected_images is None else {"uninspected_images": uninspected_images}))

    def renew(self, lease: Lease) -> None:
        self._lease_update(lease, extend=True)

    def _lease_update(self, lease, *, extend=False, matched_asset=None, legacy_version=None, view_id=None,
                      inspected_profile=None, view_lineage=None, **values):
        with self.database.transaction() as s:
            self._scope(s, lease.wake.tenant_id)
            if values.get("decision") is not None:
                if not self._tenant_lock(s, lease.wake.tenant_id):
                    raise DomainError("JOB_LEASE_LOST", 409)
                job = s.get(ScanJob, (lease.wake.tenant_id, lease.wake.job_id))
                if job is None:
                    raise DomainError("JOB_LEASE_LOST", 409)
                if job.registry_revision != s.get(Organization, lease.wake.tenant_id).registry_revision:
                    values["decision"], matched_asset = "INDETERMINATE", None
                if values["decision"] == "ALLOW" and job.inspection_profile != "rs-enterprise-exact-v1":
                    if job.inspection_profile != inspected_profile:
                        values["decision"] = "INDETERMINATE"
                    else:
                        values["inspection_completed"] = True
            when = self._time(s)
            if extend:
                if when >= lease.deadline:
                    raise DomainError("JOB_LEASE_LOST", 409)
                values["lease_until"] = min(when + timedelta(seconds=LEASE_SECONDS), lease.deadline)
            result = s.execute(update(ScanJob).where(
                ScanJob.tenant_id == lease.wake.tenant_id, ScanJob.id == lease.wake.job_id, ScanJob.state == "LEASED",
                ScanJob.fence == lease.fence, ScanJob.lease_until > self._current(when)).values(**values))
            if result.rowcount != 1:
                raise DomainError("JOB_LEASE_LOST", 409)
            if matched_asset is not None:
                s.add(JobFinding(tenant_id=lease.wake.tenant_id, job_id=lease.wake.job_id, asset_id=matched_asset,
                                 legacy_version=legacy_version, view_id=view_id, view_lineage=view_lineage))
                from .tenant_incidents import record_block

                record_block(s, lease.wake.tenant_id, lease.wake.job_id)
