"""Tenant administration and exact-byte registry. No legacy table or transfer route is reused here."""

from dataclasses import replace
import json

from sqlalchemy import ForeignKeyConstraint, String, Text, UniqueConstraint, delete, func, select
from sqlalchemy.orm import Mapped, mapped_column

from .crypto import fingerprint_bytes
from .db import Base, UTCDateTime, uid
from .enterprise_identity import EnterpriseSession
from .enterprise_jobs import MEMBER_DIRECTORY, JobFinding, JobService, Lease, Membership, Organization, ROLES, ScanJob, ScanResult, TenantAsset, Wake
from .errors import DomainError
from .paging import PAGE, Page, newest_first
from .tenant_history_match import match_history
from .tenant_inspection import STRUCTURED, inspect_tenant

PROFILE = "rs-enterprise-exact-v1"
# Changes that decide what a release is checked against, or who may agree to it. The second approver sees them first.
PROFILE_CHANGES = ("INSPECTION_SELECTED", "HISTORY_PROFILE_ENABLED", "HISTORY_PROFILE_DISABLED")
REVIEWED = ("ASSET_RETIRED", *PROFILE_CHANGES, "MEMBER_CHANGED")
REVIEW_LIMIT = 200  # member changes in the list. Retirements and profile changes are never cut


class AdminAction(Base):
    """Who changed what the tenant protects, or who may act. Rows are added in the transaction of the change and never edited."""
    __tablename__ = "enterprise_admin_actions"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sequence: Mapped[int]
    actor: Mapped[str] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(36))
    revision: Mapped[int | None]
    detail: Mapped[str] = mapped_column(Text)
    occurred_at = mapped_column(UTCDateTime(), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "actor"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        UniqueConstraint("tenant_id", "sequence", name="uq_enterprise_admin_action_sequence"),
    )


def newest_action(s, tenant):
    return s.scalar(select(func.max(AdminAction.sequence)).where(AdminAction.tenant_id == tenant)) or 0


def record(jobs, s, tenant, actor, action, target, revision=None, **detail):
    """The caller holds the tenant lock, so the sequence is the order of the changes whatever the clock does."""
    s.add(AdminAction(tenant_id=tenant, id=uid(), sequence=newest_action(s, tenant) + 1, actor=actor, action=action, target=target, revision=revision,
                      detail=json.dumps(detail, sort_keys=True), occurred_at=jobs._time(s)))


def require_hold(s, tenant, code):
    """Allowing release takes two administrators, so one alone cannot weaken what a release is checked against."""
    from .tenant_release import _active

    policy = _active(s, tenant)
    if policy is not None and policy.allow:
        raise DomainError(code, 409)


def _reviewed(tenant, after):
    return AdminAction.tenant_id == tenant, AdminAction.action.in_(REVIEWED), AdminAction.sequence > after


def changed_since(s, tenant, proposal):
    """True when something in REVIEWED changed after this proposal, or when there is no record of the proposal."""
    made = s.scalar(select(AdminAction.sequence).where(
        AdminAction.tenant_id == tenant, AdminAction.action == "RELEASE_PROPOSED", AdminAction.target == proposal))
    return made is None or s.scalar(select(AdminAction.id).where(*_reviewed(tenant, made)).limit(1)) is not None


def require_seen(s, tenant, seen):
    """Refuse a decision from a page that did not show the newest change in REVIEWED. The caller holds the tenant lock.

    ``seen`` is the number of the newest action when the page was read. A number that does not exist yet proves nothing."""
    if (seen is None or seen > newest_action(s, tenant)
            or s.scalar(select(AdminAction.id).where(*_reviewed(tenant, seen)).limit(1)) is not None):
        raise DomainError("CHANGES_NOT_SEEN", 409)


def since_approval(s, tenant):
    """Everything in REVIEWED since two administrators last allowed release: retirements, then profile changes, then member
    changes, each newest first. Only member changes are cut, and the answer says how many are missing."""
    allowed = s.scalar(select(func.max(AdminAction.sequence)).where(
        AdminAction.tenant_id == tenant, AdminAction.action == "RELEASE_ALLOWED")) or 0
    found = _reviewed(tenant, allowed)
    newest = select(AdminAction).where(*found).order_by(AdminAction.sequence.desc())
    rows = [row for actions in (("ASSET_RETIRED",), PROFILE_CHANGES)
            for row in s.scalars(newest.where(AdminAction.action.in_(actions)))]
    member = AdminAction.action == "MEMBER_CHANGED"
    members = s.scalars(newest.where(member).limit(REVIEW_LIMIT)).all()
    count = s.scalar(select(func.count()).select_from(AdminAction).where(*found, member))
    return dict(total=len(rows) + count, hidden_members=count - len(members), changes=_actions(s, tenant, [*rows, *members]))


def _actions(s, tenant, rows):
    directory = MEMBER_DIRECTORY
    known = {value for row in rows for value in (row.actor, row.target)}
    names = dict(s.execute(select(TenantAsset.id, TenantAsset.label).where(
        TenantAsset.tenant_id == tenant, TenantAsset.id.in_(known))).tuples().all())
    names |= dict(s.execute(select(directory.user_id, directory.username).where(
        directory.tenant_id == tenant, directory.user_id.in_(known))).tuples().all())
    return [dict(id=row.id, action=row.action, actor=row.actor, actor_name=names.get(row.actor), target=row.target,
                 target_name=names.get(row.target), revision=row.revision, detail=json.loads(row.detail),
                 occurred_at=row.occurred_at.isoformat()) for row in rows]


def _asset(row):
    return dict(id=row.id, label=row.label, sha256=row.sha256, merkle_root=row.merkle_root, size=row.size, retired=row.retired,
                created_at=row.created_at.isoformat() if row.created_at else None)


class TenantRegistry:
    def __init__(self, jobs: JobService, document_extractor=None, cdc_backend="python"):
        self.jobs = jobs
        self.document_extractor = document_extractor
        self.cdc_backend = cdc_backend

    def organization(self, tenant, user):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            role = self.jobs._authorize(s, tenant, user, ROLES)
            org = s.get(Organization, tenant)
            if org is None:
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            return dict(id=org.id, name=org.name, registry_revision=org.registry_revision, profile=org.inspection_profile, role=role)

    def select_inspection(self, tenant, user, profile, revision):
        if profile not in (PROFILE, STRUCTURED):
            raise DomainError("INSPECTION_PROFILE_UNAVAILABLE", 422)
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            org = s.get(Organization, tenant)
            if org.registry_revision != revision:
                raise DomainError("REGISTRY_REVISION_CONFLICT", 409)
            if org.inspection_profile != profile:
                require_hold(s, tenant, "HOLD_RELEASE_BEFORE_PROFILE_CHANGE")
                previous, org.inspection_profile = org.inspection_profile, profile
                org.registry_revision += 1
                record(self.jobs, s, tenant, user, "INSPECTION_SELECTED", tenant, org.registry_revision, profile=profile,
                       previous_profile=previous)
            return {"profile": org.inspection_profile, "registry_revision": org.registry_revision}

    def rename(self, tenant, user, name):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            org = s.get(Organization, tenant)
            if org.name != name:
                record(self.jobs, s, tenant, user, "ORGANIZATION_RENAMED", tenant, name=name, previous_name=org.name)
                org.name = name
        return self.organization(tenant, user)

    def admin_actions(self, tenant, user, before=None):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN", "ANALYST"))
            query = select(AdminAction).where(AdminAction.tenant_id == tenant)
            if before is not None:
                query = query.where(AdminAction.sequence < before)
            rows = s.scalars(query.order_by(AdminAction.sequence.desc()).limit(PAGE + 1)).all()
            page = Page(_actions(s, tenant, rows[:PAGE]))
            if len(rows) > PAGE:
                page.next = str(rows[PAGE - 1].sequence)
            return page

    def members(self, tenant, user, cursor=None):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            directory = MEMBER_DIRECTORY
            query = select(directory.user_id, directory.username, directory.role, directory.membership_enabled,
                           Membership.created_at).join(Membership, (Membership.tenant_id == directory.tenant_id)
                                                       & (Membership.user_id == directory.user_id)).where(Membership.tenant_id == tenant)
            return newest_first(s, query, Membership.created_at, Membership.user_id, cursor, lambda row: (row.created_at, row.user_id),
                                lambda row: dict(user_id=row.user_id, username=row.username, role=row.role,
                                                 enabled=row.membership_enabled,
                                                 created_at=row.created_at.isoformat() if row.created_at else None))

    def update_member(self, tenant, user, target, role, enabled):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            member = s.get(Membership, (tenant, target))
            if member is None:
                raise DomainError("NOT_FOUND", 404)
            if role not in ROLES or (target == user and (role != "TENANT_ADMIN" or not enabled)):
                raise DomainError("MEMBERSHIP_CHANGE_REFUSED", 409)
            if not enabled or member.role != role:
                s.execute(delete(EnterpriseSession).where(EnterpriseSession.tenant_id == tenant,
                                                          EnterpriseSession.user_id == target))
            if (member.role, member.enabled) != (role, enabled):
                record(self.jobs, s, tenant, user, "MEMBER_CHANGED", target, role=role, enabled=enabled,
                       previous_role=member.role, previous_enabled=member.enabled)
            member.role, member.enabled = role, enabled
            return dict(user_id=member.user_id, role=role, enabled=enabled)

    def assets(self, tenant, user, cursor=None):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, user, ROLES)
            return newest_first(s, select(TenantAsset).where(TenantAsset.tenant_id == tenant), TenantAsset.created_at, TenantAsset.id,
                                cursor, lambda row: (row[0].created_at, row[0].id), lambda row: _asset(row[0]))

    def protect(self, tenant, user, label, raw):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            manifest = fingerprint_bytes(raw).manifest
            if not manifest.file_size:
                raise DomainError("EMPTY_PROTECTED_ASSET", 422)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            current = s.scalar(select(TenantAsset).where(TenantAsset.tenant_id == tenant,
                               TenantAsset.sha256 == manifest.file_sha256, TenantAsset.size == manifest.file_size,
                               TenantAsset.retired.is_(False)).limit(1))
            if current is not None:
                return _asset(current)
            count = s.scalar(select(func.count()).select_from(TenantAsset).where(TenantAsset.tenant_id == tenant))
            if count >= 2048:
                raise DomainError("TENANT_ASSET_LIMIT", 409)
            row = TenantAsset(tenant_id=tenant, id=uid(), label=label, sha256=manifest.file_sha256,
                              merkle_root=manifest.merkle_root, size=manifest.file_size, retired=False,
                              created_at=self.jobs._time(s))
            s.add(row)
            org = s.get(Organization, tenant)
            org.registry_revision += 1
            record(self.jobs, s, tenant, user, "ASSET_PROTECTED", row.id, org.registry_revision)
            return _asset(row)

    def retire(self, tenant, user, asset_id):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            self.jobs._authorize(s, tenant, user, ("TENANT_ADMIN",))
            row = s.get(TenantAsset, (tenant, asset_id))
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            if not row.retired:
                require_hold(s, tenant, "HOLD_RELEASE_BEFORE_ASSET_RETIREMENT")
                row.retired = True
                org = s.get(Organization, tenant)
                org.registry_revision += 1
                record(self.jobs, s, tenant, user, "ASSET_RETIRED", asset_id, org.registry_revision)
            return _asset(row)

    def job_list(self, tenant, user, cursor=None):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            role = self.jobs._authorize(s, tenant, user, ROLES)
            query = select(ScanJob, JobFinding).outerjoin(
                JobFinding, (JobFinding.tenant_id == ScanJob.tenant_id) & (JobFinding.job_id == ScanJob.id),
            ).where(ScanJob.tenant_id == tenant)
            if role == "OPERATOR":
                query = query.where(ScanJob.user_id == user)
            return newest_first(s, query, ScanJob.admitted_at, ScanJob.id, cursor, lambda row: (row[0].admitted_at, row[0].id),
                                lambda row: self.jobs._state(Wake(tenant, row[0].id), *row))

    def scan(self, lease: Lease, data: bytes) -> ScanResult:
        tenant = lease.wake.tenant_id
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            current = select(TenantAsset.id).where(TenantAsset.tenant_id == tenant, TenantAsset.retired.is_(False))
            if s.scalar(current.limit(1)) is None:
                return ScanResult("INDETERMINATE")
            hit = s.scalar(current.where(TenantAsset.size == lease.snapshot.size, TenantAsset.sha256 == lease.snapshot.sha256)
                           .order_by(TenantAsset.id).limit(1))
            if hit is not None:
                return ScanResult("BLOCK", hit)
            historical = match_history(s, tenant, data)
            if historical is not None:
                return historical
            job = s.get(ScanJob, (tenant, lease.wake.job_id))
            if job is None or job.inspection_profile not in (PROFILE, STRUCTURED):
                return ScanResult("INDETERMINATE")
            if job.inspection_profile == STRUCTURED:
                from .crypto.cdc_native import use_backend

                with use_backend(self.cdc_backend):
                    result = inspect_tenant(s, tenant, data, format_hint=job.inspection_format,
                                            document_extractor=self.document_extractor, metrics=self.jobs.metrics)
                return replace(result, inspected_profile=STRUCTURED)
            if job.inspection_format is not None:
                return ScanResult("INDETERMINATE")
            return ScanResult("ALLOW")
