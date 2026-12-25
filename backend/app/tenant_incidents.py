"""Tenant incident lifecycle. Findings and actions contain identifiers and state, never source bytes."""

from sqlalchemy import BigInteger, Boolean, CheckConstraint, ForeignKeyConstraint, Index, Integer, String, func, select
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base, UTCDateTime, now
from .enterprise_jobs import MEMBER_DIRECTORY, JobService, Organization
from .errors import DomainError
from .paging import newest_first

INVESTIGATORS = ("TENANT_ADMIN", "ANALYST")
TRANSITIONS = {"OPEN": {"INVESTIGATING"}, "INVESTIGATING": {"RESOLVED"}, "RESOLVED": {"INVESTIGATING"}}


class TenantIncident(Base):
    __tablename__ = "enterprise_incidents"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    state: Mapped[str] = mapped_column(String(16))
    revision: Mapped[int] = mapped_column(Integer)
    assignee: Mapped[str | None] = mapped_column(String(36))
    escalated: Mapped[bool] = mapped_column(Boolean, server_default="0")
    opened_at = mapped_column(UTCDateTime(), nullable=True)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_job_findings.tenant_id", "enterprise_job_findings.job_id")),
        ForeignKeyConstraint(("tenant_id", "assignee"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        CheckConstraint("revision > 0 AND state IN ('OPEN','INVESTIGATING','RESOLVED')", name="ck_enterprise_incident_state"),
        Index("ix_incidents_escalated", "tenant_id", "escalated", "job_id"),
        Index("ix_enterprise_incident_newest", "tenant_id", "opened_at", "job_id"),
        Index("ix_enterprise_incident_state_newest", "tenant_id", "state", "opened_at", "job_id"),
        Index("ix_enterprise_incident_assignee_newest", "tenant_id", "assignee", "opened_at", "job_id"),
        Index("ix_enterprise_incident_escalated_newest", "tenant_id", "escalated", "opened_at", "job_id"),
    )


class TenantIncidentEvent(Base):
    __tablename__ = "enterprise_incident_events"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str | None] = mapped_column(String(36))
    state: Mapped[str] = mapped_column(String(16))
    assignee: Mapped[str | None] = mapped_column(String(36))
    occurred_at = mapped_column(UTCDateTime(), nullable=False, default=now)
    action: Mapped[str] = mapped_column(String(20), server_default="UPDATE")
    escalated: Mapped[bool] = mapped_column(Boolean, server_default="0")
    feed_cursor: Mapped[int | None] = mapped_column(BigInteger)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_incidents.tenant_id", "enterprise_incidents.job_id")),
        Index("ix_enterprise_incident_feed_cursor", "tenant_id", "feed_cursor", unique=True),
        Index("ix_enterprise_incident_event_time", "tenant_id", "occurred_at"),
    )


class IncidentFilter(Base):
    __tablename__ = "enterprise_incident_filters"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(60), primary_key=True)
    state: Mapped[str | None] = mapped_column(String(16))
    mine: Mapped[bool] = mapped_column(Boolean)
    escalated: Mapped[bool] = mapped_column(Boolean)
    __table_args__ = (ForeignKeyConstraint(("tenant_id", "user_id"),
                                          ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),)


def _filter_view(row):
    return dict(name=row.name, state=row.state, mine=row.mine, escalated=row.escalated)


def record_block(s, tenant, job):
    s.flush()
    opened = now()
    s.add(TenantIncident(tenant_id=tenant, job_id=job, state="OPEN", revision=1, opened_at=opened))
    s.flush()
    s.add(TenantIncidentEvent(tenant_id=tenant, job_id=job, sequence=1, state="OPEN", action="OPEN", occurred_at=opened,
                              feed_cursor=_next_cursor(s, tenant)))


def _next_cursor(s, tenant):
    # Both event writers hold the organization lock until this event commits.
    organization = s.get(Organization, tenant)
    organization.incident_cursor += 1
    return organization.incident_cursor


def _view(row):
    return dict(job_id=row.job_id, state=row.state, revision=row.revision, assignee=row.assignee, escalated=row.escalated,
                opened_at=row.opened_at.isoformat() if row.opened_at else None)


class TenantIncidents:
    def __init__(self, jobs: JobService):
        self.jobs = jobs

    def list(self, tenant, actor, cursor=None, filter_name=None):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            query = select(TenantIncident).where(TenantIncident.tenant_id == tenant)
            if filter_name:
                row = s.get(IncidentFilter, (tenant, actor, filter_name))
                if row is None:
                    raise DomainError("NOT_FOUND", 404)
                if row.state:
                    query = query.where(TenantIncident.state == row.state)
                if row.mine:
                    query = query.where(TenantIncident.assignee == actor)
                if row.escalated:
                    query = query.where(TenantIncident.escalated.is_(True))
            return newest_first(s, query, TenantIncident.opened_at, TenantIncident.job_id, cursor,
                                lambda row: (row[0].opened_at, row[0].job_id), lambda row: _view(row[0]))

    def filters(self, tenant, actor):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            return [_filter_view(row) for row in s.scalars(select(IncidentFilter).where(
                IncidentFilter.tenant_id == tenant, IncidentFilter.user_id == actor).order_by(IncidentFilter.name).limit(12))]

    def save_filter(self, tenant, actor, name, state, mine, escalated, *, remove=False):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            row = s.get(IncidentFilter, (tenant, actor, name))
            if remove:
                if row is None:
                    raise DomainError("NOT_FOUND", 404)
                s.delete(row)
                return {"removed": True}
            if row is None:
                if s.scalar(select(func.count()).select_from(IncidentFilter).where(
                        IncidentFilter.tenant_id == tenant, IncidentFilter.user_id == actor)) >= 12:
                    raise DomainError("FILTER_LIMIT", 409)
                row = IncidentFilter(tenant_id=tenant, user_id=actor, name=name)
                s.add(row)
            row.state, row.mine, row.escalated = state, mine, escalated
            return _filter_view(row)

    def timeline(self, tenant, actor, job, offset):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            if s.get(TenantIncident, (tenant, job)) is None:
                raise DomainError("NOT_FOUND", 404)
            rows = s.scalars(select(TenantIncidentEvent).where(TenantIncidentEvent.tenant_id == tenant,
                            TenantIncidentEvent.job_id == job).order_by(TenantIncidentEvent.sequence).offset(offset).limit(50))
            return [dict(sequence=row.sequence, actor=row.actor, assignee=row.assignee, state=row.state,
                         action=row.action, escalated=row.escalated, occurred_at=row.occurred_at.isoformat()) for row in rows]

    def feed(self, tenant, actor, offset):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            rows = s.scalars(select(TenantIncidentEvent).where(TenantIncidentEvent.tenant_id == tenant)
                             .order_by(TenantIncidentEvent.occurred_at.desc(), TenantIncidentEvent.job_id,
                                       TenantIncidentEvent.sequence.desc()).offset(offset).limit(50))
            return [dict(job_id=row.job_id, sequence=row.sequence, state=row.state,
                         action=row.action, escalated=row.escalated, occurred_at=row.occurred_at.isoformat()) for row in rows]

    def events_after(self, tenant, actor, cursor):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            head = s.get(Organization, tenant).incident_cursor
            if cursor > head:
                raise DomainError("INCIDENT_CURSOR_INVALID", 409)
            rows = s.scalars(select(TenantIncidentEvent).where(
                TenantIncidentEvent.tenant_id == tenant, TenantIncidentEvent.feed_cursor > cursor,
                TenantIncidentEvent.feed_cursor <= head,
            ).order_by(TenantIncidentEvent.feed_cursor).limit(51)).all()
            page = rows[:50]
            return {"cursor": page[-1].feed_cursor if page else cursor, "more": len(rows) > len(page),
                    "events": [dict(cursor=row.feed_cursor, job_id=row.job_id, sequence=row.sequence, action=row.action,
                                    state=row.state, escalated=row.escalated, occurred_at=row.occurred_at.isoformat())
                               for row in page]}

    def precheck(self, tenant, actor, job, expected_revision):
        """Refuse an unknown incident or an outdated change without the tenant lock. ``update`` repeats both checks."""
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            revision = s.scalar(select(TenantIncident.revision).where(TenantIncident.tenant_id == tenant, TenantIncident.job_id == job))
            if revision is None:
                raise DomainError("NOT_FOUND", 404)
            if revision != expected_revision:
                raise DomainError("INCIDENT_REVISION_CONFLICT", 409)

    def update(self, tenant, actor, job, expected_revision, state, assignee, *, change_assignee, escalation=None):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, tenant)
            if not self.jobs._tenant_lock(s, tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            role = self.jobs._authorize(s, tenant, actor, INVESTIGATORS)
            row = s.get(TenantIncident, (tenant, job))
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            if row.revision != expected_revision:
                raise DomainError("INCIDENT_REVISION_CONFLICT", 409)
            if escalation is False and role != "TENANT_ADMIN":
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            if escalation is not None and (state is not None or change_assignee or row.state == "RESOLVED"):
                raise DomainError("INCIDENT_TRANSITION_REFUSED", 409)
            if state is not None and state != row.state and state not in TRANSITIONS[row.state]:
                raise DomainError("INCIDENT_TRANSITION_REFUSED", 409)
            if change_assignee and assignee is not None:
                directory = MEMBER_DIRECTORY
                valid = s.scalar(select(directory.user_id).where(
                    directory.tenant_id == tenant, directory.user_id == assignee, directory.membership_enabled.is_(True),
                    directory.role.in_(INVESTIGATORS), directory.account_enabled.is_(True)))
                if valid is None:
                    raise DomainError("INCIDENT_ASSIGNEE_INVALID", 422)
            next_state = state or row.state
            next_assignee = assignee if change_assignee else row.assignee
            next_escalated = row.escalated if escalation is None else escalation
            if next_state == "RESOLVED" and next_escalated:
                raise DomainError("INCIDENT_ESCALATION_PENDING", 409)
            if (next_state, next_assignee, next_escalated) != (row.state, row.assignee, row.escalated):
                row.state, row.assignee, row.revision = next_state, next_assignee, row.revision + 1
                row.escalated = next_escalated
                action = "UPDATE" if escalation is None else "ESCALATE" if escalation else "CLEAR_ESCALATION"
                s.add(TenantIncidentEvent(tenant_id=tenant, job_id=job, sequence=row.revision, actor=actor,
                                         state=row.state, assignee=row.assignee, action=action, escalated=row.escalated,
                                         feed_cursor=_next_cursor(s, tenant)))
            return _view(row)
