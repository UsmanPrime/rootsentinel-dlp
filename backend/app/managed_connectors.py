"""Authorized connector enrollment, lease expiry, heartbeat and revocation."""

from datetime import timedelta
from hmac import compare_digest
import re
from secrets import token_urlsafe

from sqlalchemy import ForeignKey, ForeignKeyConstraint, String, func, select
from sqlalchemy.orm import Mapped, mapped_column

from .auth import digest
from .db import Base, UTCDateTime, uid
from .errors import DomainError
from .tenant_registry import record


ENROLLMENT_TTL = timedelta(minutes=5)
CREDENTIAL_TTL = timedelta(hours=1)
KINDS = ("BROWSER", "WINDOWS_STAGING", "SMTP", "OBJECT", "DEVELOPER")
SECRET = re.compile(r"[a-zA-Z0-9_-]{43}")


def bearer(authorization):
    scheme, _, token = (authorization or "").partition(" ")
    if scheme != "Bearer" or not SECRET.fullmatch(token):
        raise DomainError("CONNECTOR_AUTHENTICATION_REQUIRED", 401)
    return token


class ManagedConnector(Base):
    __tablename__ = "enterprise_managed_connectors"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_by: Mapped[str] = mapped_column(String(36))
    label: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(20))
    enrollment_digest: Mapped[str | None] = mapped_column(String(64))
    enrollment_until = mapped_column(UTCDateTime(), nullable=True)
    credential_digest: Mapped[str | None] = mapped_column(String(64))
    credential_until = mapped_column(UTCDateTime(), nullable=True)
    last_seen = mapped_column(UTCDateTime(), nullable=True)
    revoked_at = mapped_column(UTCDateTime(), nullable=True)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "created_by"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
    )


def _view(row, when):
    if row.revoked_at is not None:
        state = "REVOKED"
    elif row.credential_until is not None and row.credential_until > when:
        state = "ENROLLED"
    elif row.enrollment_until is not None and row.enrollment_until > when:
        state = "AWAITING_ENROLLMENT"
    else:
        state = "EXPIRED"
    return dict(id=row.id, label=row.label, kind=row.kind, state=state,
                last_seen=row.last_seen.isoformat() if row.last_seen is not None else None)


class ManagedConnectors:
    def __init__(self, flow):
        self.flow = flow
        self.jobs = flow.jobs
        self.tenant = flow.tenant

    def _lock(self, s):
        self.jobs._scope(s, self.tenant)
        if not self.jobs._tenant_lock(s, self.tenant):
            raise DomainError("TENANT_ACCESS_DENIED", 403)

    def _admin(self, s, credentials):
        self._lock(s)
        session, role = self.flow._session(s, *credentials, True)
        if role != "TENANT_ADMIN":
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        return session.user_id

    def list(self, user, offset):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self.jobs._authorize(s, self.tenant, user, ("TENANT_ADMIN", "ANALYST"))
            rows = s.scalars(select(ManagedConnector).where(ManagedConnector.tenant_id == self.tenant)
                             .order_by(ManagedConnector.id).offset(offset).limit(50))
            when = self.jobs._time(s)
            return [_view(row, when) for row in rows]

    def _invite(self, row, when):
        token = token_urlsafe(32)
        row.enrollment_digest = digest("connector-enrollment:" + token)
        row.enrollment_until = when + ENROLLMENT_TTL
        row.credential_digest = row.credential_until = row.last_seen = None
        return _view(row, when) | {"enrollment_code": token, "expires_in": int(ENROLLMENT_TTL.total_seconds())}

    def register(self, credentials, label, kind):
        if kind not in KINDS:
            raise ValueError("Invalid connector kind")
        with self.jobs.database.transaction() as s:
            user = self._admin(s, credentials)
            if s.scalar(select(func.count()).select_from(ManagedConnector).where(
                    ManagedConnector.tenant_id == self.tenant)) >= 100:
                raise DomainError("CONNECTOR_INVENTORY_LIMIT", 429)
            row = ManagedConnector(tenant_id=self.tenant, id=uid(), created_by=user, label=label, kind=kind)
            s.add(row)
            record(self.jobs, s, self.tenant, user, "CONNECTOR_REGISTERED", row.id, label=label, kind=kind)
            return self._invite(row, self.jobs._time(s))

    def change(self, credentials, identifier, *, revoke):
        with self.jobs.database.transaction() as s:
            user = self._admin(s, credentials)
            row = s.get(ManagedConnector, (self.tenant, identifier))
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            when = self.jobs._time(s)
            if revoke:
                if row.revoked_at is None:
                    record(self.jobs, s, self.tenant, user, "CONNECTOR_REVOKED", row.id, label=row.label, kind=row.kind)
                row.revoked_at = row.revoked_at or when
                row.enrollment_digest = row.enrollment_until = row.credential_digest = row.credential_until = None
                return _view(row, when)
            if row.revoked_at is not None:
                raise DomainError("CONNECTOR_REVOKED", 409)
            record(self.jobs, s, self.tenant, user, "CONNECTOR_ROTATED", row.id, label=row.label, kind=row.kind)
            return self._invite(row, when)

    def _device(self, s, identifier, token, enroll):
        row = s.get(ManagedConnector, (self.tenant, identifier))
        when = self.jobs._time(s)
        if row is None or row.revoked_at is not None:
            raise DomainError("CONNECTOR_AUTHENTICATION_REQUIRED", 401)
        purpose = "connector-enrollment:" if enroll else "connector-credential:"
        expected = row.enrollment_digest if enroll else row.credential_digest
        until = row.enrollment_until if enroll else row.credential_until
        if expected is None or until is None or until <= when or not compare_digest(expected, digest(purpose + token)):
            raise DomainError("CONNECTOR_AUTHENTICATION_REQUIRED", 401)
        return row, when

    def device(self, identifier, authorization, *, enroll, peer):
        token = bearer(authorization)
        operation = "enroll" if enroll else "heartbeat"

        def authenticate():
            with self.jobs.database.transaction() as s:
                self.jobs._scope(s, self.tenant)
                self._device(s, identifier, token, enroll)

        self.flow.limiter.authenticated(peer, self.tenant, authenticate)
        self.flow.limiter.admit_identity(account=f"connector:{self.tenant}:{identifier}:{operation}",
                                         tenant=self.tenant, device=identifier)
        with self.jobs.database.transaction() as s:
            self._lock(s)
            row, when = self._device(s, identifier, token, enroll)  # the state may have changed before the lock
            if not enroll:
                row.last_seen = when
                return _view(row, when)
            lease = token_urlsafe(32)
            row.enrollment_digest = row.enrollment_until = None
            row.credential_digest = digest("connector-credential:" + lease)
            row.credential_until = when + CREDENTIAL_TTL
            return _view(row, when) | {"credential": lease, "expires_in": int(CREDENTIAL_TTL.total_seconds())}


def require_delivery_connector(s, tenant, identifier, token, when):
    row = s.get(ManagedConnector, (tenant, identifier))
    expected = digest("connector-credential:" + token)
    if (row is None or row.revoked_at is not None or row.credential_until is None
            or row.credential_until <= when or row.credential_digest is None
            or not compare_digest(row.credential_digest, expected)):
        raise DomainError("CONNECTOR_AUTHENTICATION_REQUIRED", 401)
    return row
