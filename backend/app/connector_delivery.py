"""Explicit delegation of an eligible tenant transfer to a fixed managed destination."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from hmac import compare_digest
import json
from pathlib import Path
import re
from secrets import token_urlsafe
from typing import TYPE_CHECKING
from uuid import UUID

from sqlalchemy import ForeignKeyConstraint, String
from sqlalchemy.orm import Mapped, mapped_column

from .auth import digest
from .db import Base, UTCDateTime
from .enterprise_identity import EnterpriseSession
from .errors import DomainError
from .provider_calls import LOCKED_SECONDS, PUBLISH_SECONDS, bounded
from .managed_connectors import ManagedConnector, SECRET, bearer, require_delivery_connector
from .checkpoint_trust import _head_digest

if TYPE_CHECKING:
    from .cloud_quarantine import AzurePublication

TTL = timedelta(seconds=90)
ROUTES = {"BROWSER_PUBLISH": "BROWSER", "WINDOWS_PICKUP": "WINDOWS_STAGING", "OBJECT_PUBLISH": "OBJECT",
          "SMTP_SUBMIT": "SMTP"}


class ConnectorGrant(Base):
    __tablename__ = "enterprise_connector_grants"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    connector_id: Mapped[str] = mapped_column(String(36))
    credential_digest: Mapped[str] = mapped_column(String(64))
    route_digest: Mapped[str] = mapped_column(String(64))
    grant_digest: Mapped[str] = mapped_column(String(64))
    destination: Mapped[str] = mapped_column(String(120))
    operation: Mapped[str] = mapped_column(String(20))
    expires_at = mapped_column(UTCDateTime(), nullable=False)
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_transfers.tenant_id", "enterprise_transfers.job_id")),
        ForeignKeyConstraint(("tenant_id", "connector_id"), ("enterprise_managed_connectors.tenant_id", "enterprise_managed_connectors.id")),
    )

    def scope(self):
        return dict(connector_id=self.connector_id, destination=self.destination, operation=self.operation,
                    route_digest=self.route_digest)


class ConnectorReceipt(Base):
    __tablename__ = "enterprise_connector_receipts"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64))
    observed_at = mapped_column(UTCDateTime(), nullable=False)
    provider_version: Mapped[str | None] = mapped_column(String(32))
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_connector_grants.tenant_id", "enterprise_connector_grants.job_id")),
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_release_attempts.tenant_id", "enterprise_release_attempts.job_id")),
    )


@dataclass(frozen=True)
class Route:
    operation: str
    destination: str
    directory: Path | None = None
    browser_origin: str | None = None
    smtp_port: int | None = None
    smtp_sender: str | None = None
    publication: AzurePublication | None = field(default=None, repr=False)
    smtp_relay: object | None = field(default=None, repr=False)
    observation_key: bytes | None = None  # Ed25519 public key of the enrolled device that reports a pickup

    def __post_init__(self):
        if self.operation not in ROUTES:
            raise ValueError("Invalid managed destination")
        if self.operation == "SMTP_SUBMIT":
            from .synthetic_mail import AuthenticatedRelay, CONFIGURED_MAILBOX, MAILBOX

            if self.smtp_relay is not None:
                if (not isinstance(self.smtp_relay, AuthenticatedRelay) or not CONFIGURED_MAILBOX.fullmatch(self.destination)
                        or self.smtp_sender != self.smtp_relay.account or self.smtp_port is not None):
                    raise ValueError("SMTP route must match its enrolled relay account and destination")
            elif (self.directory is not None or not MAILBOX.fullmatch(self.destination) or not MAILBOX.fullmatch(self.smtp_sender or "")
                  or type(self.smtp_port) is not int or not 1024 <= self.smtp_port <= 65535):
                raise ValueError("SMTP routes require a loopback test mailbox")
        elif (self.smtp_port is not None or self.smtp_sender is not None or self.smtp_relay is not None
              or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,119}", self.destination)):
            raise ValueError("Invalid managed destination")
        if self.observation_key is not None and (self.operation != "WINDOWS_PICKUP" or len(self.observation_key) != 32):
            raise ValueError("Only a Windows pickup reports a signed observation")
        if self.publication is not None:
            if self.operation != "OBJECT_PUBLISH" or self.directory is not None:
                raise ValueError("Azure publication requires a dedicated object route")
        elif (self.directory is None) != (self.operation in ("WINDOWS_PICKUP", "SMTP_SUBMIT")):
            raise ValueError("Publishing requires a private sink")
        if ((self.operation == "BROWSER_PUBLISH") != (self.browser_origin is not None)
                or (self.browser_origin is not None and not re.fullmatch(r"chrome-extension://[a-p]{32}", self.browser_origin))):
            raise ValueError("Browser publication requires a pinned extension origin")

    @property
    def fingerprint(self):
        config = [self.operation, self.destination, str(self.directory), self.browser_origin, self.smtp_port, self.smtp_sender]
        if self.publication is not None:
            config.extend(("azure-versioned-v1", self.publication.namespace))
        if self.smtp_relay is not None:
            config.extend(("smtp-tls-v1", self.smtp_relay.identity))
        if self.observation_key is not None:
            config.extend(("pickup-observation-v1", self.observation_key.hex()))
        return digest(json.dumps(config, separators=(",", ":")))


class ConnectorDelivery:
    def __init__(self, release, routes, document_extractor=None):
        self.release, self.routes = release, dict(routes)
        self.tenant, self.jobs = release.tenant, release.jobs
        self.document_extractor = document_extractor
        for connector, route in self.routes.items():
            if str(UUID(connector)) != connector or not isinstance(route, Route):
                raise ValueError("Invalid connector route")
            if route.directory is not None:
                from .config import validate_external_path
                from .settings import SOURCE_ROOT

                validate_external_path(route.directory, SOURCE_ROOT)

    def _route(self, row, destination, operation):
        route = self.routes.get(row.id)
        if (route is None or (route.destination, route.operation) != (destination, operation)
                or row.kind != ROUTES.get(operation)):
            raise DomainError("CONNECTOR_DESTINATION_DENIED", 403)
        return route

    def options(self, job_id, credentials):
        from sqlalchemy import select
        from .tenant_release import ReleaseAttempt

        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self.release._eligible(s, job_id, credentials)
            if s.get(ReleaseAttempt, (self.tenant, job_id)) is not None:
                raise DomainError("TENANT_RELEASE_CONSUMED", 409)
            when = self.jobs._time(s)
            if not self.routes:
                return []
            connectors = s.scalars(select(ManagedConnector).where(
                ManagedConnector.tenant_id == self.tenant, ManagedConnector.id.in_(self.routes),
                ManagedConnector.revoked_at.is_(None), ManagedConnector.credential_until > when,
                ManagedConnector.credential_digest.is_not(None),
            ).order_by(ManagedConnector.id)).all()
            result = []
            for row in connectors:
                route = self.routes[row.id]
                if row.kind == ROUTES[route.operation]:
                    result.append(dict(connector_id=row.id, label=row.label, destination=route.destination,
                                       operation=route.operation))
            return result

    def delegate(self, job_id, credentials, connector, destination, operation):
        from .tenant_release import ReleaseAttempt

        key = (self.tenant, job_id)
        with self.jobs.database.transaction() as s:
            self.release._lock(s)
            job, transfer, _ = self.release._eligible(s, job_id, credentials)
            if s.get(ConnectorGrant, key) is not None or s.get(ReleaseAttempt, key) is not None:
                raise DomainError("TENANT_RELEASE_CONSUMED", 409)
            row = s.get(ManagedConnector, (self.tenant, connector))
            when = self.jobs._time(s)
            if (row is None or row.revoked_at is not None or row.credential_until is None
                    or row.credential_until <= when or row.credential_digest is None):
                raise DomainError("CONNECTOR_UNAVAILABLE", 409)
            route = self._route(row, destination, operation)
            token = token_urlsafe(32)
            expires = min(when + TTL, transfer.expires_at, row.credential_until)
            grant = ConnectorGrant(tenant_id=self.tenant, job_id=job_id, connector_id=connector,
                                   credential_digest=row.credential_digest, grant_digest=digest("connector-delivery:" + token),
                                   route_digest=route.fingerprint,
                                   destination=destination, operation=operation, expires_at=expires)
            s.add(grant)
            return grant.scope() | dict(id=job_id, grant=token, expires_at=expires.isoformat(),
                                        sha256=job.snapshot_hash, size=job.snapshot_size)

    def _authorize(self, s, job_id, transfer, connector, token, grant, origin, *, receipt=False):
        """A browser sends no Origin with the GET of its extension, so only a ``receipt`` check may come without one."""
        when = self.jobs._time(s)
        row = require_delivery_connector(s, self.tenant, connector, token, when)
        entry = s.get(ConnectorGrant, (self.tenant, job_id))
        if (entry is None or entry.connector_id != connector or not compare_digest(entry.credential_digest, row.credential_digest)
                or not compare_digest(entry.grant_digest, digest("connector-delivery:" + grant))):
            raise DomainError("CONNECTOR_DELIVERY_DENIED", 403)
        route = self._route(row, entry.destination, entry.operation)
        if (not compare_digest(entry.route_digest, route.fingerprint)
                or (route.browser_origin is not None and origin != route.browser_origin and not (receipt and origin is None))):
            raise DomainError("CONNECTOR_DESTINATION_DENIED", 403)
        if transfer is not None:
            session = s.get(EnterpriseSession, (self.tenant, transfer.session_digest))
            if entry.expires_at <= when or session is None or session.expires_at <= when:
                raise DomainError("CONNECTOR_DELIVERY_EXPIRED", 409)
            self.jobs._authorize(s, self.tenant, session.user_id, ("TENANT_ADMIN", "OPERATOR"))
        return entry, route

    def identify(self, connector, authorization, limiter, peer):
        """Only an enrolled connector goes on. A failed check counts as anonymous traffic."""

        def authenticate():
            token = bearer(authorization)
            with self.jobs.database.transaction() as s:
                self.jobs._scope(s, self.tenant)
                require_delivery_connector(s, self.tenant, connector, token, self.jobs._time(s))

        limiter.authenticated(peer, self.tenant, authenticate)

    def admit(self, connector, authorization, limiter, peer, purpose="delivery"):
        """Spend the tenant and device buckets only for the enrolled connector itself. A receipt check has its own account
        bucket, so asking for an outcome never uses up the deliveries."""
        self.identify(connector, authorization, limiter, peer)
        limiter.admit_identity(account=f"{purpose}:{self.tenant}:{connector}", tenant=self.tenant, device=connector)

    def redeem(self, job_id, connector, authorization, grant, expected_digest, origin=None):
        from .tenant_release import ReleaseAttempt

        token = bearer(authorization)
        if not SECRET.fullmatch(grant or "") or not re.fullmatch(r"[0-9a-f]{64}", expected_digest or ""):
            raise DomainError("CONNECTOR_DELIVERY_DENIED", 403)

        def authorize(s, job, transfer):
            entry, _ = self._authorize(s, job_id, transfer, connector, token, grant, origin)
            if job is None or transfer is None:
                raise DomainError("CONNECTOR_DELIVERY_DENIED", 403)
            session = s.get(EnterpriseSession, (self.tenant, transfer.session_digest))
            if session.user_id != job.user_id:
                raise DomainError("CONNECTOR_DELIVERY_DENIED", 403)
            if not compare_digest(job.snapshot_hash, expected_digest):
                raise DomainError("CONNECTOR_CONTENT_MISMATCH", 409)
            return entry.scope()

        def publish(s, data, job, transfer):
            _, route = self._authorize(s, job_id, transfer, connector, token, grant, origin)
            attempt = s.get(ReleaseAttempt, (self.tenant, job_id))
            provider_version = None
            if route.operation == "WINDOWS_PICKUP":
                return data
            if route.operation == "SMTP_SUBMIT":
                if route.smtp_relay is not None:
                    bounded(PUBLISH_SECONDS, "SMTP_DELIVERY_UNCONFIRMED", route.smtp_relay.submit,
                            route.smtp_sender, route.destination, data)
                else:
                    from .synthetic_mail import submit_local

                    bounded(PUBLISH_SECONDS, "SMTP_DELIVERY_UNCONFIRMED", submit_local,
                            route.smtp_port, route.smtp_sender, route.destination, data)
            elif route.publication is not None:
                provider_version = bounded(PUBLISH_SECONDS, "CLOUD_PUBLICATION_UNCONFIRMED", route.publication.publish,
                                           job_id, data, expected_digest, attempt.event)
            else:
                from .local_publication import publish_once

                publish_once(route.directory, job_id, data, expected_digest)
            receipt = ConnectorReceipt(tenant_id=self.tenant, job_id=job_id, sha256=expected_digest,
                                       observed_at=self.jobs._time(s), provider_version=provider_version)
            s.add(receipt)
            return self._receipt(attempt, receipt)

        route = self.routes.get(connector)

        def inspect(s, data, scope):
            from .synthetic_mail import inspect_message

            inspect_message(s, self.tenant, data, route.smtp_sender, route.destination,
                            document_extractor=self.document_extractor, metrics=self.jobs.metrics)

        # The grant is bound to the operation of this route, so a mail grant always meets the inspection.
        mail = route is not None and route.operation == "SMTP_SUBMIT"
        return self.release.deliver(job_id, None, connector_authorize=authorize, preflight=inspect if mail else None,
                                    finalize=publish)

    @staticmethod
    def _receipt(attempt, receipt):
        state = "STARTED_UNCONFIRMED"
        if receipt is not None:
            state = {"SMTP_SUBMIT": "SMTP_ACCEPTED", "WINDOWS_PICKUP": "PICKUP_REPORTED"}.get(
                json.loads(attempt.event).get("operation"), "PUBLISHED")
        metadata = {"provider_version": receipt.provider_version} if receipt and receipt.provider_version else {}
        return dict(id=attempt.job_id, state=state,
                    sha256=receipt.sha256 if receipt else None, signed_release_start=json.loads(attempt.signed_head)) | metadata

    def observe(self, job_id, connector, authorization, grant, origin=None):
        token = bearer(authorization)
        if not SECRET.fullmatch(grant or ""):
            raise DomainError("CONNECTOR_DELIVERY_DENIED", 403)
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self._authorize(s, job_id, None, connector, token, grant, origin, receipt=True)
            self.release._lock(s)
            s.expire_all()  # the state may have changed before the lock
            entry, route = self._authorize(s, job_id, None, connector, token, grant, origin, receipt=True)
            return self._observe(s, entry, route)

    def report_pickup(self, job_id, connector, authorization, grant, receipt, signature):
        """Record what the enrolled device signed after it placed the file. It proves the report, not what happened later."""
        from .receipt_reconciliation import ReceiptReconciler
        from .tenant_release import ReleaseAttempt

        token = bearer(authorization)
        if not SECRET.fullmatch(grant or ""):
            raise DomainError("CONNECTOR_DELIVERY_DENIED", 403)
        with self.jobs.database.transaction() as s:
            self.release._lock(s)
            _, route = self._authorize(s, job_id, None, connector, token, grant, None)
            if route.observation_key is None:
                raise DomainError("CONNECTOR_OBSERVATION_UNSUPPORTED", 409)
            key = (self.tenant, job_id)
            attempt = s.get(ReleaseAttempt, key)
            if attempt is None:
                raise DomainError("CONNECTOR_OBSERVATION_UNRECONCILED", 409)
            tree, ack = self._witnessed(s, attempt)
            if (receipt["connector_id"], receipt["transfer_id"]) != (connector, job_id):
                raise DomainError("CONNECTOR_OBSERVATION_INVALID", 422)
            ReceiptReconciler({connector: route.observation_key}, tuple(self.release.witness.keys.values())).verify_pickup(
                receipt, signature, checkpoint=ack, event=attempt.event, sequence=attempt.sequence,
                path=tree.inclusion_proof(attempt.sequence - 1, ack["tree_size"]))
            stored = s.get(ConnectorReceipt, key)
            if stored is None:
                stored = ConnectorReceipt(tenant_id=self.tenant, job_id=job_id, sha256=receipt["file_sha256"],
                                          observed_at=self.jobs._time(s))
                s.add(stored)
            return self._receipt(attempt, stored)

    def _witnessed(self, s, attempt):
        """The committed log and a witness state that covers this attempt and agrees with it."""
        _, head = self.release._committed(s)
        tree = self.release._tree_from(s, attempt.sequence - 1)
        ack = bounded(LOCKED_SECONDS, "WITNESS_UNAVAILABLE", self.release.witness.status, self.tenant)
        size = ack["tree_size"]
        if (tree.root().hex() != head["root_hash"] or not attempt.sequence <= size <= tree.size or tree.root(size).hex() != ack["root_hash"]
                or (size == tree.size and ack["head_digest"] != _head_digest(head))):
            raise DomainError("WITNESS_RECONCILIATION_REQUIRED", 503)
        return tree, ack

    def _delegated(self, s, job_id, credentials):
        from .enterprise_jobs import ScanJob
        from .tenant_release import RELEASE_ROLES

        actor = self.release._session(s, credentials, RELEASE_ROLES)
        key = (self.tenant, job_id)
        job, entry = s.get(ScanJob, key), s.get(ConnectorGrant, key)
        if job is None or job.user_id != actor.user_id or entry is None:
            raise DomainError("NOT_FOUND", 404)
        return entry

    def precheck_reconcile(self, job_id, credentials):
        """Refuse a transfer that this member did not delegate, without a slot or the tenant lock."""
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self._delegated(s, job_id, credentials)

    def reconcile(self, job_id, credentials):
        with self.jobs.database.transaction() as s:
            self.release._lock(s)
            entry = self._delegated(s, job_id, credentials)
            row = s.get(ManagedConnector, (self.tenant, entry.connector_id))
            route = self._route(row, entry.destination, entry.operation)
            if not compare_digest(entry.route_digest, route.fingerprint):
                raise DomainError("CONNECTOR_DESTINATION_DENIED", 403)
            return self._observe(s, entry, route)

    def _observe(self, s, entry, route):
        from .tenant_release import ReleaseAttempt

        job_id = entry.job_id
        key = (self.tenant, job_id)
        attempt = s.get(ReleaseAttempt, key)
        if attempt is None:
            return {"id": job_id, "state": "NOT_STARTED"}
        receipt = s.get(ConnectorReceipt, key)
        if receipt is None and (route.directory is not None or route.publication is not None):
            event = json.loads(attempt.event)
            if any(event.get(k) != v for k, v in entry.scope().items()):
                raise DomainError("AUDIT_HEAD_INVALID", 503)
            version = None
            if route.publication is not None:
                version = bounded(PUBLISH_SECONDS, "CLOUD_SNAPSHOT_UNAVAILABLE", route.publication.observe,
                                  job_id, event["size"], event["sha256"], attempt.event)
                present = version is not None
            else:
                from .local_publication import observe_publication

                present = observe_publication(route.directory, job_id, event["sha256"])
            if present:
                self._witnessed(s, attempt)
                receipt = ConnectorReceipt(tenant_id=self.tenant, job_id=job_id, sha256=event["sha256"],
                                           observed_at=self.jobs._time(s), provider_version=version)
                s.add(receipt)
        return self._receipt(attempt, receipt)
