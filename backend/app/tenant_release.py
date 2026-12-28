"""Opt-in tenant delivery with revision fences and independently witnessed consumption."""

from contextlib import contextmanager, suppress
from datetime import UTC, datetime, timedelta
from hmac import compare_digest
import json
from time import monotonic
from uuid import UUID

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, ForeignKeyConstraint, Index, Integer, String, Text, UniqueConstraint, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Mapped, mapped_column

from .auth import digest
from .checkpoint_trust import _head_digest
from .crypto import fingerprint_bytes
from .crypto.log_tail import LogTail
from .crypto.transparency import leaf_hash, verify_head
from .db import Base, UTCDateTime, uid
from .enterprise_jobs import ROLES, JobFinding, Organization, ScanJob
from .errors import DomainError
from .snapshots import SnapshotRef
from .tenant_mac import well_formed
from .tenant_registry import changed_since, newest_action, record, require_seen, since_approval


TTL = timedelta(minutes=5)
APPROVAL_TTL = timedelta(minutes=30)
TRANSFER_LIMIT = 20
MEMBER_TRANSFER_LIMIT = 10  # one member leaves half of the places to the others
REAP_BATCH = 5  # expired transfers that one admission may clear under the tenant lock
REAP_SECONDS = 5.0
EVENT_LIMIT = 2000  # attempts without a stored frontier that one release may rehash under the tenant lock
RELEASE_ROLES = ("TENANT_ADMIN", "OPERATOR")
GENESIS = b"RootSentinel tenant release genesis v1:"


class PolicyChange(Base):
    __tablename__ = "enterprise_release_policies"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("enterprise_organizations.id"), primary_key=True)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    requested_by: Mapped[str] = mapped_column(String(36))
    decided_by: Mapped[str | None] = mapped_column(String(36))
    base_revision: Mapped[int] = mapped_column(Integer)
    revision: Mapped[int | None] = mapped_column(Integer)
    allow: Mapped[bool] = mapped_column(Boolean)
    status: Mapped[str] = mapped_column(String(12))
    expires_at = mapped_column(UTCDateTime(), nullable=False)
    __table_args__ = (
        UniqueConstraint("tenant_id", "revision"),
        ForeignKeyConstraint(("tenant_id", "requested_by"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        ForeignKeyConstraint(("tenant_id", "decided_by"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        CheckConstraint("base_revision >= 0 AND (decided_by IS NULL OR decided_by <> requested_by) AND "
                        "((status = 'PENDING' AND decided_by IS NULL AND revision IS NULL) OR "
                        "(status = 'REJECTED' AND decided_by IS NOT NULL AND revision IS NULL) OR "
                        "(status = 'APPROVED' AND decided_by IS NOT NULL AND revision = base_revision + 1 AND revision IS NOT NULL))",
                        name="ck_enterprise_release_policy"),
    )


# For each administrator. The places for a hold are apart, so no number of other proposals can keep anybody from a hold.
ALLOW_PROPOSAL_LIMIT = 10
HOLD_PROPOSAL_LIMIT = 3


class TenantTransfer(Base):
    __tablename__ = "enterprise_transfers"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    session_digest: Mapped[str] = mapped_column(String(64))
    source_commitment: Mapped[str | None] = mapped_column(String(64))
    merkle_root: Mapped[str] = mapped_column(String(64))
    policy_revision: Mapped[int] = mapped_column(Integer)
    expires_at = mapped_column(UTCDateTime(), nullable=False)
    purged: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    __table_args__ = (
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_scan_jobs.tenant_id", "enterprise_scan_jobs.id")),
        Index("ix_enterprise_transfer_expiry", "tenant_id", "purged", "expires_at"),
    )


class ReleaseAttempt(Base):
    __tablename__ = "enterprise_release_attempts"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer)
    event: Mapped[str] = mapped_column(Text)
    signed_head: Mapped[str] = mapped_column(Text)
    # The Merkle frontier of the log before this event. Rows from before migration 0029 have none.
    frontier: Mapped[str | None] = mapped_column(Text)
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence"),
        ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_transfers.tenant_id", "enterprise_transfers.job_id")),
        CheckConstraint("sequence >= 2", name="ck_enterprise_release_sequence"),
    )


class MacStart(Base):
    """The first event of a log that needs a MAC, stored once with that event. Without it, a log whose MACs were all
    removed would look like a log that never had one."""
    __tablename__ = "enterprise_release_mac_starts"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer)
    __table_args__ = (ForeignKeyConstraint(("tenant_id", "sequence"),
                                           ("enterprise_release_attempts.tenant_id", "enterprise_release_attempts.sequence")),)


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _mac(event):
    """The MAC of a stored event. An absent, null, empty or malformed one counts as missing."""
    evidence = json.loads(event).get("custody_mac")
    return evidence if well_formed(evidence) else None


@contextmanager
def _granted():
    """Name the step that an operator forgot after an upgrade: a table that this role may not use, or that is not there."""
    try:
        yield
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) in ("42501", "42P01") or "no such table" in str(error.orig):
            raise DomainError("RELEASE_GRANTS_MISSING", 503) from None
        raise


def _active(s, tenant):
    return s.scalar(select(PolicyChange).where(PolicyChange.tenant_id == tenant, PolicyChange.status == "APPROVED")
                    .order_by(PolicyChange.revision.desc()).limit(1))


def _policy_view(row, now):
    return dict(id=row.id, requested_by=row.requested_by, decided_by=row.decided_by,
                base_revision=row.base_revision, revision=row.revision, allow=row.allow,
                status="EXPIRED" if row.status == "PENDING" and row.expires_at <= now else row.status,
                expires_at=row.expires_at.isoformat())


class TenantRelease:
    def __init__(self, flow, signing, witness, *, audit_mac=None):
        if signing is None or witness is None:
            raise ValueError("Tenant delivery requires external signing and independent witnessing")
        self.flow, self.jobs, self.signing, self.witness = flow, flow.jobs, signing, witness
        self.tenant = flow.tenant
        if audit_mac is not None and audit_mac.tenant != self.tenant:
            raise ValueError("MAC custody belongs to another tenant")
        self.audit_mac = audit_mac

    def _lock(self, s):
        self.jobs._scope(s, self.tenant)
        if not self.jobs._tenant_lock(s, self.tenant):
            raise DomainError("TENANT_ACCESS_DENIED", 403)

    def _session(self, s, credentials, roles):
        session, role = self.flow._session(s, *credentials, True)
        if session.expires_at <= self.jobs._time(s):
            raise DomainError("AUTHENTICATION_REQUIRED", 401)
        if role not in roles:
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        return session

    def policy(self, user, offset):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            role = self.jobs._authorize(s, self.tenant, user, ROLES)
            active = _active(s, self.tenant)
            rows = s.scalars(select(PolicyChange).where(PolicyChange.tenant_id == self.tenant)
                             .order_by(PolicyChange.expires_at.desc(), PolicyChange.id).offset(offset).limit(50))
            stamp = self.jobs._time(s)
            result = dict(revision=active.revision if active else 0, allow=bool(active and active.allow),
                          changes=[_policy_view(row, stamp) for row in rows])
            if role != "OPERATOR":
                # The number is read before the list. A change that commits in between is then above the number, so nobody
                # can agree to a change that the list did not show.
                result["newest_action"] = newest_action(s, self.tenant)
                result["since_approval"] = since_approval(s, self.tenant)
            return result

    def propose(self, credentials, allow, base_revision, seen=None):
        """``seen`` is the newest action on the page of the proposer. Holding release needs none, so nothing can delay it."""
        with self.jobs.database.transaction() as s:
            self._lock(s)
            actor = self._session(s, credentials, ("TENANT_ADMIN",))
            active = _active(s, self.tenant)
            stamp = self.jobs._time(s)
            if base_revision != (active.revision if active else 0):
                raise DomainError("POLICY_STALE", 409)
            if allow:
                require_seen(s, self.tenant, seen)
            mine = select(func.count()).select_from(PolicyChange).where(
                PolicyChange.tenant_id == self.tenant, PolicyChange.status == "PENDING", PolicyChange.expires_at > stamp,
                PolicyChange.requested_by == actor.user_id, PolicyChange.allow.is_(allow))
            if not allow:  # a hold for an earlier revision can never be approved, so it takes no place
                mine = mine.where(PolicyChange.base_revision == base_revision)
            if s.scalar(mine) >= (ALLOW_PROPOSAL_LIMIT if allow else HOLD_PROPOSAL_LIMIT):
                raise DomainError("POLICY_PROPOSAL_LIMIT", 429)
            row = PolicyChange(tenant_id=self.tenant, id=uid(), requested_by=actor.user_id, base_revision=base_revision,
                               allow=allow, status="PENDING", expires_at=stamp + APPROVAL_TTL)
            s.add(row)
            record(self.jobs, s, self.tenant, actor.user_id, "RELEASE_PROPOSED", row.id, allow=allow)
            return _policy_view(row, stamp)

    def decide(self, credentials, identifier, approved, seen=None):
        with self.jobs.database.transaction() as s:
            self._lock(s)
            actor = self._session(s, credentials, ("TENANT_ADMIN",))
            row = s.get(PolicyChange, (self.tenant, identifier))
            if row is None:
                raise DomainError("NOT_FOUND", 404)
            stamp = self.jobs._time(s)
            if row.requested_by == actor.user_id:
                raise DomainError("POLICY_SELF_APPROVAL", 403)
            if row.status != "PENDING" or row.expires_at <= stamp:
                raise DomainError("POLICY_PROPOSAL_CLOSED", 409)
            active = _active(s, self.tenant)
            if approved:
                self.jobs._authorize(s, self.tenant, row.requested_by, ("TENANT_ADMIN",))
                if row.base_revision != (active.revision if active else 0):
                    raise DomainError("POLICY_STALE", 409)
                # The proposer did not know of a later change, so approving would make one administrator enough for it.
                if row.allow and changed_since(s, self.tenant, row.id):
                    raise DomainError("CHANGES_SINCE_PROPOSAL", 409)
                if row.allow:
                    require_seen(s, self.tenant, seen)
            row.status = "APPROVED" if approved else "REJECTED"
            row.decided_by = actor.user_id
            row.revision = row.base_revision + 1 if approved else None
            action = "PROPOSAL_REJECTED" if not approved else "RELEASE_ALLOWED" if row.allow else "RELEASE_HELD"
            record(self.jobs, s, self.tenant, actor.user_id, action, row.id, row.revision)
            return _policy_view(row, stamp)

    def submit(self, user, credentials, key: UUID, data, *, source_commitment=None, format_hint=None):
        from .intake import FrozenInput

        raw = data.data if isinstance(data, FrozenInput) else data
        if not raw:
            raise DomainError("EMPTY_TENANT_TRANSFER", 422)

        def bind(s, job, replay):
            actor = self._session(s, credentials, RELEASE_ROLES)
            if actor.user_id != user:
                raise DomainError("NOT_FOUND", 404)
            existing = s.get(TenantTransfer, (self.tenant, job.id)) if replay else None
            token_digest = digest(credentials[0])
            if replay:
                if (existing is None or existing.source_commitment != source_commitment
                        or not compare_digest(existing.session_digest, token_digest)):
                    raise DomainError("IDEMPOTENCY_CONFLICT", 409)
                return
            policy = _active(s, self.tenant)
            if policy is None or not policy.allow:
                raise DomainError("TENANT_RELEASE_POLICY_HOLD", 409)
            self._reap(s, REAP_BATCH)
            held = TenantTransfer.tenant_id == self.tenant, TenantTransfer.purged.is_(False)
            if s.scalar(select(func.count()).select_from(TenantTransfer).where(*held)) >= TRANSFER_LIMIT:
                raise DomainError("TENANT_TRANSFER_CAPACITY", 429)
            mine = select(func.count()).select_from(TenantTransfer).join(
                ScanJob, (ScanJob.tenant_id == TenantTransfer.tenant_id) & (ScanJob.id == TenantTransfer.job_id)).where(
                *held, TenantTransfer.expires_at > self.jobs._time(s), ScanJob.user_id == user)
            if s.scalar(mine) >= MEMBER_TRANSFER_LIMIT:
                raise DomainError("TRANSFER_MEMBER_LIMIT", 429)
            s.add(TenantTransfer(tenant_id=self.tenant, job_id=job.id, session_digest=token_digest,
                                 merkle_root=fingerprint_bytes(raw).manifest.merkle_root,
                                 source_commitment=source_commitment,
                                 policy_revision=policy.revision, expires_at=self.jobs._time(s) + TTL))

        return self.jobs.admit(self.tenant, user, key, data, bind_transfer=bind, format_hint=format_hint)

    def _eligible(self, s, identifier, credentials, *, connector_authorize=None):
        from .connector_delivery import ConnectorGrant

        job = s.get(ScanJob, (self.tenant, identifier))
        item = s.get(TenantTransfer, (self.tenant, identifier))
        actor = self._session(s, credentials, RELEASE_ROLES) if connector_authorize is None else None
        scope = connector_authorize(s, job, item) if connector_authorize is not None else {}
        if job is None or item is None or (actor is not None and (
                job.user_id != actor.user_id or not compare_digest(item.session_digest, digest(credentials[0])))):
            raise DomainError("NOT_FOUND", 404)
        if connector_authorize is None:
            if s.get(ConnectorGrant, (self.tenant, identifier)) is not None:
                raise DomainError("CONNECTOR_DELIVERY_REQUIRED", 409)
        policy = _active(s, self.tenant)
        self.jobs.require_backend(job)
        if (job.state != "SUCCEEDED" or job.decision != "ALLOW" or item.expires_at <= self.jobs._time(s)
                or (job.inspection_profile != "rs-enterprise-exact-v1" and not job.inspection_completed)
                or policy is None or not policy.allow or item.policy_revision != policy.revision
                or job.registry_revision != s.get(Organization, self.tenant).registry_revision):
            raise DomainError("TENANT_RELEASE_INELIGIBLE", 409)
        return job, item, scope

    def precheck(self, identifier, credentials):
        """Refuse without a slot or the tenant lock whatever ``deliver`` would refuse. ``deliver`` repeats every check."""
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self._eligible(s, identifier, credentials)
            if s.get(ReleaseAttempt, (self.tenant, identifier)) is not None:
                raise DomainError("TENANT_RELEASE_CONSUMED", 409)

    def status(self, user, identifier):
        from .connector_delivery import ConnectorGrant

        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self.jobs._authorize(s, self.tenant, user, RELEASE_ROLES)
            key = (self.tenant, identifier)
            job = s.get(ScanJob, key)
            item = s.get(TenantTransfer, key)
            if job is None or item is None or job.user_id != user:
                raise DomainError("NOT_FOUND", 404)
            attempt = s.get(ReleaseAttempt, key)
            result = dict(id=identifier, state=job.state, decision=job.decision, release_started=attempt is not None,
                          expired=item.expires_at <= self.jobs._time(s), release_authorized=False,
                          delegated=s.get(ConnectorGrant, key) is not None)
            if attempt is not None:
                tree = self._tree_from(s, attempt.sequence - 1, through=attempt.sequence, limit=EVENT_LIMIT)
                result["signed_release_start"] = self._verified_head(attempt, tree)
                result["release_event"] = event = json.loads(attempt.event)
                if event["job_id"] != identifier:
                    raise DomainError("AUDIT_HEAD_INVALID", 503)
            if s.get(JobFinding, key) is not None:
                result["incident_id"] = identifier
            if item.source_commitment is not None:
                result["source_commitment"] = item.source_commitment
            return result

    def dependency_state(self):
        return self._status(lambda s: None)["state"]

    def witness_status(self, user):
        return self._status(lambda s: self.jobs._authorize(s, self.tenant, user, ("TENANT_ADMIN", "ANALYST")))

    def _status(self, authorize):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            authorize(s)
            self._require_grants(s)
            row = s.scalar(select(ReleaseAttempt).where(ReleaseAttempt.tenant_id == self.tenant)
                           .order_by(ReleaseAttempt.sequence.desc()).limit(1))
            head = json.loads(row.signed_head) if row else None
        return self._witness_state(head)

    def _witness_state(self, head):
        ack = self.witness.status(self.tenant)
        local_size = head["tree_size"] if head else 1
        root = head["root_hash"] if head else self._tree().root().hex()
        if ack["tree_size"] < local_size:
            state = "BEHIND"
        elif (ack["tree_size"] == local_size and ack["root_hash"] == root
              and (head is None or ack["head_digest"] == _head_digest(head))):
            state = "MATCHED"
        else:
            state = "CONFLICT"
        return dict(state=state, local_size=local_size, acknowledged_size=ack["tree_size"], witness_key_id=ack["key_id"],
                    witness_epoch=ack["epoch"], root_hash=ack["root_hash"])

    def _head(self, tree, stamp):
        fields = dict(log_id=self.tenant, key_id=self.signing.active_id, tree_size=tree.size,
                      root_hash=tree.root().hex(), timestamp=stamp.isoformat(timespec="microseconds").replace("+00:00", "Z"))
        signature = self.signing.sign(fields)
        if not verify_head(self.signing.public_key(fields["key_id"]), fields, signature):
            raise DomainError("TRANSPARENCY_SIGNING_FAILED", 503)
        return fields | {"signature": signature.hex()}

    def _tree(self):
        tree = LogTail()
        tree.append(leaf_hash(GENESIS + self.tenant.encode("ascii")))
        return tree

    def _verified_head(self, attempt, tree):
        try:
            head = json.loads(attempt.signed_head)
            fields = {key: value for key, value in head.items() if key != "signature"}
            if ((fields["log_id"], fields["tree_size"], fields["root_hash"]) != (self.tenant, tree.size, tree.root().hex())
                    or not verify_head(self.signing.public_key(fields["key_id"]), fields, bytes.fromhex(head["signature"]))):
                raise ValueError("Invalid historical checkpoint")
        except (ValueError, KeyError, TypeError, AttributeError):
            raise DomainError("AUDIT_HEAD_INVALID", 503) from None
        return head

    def _verified_attempt(self, attempt, tree):
        head = self._verified_head(attempt, tree)
        self._verify_event_mac(attempt.event)
        return head

    def _restore(self, size, frontier):
        try:
            return LogTail(size, frontier)
        except ValueError:
            raise DomainError("AUDIT_HEAD_INVALID", 503) from None

    def _tree_from(self, s, base, *, through=None, limit=None):
        """The log with every size from ``base`` on, starting at the nearest stored frontier."""
        mine = ReleaseAttempt.tenant_id == self.tenant
        start = s.execute(select(ReleaseAttempt.sequence, ReleaseAttempt.frontier).where(
            mine, ReleaseAttempt.sequence <= base + 1, ReleaseAttempt.frontier.is_not(None))
            .order_by(ReleaseAttempt.sequence.desc()).limit(1)).first()
        tree = self._restore(start.sequence - 1, start.frontier) if start is not None else self._tree()
        rows = select(ReleaseAttempt.sequence, ReleaseAttempt.event).where(mine, ReleaseAttempt.sequence > tree.size)
        if through is not None:
            rows = rows.where(ReleaseAttempt.sequence <= through)
        if limit is not None:
            rows = rows.limit(limit + 1)
        for count, (sequence, event) in enumerate(
                s.execute(rows.order_by(ReleaseAttempt.sequence).execution_options(yield_per=500)), start=1):
            if limit is not None and count > limit:
                raise DomainError("AUDIT_CAPACITY", 503)
            if sequence != tree.size + 1:
                raise DomainError("AUDIT_HEAD_INVALID", 503)
            tree.append(leaf_hash(event.encode("ascii")))
        return tree

    def _mac_start(self, s):
        with _granted():
            return s.scalar(select(MacStart.sequence).where(MacStart.tenant_id == self.tenant))

    def _require_grants(self, s):
        """What a release needs from the grants file for the stored start of the MACs, without a release."""
        self._mac_start(s)
        if s.get_bind().dialect.name == "postgresql" and not s.scalar(
                select(func.has_table_privilege(MacStart.__tablename__, "INSERT"))):
            raise DomainError("RELEASE_GRANTS_MISSING", 503)

    def _committed(self, s):
        """The log at the last committed attempt. Its frontier and event must reproduce its signed root. The caller holds
        the tenant lock."""
        last = s.scalar(select(ReleaseAttempt).where(ReleaseAttempt.tenant_id == self.tenant)
                        .order_by(ReleaseAttempt.sequence.desc()).limit(1))
        start = self._mac_start(s)
        if start is not None:
            if self.audit_mac is None:
                raise DomainError("AUDIT_MAC_UNAVAILABLE", 503)
            if last is None or last.sequence < start or _mac(last.event) is None:
                raise DomainError("AUDIT_MAC_MISSING", 503)
        # The next event is the first one with a MAC, so no earlier event may have one. This is read once in the life of a log.
        elif self.audit_mac is not None and s.scalar(select(ReleaseAttempt.sequence).where(
                ReleaseAttempt.tenant_id == self.tenant, ReleaseAttempt.event.contains('"custody_mac":', autoescape=True))
                .limit(1)) is not None:
            raise DomainError("AUDIT_MAC_MISSING", 503)
        if last is None:
            return self._tree(), None
        tree = self._tree_from(s, last.sequence - 1, limit=EVENT_LIMIT)
        return tree, self._verified_attempt(last, tree)

    def _verified_history(self, s):
        """Rehash every attempt from the genesis leaf and check each event, stored frontier, signature and MAC.

        From the first event with a MAC on, every event needs one, and the stored number has to name that event."""
        tree, head, first = self._tree(), None, None
        rows = s.scalars(select(ReleaseAttempt).where(ReleaseAttempt.tenant_id == self.tenant)
                         .order_by(ReleaseAttempt.sequence).execution_options(yield_per=500))
        for attempt in rows:
            before = tree.frontier()
            if attempt.sequence != tree.size + 1 or attempt.frontier not in (None, before):
                raise DomainError("AUDIT_HEAD_INVALID", 503)
            tree = LogTail(tree.size, before)  # keeps only the frontier in memory
            tree.append(leaf_hash(attempt.event.encode("ascii")))
            head = self._verified_attempt(attempt, tree)
            if _mac(attempt.event) is not None:
                first = first or attempt.sequence
            elif first is not None:
                raise DomainError("AUDIT_MAC_MISSING", 503)
        # Read after the rows: a release that stored the number meanwhile has an event above the ones that were read.
        start = self._mac_start(s)
        if start != first and not (first is None and start > tree.size):
            raise DomainError("AUDIT_MAC_MISSING", 503)
        return tree, head

    def _consistency(self, first, second):
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            return self._tree_from(s, first, through=second).consistency_proof(first, second)

    def _covering(self, sequence, size):
        """The committed later head with its proofs for the attempt at ``sequence``, or None when it is not stored."""
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            later = s.scalar(select(ReleaseAttempt.signed_head).where(
                ReleaseAttempt.tenant_id == self.tenant, ReleaseAttempt.sequence == size))
            if later is None:
                return None
            tree = self._tree_from(s, sequence - 1, through=size)
        return json.loads(later), tree.consistency_proof(sequence, size), tree.inclusion_proof(sequence - 1, size)

    def _verify_event_mac(self, canonical):
        evidence = _mac(canonical)
        if evidence is not None:
            if self.audit_mac is None:
                raise DomainError("AUDIT_MAC_UNAVAILABLE", 503)
            event = json.loads(canonical)
            del event["custody_mac"]
            self.audit_mac.verify(_json(event), evidence)

    def verify_rotation(self):
        """Check the whole history and new custody without submitting an equal-size head to the witness.

        One statement reads the append-only rows, so releases are not blocked while a long log is checked.
        """
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            tree, previous = self._verified_history(s)
            stamp = self.jobs._time(s)
        state = self._witness_state(previous)
        if state["state"] != "MATCHED":
            raise DomainError("WITNESS_RECONCILIATION_REQUIRED", 503)
        probe = self._head(tree, stamp)
        if self.audit_mac is not None:
            payload = _json(dict(kind="TENANT_RELEASE_STARTED", tenant_id=self.tenant, probe="custody-readiness"))
            self.audit_mac.verify(payload, self.audit_mac.sign(payload))
        return state | {"previous_signer": previous["key_id"] if previous else None,
                        "configured_signer": probe["key_id"]}

    def anchor(self):
        with self.jobs.database.transaction() as s:
            self._lock(s)
            if s.scalar(select(ReleaseAttempt.job_id).where(ReleaseAttempt.tenant_id == self.tenant).limit(1)):
                raise DomainError("WITNESS_ALREADY_IN_USE", 409)
            return self._head(self._tree(), datetime(1970, 1, 1, tzinfo=UTC))

    def _content(self, s, identifier, credentials, connector_authorize):
        """The verified bytes of a transfer that may be released now, and what that depends on."""
        job, item, scope = self._eligible(s, identifier, credentials, connector_authorize=connector_authorize)
        if s.get(ReleaseAttempt, (self.tenant, identifier)) is not None:
            raise DomainError("TENANT_RELEASE_CONSUMED", 409)
        ref = SnapshotRef(job.snapshot_id, job.snapshot_size, job.snapshot_hash)
        organization = s.get(Organization, self.tenant)
        basis = (ref, scope, item.policy_revision, organization.registry_revision, organization.inspection_profile)
        try:
            data = ref.verify(self.jobs.storage(s, self.tenant).capture(ref.id))
        except (OSError, ValueError):
            raise DomainError("SNAPSHOT_INTEGRITY_FAILURE", 503) from None
        if not compare_digest(fingerprint_bytes(data).manifest.merkle_root, item.merkle_root):
            raise DomainError("SNAPSHOT_INTEGRITY_FAILURE", 503)
        return job, item, scope, ref, data, basis

    def deliver(self, identifier, credentials, *, connector_authorize=None, preflight=None, finalize=None):
        """Release once. ``preflight`` may be slow, so it runs before the tenant lock. Its result is used only when the lock
        shows the same content, route, policy and registry revision that it started from. The revisions only ever grow, so
        nothing can change and change back in between."""
        attempt_key = (self.tenant, identifier)
        inspected = None
        if preflight is not None:
            with self.jobs.database.transaction() as s:
                self.jobs._scope(s, self.tenant)
                _, _, scope, _, data, inspected = self._content(s, identifier, credentials, connector_authorize)
                preflight(s, data, scope)
        with self.jobs.database.transaction() as s:
            self._lock(s)
            job, item, scope, ref, data, basis = self._content(s, identifier, credentials, connector_authorize)
            if preflight is not None and basis != inspected:
                raise DomainError("TENANT_RELEASE_INELIGIBLE", 409)
            tree, _ = self._committed(s)
            frontier = tree.frontier()
            origin = {"source_commitment": item.source_commitment} if item.source_commitment else {}
            payload = dict(kind="TENANT_RELEASE_STARTED", tenant_id=self.tenant, job_id=identifier, actor=job.user_id,
                               policy_revision=item.policy_revision, registry_revision=job.registry_revision, sha256=ref.sha256,
                           merkle_root=item.merkle_root, size=ref.size, started_at=self.jobs._time(s).isoformat()) | scope | origin
            if job.inspection_profile != "rs-enterprise-exact-v1":
                payload["inspection_profile"] = job.inspection_profile
            if self.audit_mac is not None:
                payload["custody_mac"] = self.audit_mac.sign(_json(payload))
            event = _json(payload)
            leaf = leaf_hash(event.encode("ascii"))
            tree.append(leaf)
            head = self._head(tree, self.jobs._time(s))
            s.add(ReleaseAttempt(tenant_id=self.tenant, job_id=identifier, sequence=head["tree_size"],
                                 event=event, signed_head=_json(head), frontier=frontier))
            if self.audit_mac is not None and self._mac_start(s) is None:
                s.flush()
                with _granted():
                    s.add(MacStart(tenant_id=self.tenant, sequence=head["tree_size"]))
                    s.flush()
        try:
            start = monotonic()
            try:
                self.witness.require_ack(head, self._consistency, leaf=leaf, public_key=self.signing.public_key,
                                         covering=lambda size: self._covering(head["tree_size"], size))
            except Exception:
                self.jobs.metrics.record("witness", "error", start)
                raise
            self.jobs.metrics.record("witness", "ok", start)
            with self.jobs.database.transaction() as s:
                self._lock(s)
                job, item, _ = self._eligible(s, identifier, credentials, connector_authorize=connector_authorize)
                if finalize is not None:
                    start = monotonic()
                    try:
                        data = finalize(s, data, job, item)
                    except Exception:
                        self.jobs.metrics.record("connector", "error", start)
                        raise
                    self.jobs.metrics.record("connector", "ok", start)
        finally:
            # Once committed, a timeout, disconnect or uncertain delivery never restores the attempt.
            with suppress(Exception):
                with self.jobs.database.transaction() as s:
                    self._lock(s)
                    self.jobs.storage(s, self.tenant).remove(ref.id)
                    s.get(TenantTransfer, attempt_key).purged = True
        return data

    def reap_expired(self):
        with self.jobs.database.transaction() as s:
            self._lock(s)
            self.jobs._cancel_abandoned(s, self.tenant)
            for transfer, snapshot_id in self._expired(s, 20):
                self.jobs.storage(s, self.tenant).remove(snapshot_id)
                transfer.purged = True

    def _reap(self, s, limit):
        """Give expired slots back during an admission, which already holds the tenant lock. Nothing runs when idle.

        A storage fault or a slow provider ends the batch. That transfer keeps its slot until a later admission.
        """
        started = monotonic()
        for transfer, snapshot_id in self._expired(s, limit):
            try:
                with s.begin_nested():
                    self.jobs.storage(s, self.tenant).remove(snapshot_id)
                    transfer.purged = True
            except (DomainError, OSError):
                self.jobs.metrics.record("snapshot", "error")
                return
            if monotonic() - started > REAP_SECONDS:
                return

    def _expired(self, s, limit):
        return s.execute(select(TenantTransfer, ScanJob.snapshot_id).join(
            ScanJob, (TenantTransfer.tenant_id == ScanJob.tenant_id) & (TenantTransfer.job_id == ScanJob.id))
            .where(TenantTransfer.tenant_id == self.tenant, TenantTransfer.purged.is_(False),
                   TenantTransfer.expires_at <= self.jobs._time(s),
                   ScanJob.snapshot_backend == self.jobs.snapshot_backend,
                   ScanJob.state.in_(("SUCCEEDED", "FAILED", "CANCELLED")))
            .order_by(TenantTransfer.expires_at, TenantTransfer.job_id).limit(limit)).all()
