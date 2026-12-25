"""Single-use transfer orchestration. No response bytes are sent by this module."""
from datetime import timedelta
from hashlib import sha256
import hmac
import json
from threading import Lock
import time
from sqlalchemy import select, func

from . import winnowing_eval
from .audit import AuditService, KeyRing
from .checkpoint_trust import ExternalSigningProvider, ReleaseTrust
from .transparency import SigningKeys, head_view
from .crypto.transparency import event_leaf, leaf_hash
from .db import now
from .errors import DomainError
from .gateway_models import AuditEvent, Incident, ReleaseAttempt, Transfer, TransparencyHead
from .gateway_schemas import TransferView
from .incidents import create_incident
from .models import PolicyVersion, SessionRecord, User
from .policy import ENTERPRISE_RULE_SETS
from .registry import bound_lock_wait, is_lock_timeout, lock_state
from .scans import get_scan, needs_winnowing, predecode, run_scan
from .snapshots import RetainedSnapshots, SnapshotRef, SnapshotStore
from .synthetic import require_consistent_seeds

TRANSITIONS = {
    "SCANNING": {"ALLOWED", "BLOCKED", "ERROR"},
    "ALLOWED": {"RELEASE_STARTED", "EXPIRED", "STALE", "ERROR"},
    "RELEASE_STARTED": {"STREAM_FINISHED", "DELIVERY_UNKNOWN"},
}


def transition(transfer, target, reason):
    if target not in TRANSITIONS.get(transfer.state, set()):
        raise DomainError("TRANSFER_TRANSITION_DENIED", 409)
    transfer.state, transfer.reason, transfer.updated_at = target, reason, now()


class Gateway:
    def __init__(self, database, settings, *, snapshot_store: RetainedSnapshots | None = None,
                 signing_provider: ExternalSigningProvider | None = None, release_trust: ReleaseTrust | None = None,
                 document_extractor=None):
        self.db, self.settings = database, settings
        if document_extractor is not None and not (settings.enterprise_detection_enabled and settings.independent_release_required):
            raise ValueError("Document parsing requires explicit enterprise inspection and witnessed release")
        self.document_extractor = document_extractor
        if settings.independent_release_required:
            if not isinstance(signing_provider, ExternalSigningProvider) or not isinstance(release_trust, ReleaseTrust):
                raise ValueError("Independent release requires an external signer and a pinned witness")
            signing = signing_provider
            self.release_trust = release_trust
        else:
            signing = SigningKeys.load(settings.transparency_key_file)
            self.release_trust = None
        self.store = snapshot_store if snapshot_store is not None else SnapshotStore(settings.paths.runtime / "retained")
        self.audit = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root, signing)
        # The earliest expires_at among ALLOWED transfers, or None when there is none. Held in memory so that
        # maintenance can decide without a database call whether anything is due. It may be earlier than the
        # truth (a released transfer leaves its time behind: one extra pass), never later: every writer holds
        # the registry lock, and a failed pass resets it to "now".
        self.next_due = None
        self.due_lock = Lock()
        self.visitors = None  # set by create_app

    def note_due(self, when):
        with self.due_lock:
            self.next_due = when if self.next_due is None else min(self.next_due, when)

    def load_due(self):
        """Startup without restart recovery (no audit key file or checkpoint root): one query sets the due time."""
        with self.db.transaction() as s:
            remaining = s.scalar(select(func.min(Transfer.expires_at)).where(Transfer.state == "ALLOWED"))
        with self.due_lock:
            self.next_due = remaining

    def maintain(self):
        """One maintenance tick. Makes no database call unless an expiry is due or snapshot files exist."""
        with self.due_lock:
            due = self.next_due is not None and self.next_due <= now()
        if due or self.store.pending():
            return self.recover(expire=due)
        return None

    def owned(self, s, actor, identifier, release=False):
        transfer = s.get(Transfer, identifier)
        if transfer is None or ((release or actor.own_only) and transfer.actor_id != actor.id):
            raise DomainError("NOT_FOUND", 404)
        return transfer

    def view(self, s, actor, identifier):
        t = self.owned(s, actor, identifier)
        scan = get_scan(s, actor, t.scan_id) if t.scan_id else None
        incident = s.scalar(select(Incident.id).where(Incident.transfer_id == t.id))
        return TransferView(**{k: getattr(t, k) for k in TransferView.model_fields if k not in {"scan", "incident_id", "release_eligible"}},
            scan=scan, incident_id=incident, release_eligible=t.state == "ALLOWED" and t.expires_at > now() and t.actor_id == actor.id)

    def submit(self, actor, filename, snapshot, idempotency_key):
        actor.require("ADMIN", "ANALYST", "EMPLOYEE", "VISITOR")
        digest = snapshot.file_sha256 or sha256(snapshot.data).hexdigest()
        created = False
        try:
            with self.db.transaction() as s:
                bound_lock_wait(s)
                lock_state(s)
                previous = s.scalar(select(Transfer).where(Transfer.actor_id == actor.id, Transfer.idempotency_key == idempotency_key))
                if previous:
                    actual_digest = sha256(snapshot.data).hexdigest() if snapshot.file_sha256 is not None else digest
                    if (actual_digest != digest or previous.filename != filename or previous.file_sha256 != digest
                            or previous.file_size != len(snapshot.data)):
                        raise DomainError("IDEMPOTENCY_CONFLICT", 409)
                    return self.view(s, actor, previous.id)
                if actor.role == "VISITOR":
                    require_consistent_seeds(s)
                    self.visitors.consume_submission(s, actor)  # per session cap and audit ceiling; refusals write nothing
                pending = select(func.count()).select_from(Transfer).where(Transfer.state.in_(["SCANNING", "ALLOWED", "RELEASE_STARTED"]))
                if s.scalar(pending) >= 20 or s.scalar(pending.where(Transfer.actor_id == actor.id)) >= 10:
                    raise DomainError("PENDING_TRANSFER_CAPACITY", 429)
                self.audit.keys.key(self.audit.keys.active_id)
                self.audit.checkpoint()  # required independent storage available
                self.audit.log.signing.require()  # a release needs a signed tree head; refuse before storing anything
                self.store.save(snapshot)
                created = True
                t = Transfer(actor_id=actor.id, idempotency_key=idempotency_key, filename=filename,
                    snapshot_id=snapshot.id, file_sha256=digest, file_size=len(snapshot.data), state="SCANNING",
                    reason="EVALUATING", expires_at=now() + timedelta(seconds=self.settings.retention_seconds))
                s.add(t); s.flush()
                identifier = t.id
                self.audit.append(s, "TRANSFER_SUBMITTED", actor.id, t.id, digest=digest, size=len(snapshot.data))
                prepare = needs_winnowing(s)
            # The decode step of rs-policy-v4 is pure CPU on the upload: it runs here, after admission and before the
            # transaction that takes the registry lock, so the lock covers the lookups and the writes only.
            decoded = predecode(snapshot)
            prepared = winnowing_eval.prepare(snapshot.data, decoded) if prepare else None
            try:
                result, target = self._evaluate_submission(actor, filename, snapshot, identifier, decoded, prepared)
            except winnowing_eval.PreparationRequired:
                prepared = winnowing_eval.prepare(snapshot.data, decoded)
                result, target = self._evaluate_submission(actor, filename, snapshot, identifier, decoded, prepared)
            if target != "ALLOWED":
                self.store.remove(snapshot.id)
            return result
        except Exception as error:
            if created:
                try:
                    with self.db.transaction() as s:
                        bound_lock_wait(s)
                        lock_state(s)
                        t = s.scalar(select(Transfer).where(Transfer.snapshot_id == snapshot.id))
                        if t and t.state == "SCANNING":
                            transition(t, "ERROR", "EVALUATION_FAILED")
                            self.audit.append(s, "TRANSFER_ERROR", actor.id, t.id, reason="EVALUATION_FAILED")
                finally:
                    self.store.remove(snapshot.id)
            if is_lock_timeout(error):
                # Waited the bounded time for the registry lock. Before the transfer exists this is a plain refusal that
                # wrote nothing and charged nothing (the first transaction rolled back). After it (the second transaction)
                # the transfer is already audited, so it ends in ERROR like any failed evaluation.
                raise DomainError("SCAN_CAPACITY", 503) from None
            raise

    def _evaluate_submission(self, actor, filename, snapshot, identifier, decoded, prepared):
        with self.db.transaction() as s:
            bound_lock_wait(s)
            lock_state(s)
            t = self.owned(s, actor, identifier)
            if t.state != "SCANNING":
                raise DomainError("TRANSFER_TRANSITION_DENIED", 409)
            scan = run_scan(s, actor, filename, snapshot, decoded=decoded, winnowing=prepared,
                            enterprise_enabled=self.settings.enterprise_detection_enabled,
                            document_extractor=self.document_extractor)
            if (scan.detection.manifest.file_size != t.file_size
                    or not hmac.compare_digest(scan.detection.manifest.file_sha256, t.file_sha256)):
                raise DomainError("SNAPSHOT_INTEGRITY_FAILURE", 503)
            t.scan_id = scan.id
            target = {"ALLOW": "ALLOWED", "BLOCK": "BLOCKED"}.get(scan.decision.outcome, "ERROR")
            transition(t, target, scan.decision.reason)
            if target == "ALLOWED":
                self.note_due(t.expires_at)  # under the registry lock; a rollback only costs one early pass
            self.audit.append(s, "SCAN_COMPLETED", actor.id, t.id, scan_id=scan.id)
            details = dict(scan_id=scan.id, policy_id=scan.policy_id, registry_revision=scan.detection.registry_revision,
                digest=t.file_sha256, size=t.file_size, state=target,
                expires=t.expires_at.isoformat(timespec="microseconds").replace("+00:00", "Z"))
            if scan.decision.reason == "CANARY_TOKEN_MATCHED" or scan.decision.reason.startswith(
                    ("NORMALIZED_", "NORMALIZATION_", "DECODED_", "DECODING_", "ZIP_", "INSPECTION_", "SOURCE_", "DOCUMENT_")):
                # The chained event records the decision reason. Match identifiers stay in the scan evidence.
                details["reason"] = scan.decision.reason
            self.audit.append(s, "DECISION_" + target if target != "ERROR" else "TRANSFER_ERROR", actor.id, t.id, **details)
            if target == "BLOCKED":
                create_incident(s, t, scan, self.audit)
            return self.view(s, actor, identifier), target

    @staticmethod
    def _require_session(s, actor):
        # Lock user before session, matching password-reset/revocation write order.
        # PostgreSQL row locks serialize revocation with acquisition; SQLite's
        # registry UPDATE already holds the writer lock for this transaction.
        user = s.scalar(select(User).where(User.id == actor.id).with_for_update())
        session = s.scalar(select(SessionRecord).where(SessionRecord.id == actor.session_id).with_for_update())
        if not session or session.user_id != actor.id or session.revoked_at or session.expires_at <= now() or not user or not user.enabled:
            raise DomainError("AUTHENTICATION_REQUIRED", 401)

    def _covering(self, sequence, size):
        """The stored later head with its proofs for the event at ``sequence``, or None when it is not stored."""
        with self.db.transaction() as s:
            events = self.audit.synced(s).sequence
            row = s.get(TransparencyHead, size)
            if row is None or size > events:
                return None
            log = self.audit.log
            proofs = log.consistency(sequence, size)["path"], log.inclusion(sequence - 1, size)["path"]
            return (head_view(row), *([bytes.fromhex(node) for node in proof] for proof in proofs))

    def _recheck_started(self, actor, identifier):
        """The witness wait holds no lock, so what made the consumed transfer eligible is checked again."""
        with self.db.transaction() as s:
            state = lock_state(s)
            t = self.owned(s, actor, identifier, release=True)
            self._require_session(s, actor)
            scan = get_scan(s, actor, t.scan_id)
            if (t.state != "RELEASE_STARTED" or t.expires_at <= now() or scan.decision.outcome != "ALLOW"
                    or state.revision != scan.detection.registry_revision or state.policy_id != scan.policy_id):
                raise DomainError("TRANSFER_STALE", 409)

    def release(self, actor, identifier):
        failure, data, snapshot_id, committed_head, leaf = None, None, None, None, None
        with self.db.transaction() as s:
            state = lock_state(s)
            t = self.owned(s, actor, identifier, release=True)
            self._require_session(s, actor)
            # The signing key must be present, and the stored chain must agree with the latest signed tree head
            # and the tree in memory. Only the events after that head are read again (docs/audit-spec.md).
            self.audit.log.signing.require()
            self.audit.verify_tail(s)
            self.audit.append(s, "RELEASE_ATTEMPT", actor.id, t.id)
            if t.state != "ALLOWED":
                failure = DomainError("TRANSFER_NOT_ALLOWED", 409)
            elif t.expires_at <= now():
                transition(t, "EXPIRED", "RELEASE_WINDOW_EXPIRED")
                failure = DomainError("TRANSFER_EXPIRED", 410)
            else:
                scan = get_scan(s, actor, t.scan_id)
                if scan.decision.outcome != "ALLOW":
                    transition(t, "ERROR", "DECISION_MISMATCH")
                    failure = DomainError("TRANSFER_NOT_ALLOWED", 409)
                elif state.revision != scan.detection.registry_revision or state.policy_id != scan.policy_id:
                    transition(t, "STALE", "REVISIONS_CHANGED")
                    failure = DomainError("TRANSFER_STALE", 409)
                elif (not self.settings.enterprise_detection_enabled
                      and s.get(PolicyVersion, state.policy_id).rule_set in ENTERPRISE_RULE_SETS):
                    transition(t, "ERROR", "ENTERPRISE_POLICY_DISABLED")
                    failure = DomainError("TRANSFER_NOT_ALLOWED", 409)
                else:
                    try:
                        # Bind persisted decision metadata to a verified audit event.
                        records = s.scalars(select(AuditEvent).where(AuditEvent.resource_id == t.id).order_by(AuditEvent.sequence).limit(20000)).all()
                        decisions = [json.loads(e.canonical) for e in records if json.loads(e.canonical)["kind"] == "DECISION_ALLOWED"]
                        expected = {"scan_id": scan.id, "policy_id": scan.policy_id, "registry_revision": scan.detection.registry_revision,
                            "digest": t.file_sha256, "size": t.file_size, "state": "ALLOWED", "expires": t.expires_at.isoformat(timespec="microseconds").replace("+00:00", "Z")}
                        if len(decisions) != 1 or decisions[0]["details"] != expected or decisions[0]["actor_id"] != actor.id:
                            raise DomainError("DECISION_INTEGRITY_FAILURE", 503)
                        m = scan.detection.manifest
                        if t.file_size != m.file_size or not hmac.compare_digest(t.file_sha256, m.file_sha256):
                            raise DomainError("SNAPSHOT_INTEGRITY_FAILURE", 503)
                        reference = SnapshotRef(t.snapshot_id, t.file_size, t.file_sha256)
                        data = reference.verify(self.store.capture(reference.id))
                    except (OSError, ValueError, DomainError):
                        data = None
                        transition(t, "ERROR", "SNAPSHOT_OR_DECISION_INVALID")
                        failure = DomainError("SNAPSHOT_OR_DECISION_INVALID", 503)
            if failure:
                self.audit.append(s, "RELEASE_DENIED", actor.id, t.id, reason=failure.code, state=t.state)
            else:
                transition(t, "RELEASE_STARTED", "SINGLE_USE_CONSUMED")
                s.add(ReleaseAttempt(transfer_id=t.id, actor_id=actor.id, outcome="RELEASE_STARTED"))
                started = self.audit.append(s, "RELEASE_STARTED", actor.id, t.id, digest=t.file_sha256, size=t.file_size)
                # No delivery without a signed and verified tree head that covers the release event itself.
                committed_head = self.audit.sign_head(s)
                if committed_head["tree_size"] != started.sequence:
                    raise DomainError("TREE_HEAD_INVALID", 503)
                leaf = leaf_hash(event_leaf(started.canonical, started.mac))
            snapshot_id = t.snapshot_id if t.state != "SCANNING" else None
        # The verified immutable buffer is independent of subsequent path changes.
        if snapshot_id:
            self.store.remove(snapshot_id)
        if failure:
            raise failure
        try:
            with self.db.transaction() as s:
                self.audit.retain_checkpoint(s)  # commits no new event; anchors already committed head
        except Exception:
            self.finish(identifier, False)
            raise DomainError("CHECKPOINT_PERSISTENCE_FAILED", 503) from None
        if self.release_trust is not None:
            try:
                self.release_trust.require_ack(committed_head, lambda first, second: [
                    bytes.fromhex(value) for value in self.audit.log.consistency(first, second)["path"]],
                    leaf=leaf, public_key=self.audit.log.signing.public_key,
                    covering=lambda size: self._covering(committed_head["tree_size"], size))
                self._recheck_started(actor, identifier)
            except Exception:
                self.finish(identifier, False)
                raise
        return data

    def finish(self, identifier, completed):
        with self.db.transaction() as s:
            lock_state(s)
            t = s.get(Transfer, identifier)
            if t is None or t.state != "RELEASE_STARTED":
                return
            target = "STREAM_FINISHED" if completed else "DELIVERY_UNKNOWN"
            transition(t, target, "SERVER_SEND_COMPLETED" if completed else "DELIVERY_NOT_CONFIRMED")
            attempt = s.scalar(select(ReleaseAttempt).where(ReleaseAttempt.transfer_id == identifier))
            attempt.outcome, attempt.finished_at = target, now()
            self.audit.append(s, target, t.actor_id, t.id)

    def recover(self, limit=100, restart=False, expire=True):
        """Bounded recovery. ``expire=False`` (maintenance with snapshot files but nothing due) skips the
        transition pass and its registry lock, and only cleans up snapshot files."""
        removed = []
        if expire:
            try:
                with self.db.transaction() as s:
                    lock_state(s)
                    query = select(Transfer).where(Transfer.state.in_(["SCANNING", "RELEASE_STARTED"]) if restart else Transfer.state == "ALLOWED")
                    if not restart:
                        query = query.where(Transfer.expires_at <= now())
                    for t in s.scalars(query.order_by(Transfer.created_at).limit(limit)):
                        target = {"SCANNING": "ERROR", "RELEASE_STARTED": "DELIVERY_UNKNOWN", "ALLOWED": "EXPIRED"}[t.state]
                        transition(t, target, "RESTART_RECOVERY" if restart else "RELEASE_WINDOW_EXPIRED")
                        if target == "DELIVERY_UNKNOWN":
                            attempt = s.scalar(select(ReleaseAttempt).where(ReleaseAttempt.transfer_id == t.id))
                            if attempt:
                                attempt.outcome, attempt.finished_at = target, now()
                        self.audit.append(s, "TRANSFER_ERROR" if target == "ERROR" else "TRANSFER_EXPIRED" if target == "EXPIRED" else target,
                                          t.actor_id, t.id, reason=t.reason)
                        removed.append(t.snapshot_id)
                    # Still under the registry lock, so this cannot overwrite a time noted by a later submission.
                    # At startup this is the one recovery query that sets the next due time.
                    remaining = s.scalar(select(func.min(Transfer.expires_at)).where(Transfer.state == "ALLOWED"))
                    with self.due_lock:
                        self.next_due = remaining
            except Exception:
                with self.due_lock:
                    self.next_due = now()  # the outcome is unknown: look again on the next pass
                raise
        for identifier in removed:
            self.store.remove(identifier)
        with self.db.transaction() as s:
            for identifier, modified in self.store.candidates(limit):
                t = s.scalar(select(Transfer).where(Transfer.snapshot_id == identifier))
                if (t and t.state not in {"ALLOWED", "SCANNING", "RELEASE_STARTED"}) or (not t and time.time() - modified > 900):
                    self.store.remove(identifier)
        return {"transitioned": len(removed)}
