"""Authenticate transfer outcomes recorded in the committed audit stream."""
import hmac
import json
import re

from pydantic import ValidationError
from sqlalchemy import select

from .audit import EventPayload, KeyRing, MAX_EVENTS, canonical, check_event, mac_for
from .config import validate_external_path
from .errors import DomainError
from .gateway_models import AuditEvent
from .gateway_schemas import ReceiptPayload, TransferReceipt
from .models import PolicyDecision, ScanEvaluation, User
from .registry import bound_lock_wait
from .settings import SOURCE_ROOT

RECEIPT_DOMAIN = b"RootSentinelTransferReceipt\x00\x01"
MAX_RECEIPT_BYTES = 4096
DECISIONS = {"DECISION_ALLOWED": "ALLOW", "DECISION_BLOCKED": "BLOCK"}
FINAL_OUTCOMES = {"STREAM_FINISHED", "DELIVERY_UNKNOWN"}
ISSUABLE = {"ALLOWED": "DECISION_ALLOWED", "BLOCKED": "DECISION_BLOCKED",
            **{kind: kind for kind in FINAL_OUTCOMES}}


def load_keys(settings, audit_keys):
    path = settings.receipt_key_file
    if path is None:
        return None
    try:
        resolved = validate_external_path(path, SOURCE_ROOT)
        runtime = settings.paths.runtime.resolve()
        if resolved == runtime or runtime in resolved.parents:
            return None
        ring = KeyRing.load(path)
        if any(re.fullmatch(r"r-[0-9a-f]{32}", name) is None for name in ring.keys):
            return None
        if any(hmac.compare_digest(key, audit_key) for key in ring.keys.values() for audit_key in audit_keys.keys.values()):
            return None
        return ring
    except (DomainError, OSError, ValueError, RuntimeError):
        return None


def parse_receipt(data):
    def unique_object(pairs):
        value = dict(pairs)
        if len(value) != len(pairs):
            raise ValueError("Duplicate JSON field")
        return value

    if len(data) > MAX_RECEIPT_BYTES:
        raise DomainError("RECEIPT_TOO_LARGE", 413)
    try:
        return TransferReceipt.model_validate(json.loads(data.decode("utf-8"), object_pairs_hook=unique_object))
    except (ValueError, RecursionError):
        raise DomainError("INVALID_REQUEST", 422) from None


def receipt_mac(payload, key):
    return mac_for(key, canonical(payload.model_dump()), RECEIPT_DOMAIN)


def authorized_transfer(gateway, s, actor, identifier):
    actor.require("ADMIN", "ANALYST", "EMPLOYEE")
    transfer = gateway.owned(s, actor, identifier)
    owner = s.get(User, transfer.actor_id)
    if owner is None or owner.role == "VISITOR":
        raise DomainError("NOT_FOUND", 404)
    return transfer


def require_keys(keys):
    if keys is None:
        raise DomainError("RECEIPT_UNAVAILABLE", 503)


def issue(gateway, actor, identifier, keys):
    require_keys(keys)
    payload = recorded_payload(gateway, actor, identifier, keys.active_id)
    return TransferReceipt(payload=payload, mac=receipt_mac(payload, keys.key(keys.active_id)))


def verify(gateway, actor, identifier, keys, receipt):
    require_keys(keys)
    payload = receipt.payload
    if payload.transfer_id != identifier or payload.key_id not in keys.keys:
        return False
    if not hmac.compare_digest(receipt.mac, receipt_mac(payload, keys.key(payload.key_id))):
        return False
    recorded = recorded_payload(gateway, actor, identifier, payload.key_id, payload.outcome)
    return recorded == payload


def recorded_payload(gateway, actor, identifier, key_id, outcome=None):
    # A new transaction sees committed records. Audit verification holds the audit head lock
    # while the receipt selects events from the verified stream. No audit event is appended.
    with gateway.db.transaction() as s:
        bound_lock_wait(s)
        audit = gateway.audit.verify(s)
        if not audit["valid"]:
            raise DomainError("AUDIT_VERIFICATION_FAILED", 503)
        t = authorized_transfer(gateway, s, actor, identifier)
        wanted = outcome if outcome is not None else ISSUABLE.get(t.state)
        if wanted is None:
            raise DomainError("RECEIPT_NOT_RECORDED", 409)
        events = evidence_events(s, t, audit, gateway.audit.keys)
        decision = events.get("DECISION_ALLOWED") or events.get("DECISION_BLOCKED")
        recorded = events.get(wanted)
        if decision is None or recorded is None:
            raise DomainError("RECEIPT_EVIDENCE_INVALID", 503)
        check_decision(s, t, decision)
        if wanted in FINAL_OUTCOMES:
            started = events.get("RELEASE_STARTED")
            if (decision.kind != "DECISION_ALLOWED" or started is None
                    or not decision.sequence < started.sequence < recorded.sequence
                    or started.details != {"digest": t.file_sha256, "size": t.file_size}):
                raise DomainError("RECEIPT_EVIDENCE_INVALID", 503)
        try:
            return ReceiptPayload(version=1, key_id=key_id, transfer_id=t.id, file_sha256=t.file_sha256,
                                  file_size=t.file_size, outcome=wanted, timestamp=recorded.timestamp,
                                  scan_id=decision.details["scan_id"], policy_version_id=decision.details["policy_id"],
                                  registry_revision=decision.details["registry_revision"], audit_stream_id=audit["stream_id"],
                                  decision_event_id=decision.id, decision_sequence=decision.sequence,
                                  outcome_event_id=recorded.id, outcome_sequence=recorded.sequence)
        except ValidationError:
            raise DomainError("RECEIPT_EVIDENCE_INVALID", 503) from None


def evidence_events(s, transfer, audit, audit_keys):
    kinds = DECISIONS.keys() | FINAL_OUTCOMES | {"RELEASE_STARTED"}
    rows = s.scalars(select(AuditEvent).where(AuditEvent.resource_id == transfer.id,
                    AuditEvent.stream_id == audit["stream_id"], AuditEvent.sequence <= audit["through_sequence"])
                    .limit(MAX_EVENTS).execution_options(yield_per=200))
    events = {}
    for row in rows:
        try:
            event = EventPayload.model_validate_json(row.canonical)
            if event.kind in kinds:
                check_event(row, audit_keys, event.previous_mac)
                if event.kind in events or event.actor_id != transfer.actor_id or event.resource_id != transfer.id:
                    raise ValueError("Inconsistent receipt evidence")
                events[event.kind] = event
        except (ValueError, DomainError):
            raise DomainError("RECEIPT_EVIDENCE_INVALID", 503) from None
    if len(events.keys() & DECISIONS.keys()) > 1 or len(events.keys() & FINAL_OUTCOMES) > 1:
        raise DomainError("RECEIPT_EVIDENCE_INVALID", 503)
    return events


def check_decision(s, transfer, event):
    scan = s.get(ScanEvaluation, transfer.scan_id) if transfer.scan_id else None
    verdict = s.scalar(select(PolicyDecision.outcome).where(PolicyDecision.scan_id == scan.id)) if scan else None
    if (scan is None or scan.actor_id != transfer.actor_id or scan.snapshot_id != transfer.snapshot_id
            or verdict != DECISIONS[event.kind] or not isinstance(scan.manifest, dict)
            or scan.manifest.get("file_sha256") != transfer.file_sha256 or scan.manifest.get("file_size") != transfer.file_size):
        raise DomainError("RECEIPT_EVIDENCE_INVALID", 503)
    expected = {"digest": transfer.file_sha256, "size": transfer.file_size, "scan_id": scan.id,
                "policy_id": scan.policy_id, "registry_revision": scan.registry_revision, "state": event.kind.removeprefix("DECISION_")}
    if any(event.details.get(name) != value for name, value in expected.items()):
        raise DomainError("RECEIPT_EVIDENCE_INVALID", 503)
