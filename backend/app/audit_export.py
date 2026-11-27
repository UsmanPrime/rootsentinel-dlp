"""Bounded ECS projections of verified audit records."""
from sqlalchemy import or_, select

from .audit import EventPayload, canonical
from .errors import DomainError
from .gateway_models import AuditEvent
from .visitors import visitor_user_ids

ECS_VERSION = "9.5.0"
PAGE_MAX = 100
MAX_BYTES = 32 * 1024


def export_page(s, audit, actor_id, after, through, limit):
    head = audit.head(s)
    watermark = head.sequence if through is None else through
    if not after <= watermark <= head.sequence:
        raise DomainError("AUDIT_EXPORT_RANGE", 422)
    if not audit.verify(s)["valid"]:
        raise DomainError("AUDIT_VERIFICATION_FAILED", 503)

    rows = s.scalars(select(AuditEvent).where(
        AuditEvent.sequence > after, AuditEvent.sequence <= watermark,
        or_(AuditEvent.actor_id.is_(None), AuditEvent.actor_id.not_in(visitor_user_ids())),
    ).order_by(AuditEvent.sequence).limit(limit + 1)).all()
    output = bytearray()
    for row in rows[:limit]:
        event = EventPayload.model_validate_json(row.canonical)
        record = {
            "@timestamp": event.timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {"kind": "event", "dataset": "rootsentinel.audit",
                      "action": event.kind.lower(), "sequence": event.sequence},
        }
        output.extend(canonical(record).encode("ascii") + b"\n")
        if len(output) > MAX_BYTES:
            raise DomainError("AUDIT_EXPORT_SIZE", 503)

    audit.append(s, "AUDIT_ECS_EXPORTED", actor_id, revision=watermark, size=min(limit, len(rows)))
    next_after = rows[limit - 1].sequence if len(rows) > limit else None
    return bytes(output), watermark, next_after
