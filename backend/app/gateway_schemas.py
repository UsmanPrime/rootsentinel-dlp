from datetime import datetime
from typing import Literal
from pydantic import ConfigDict, Field, field_validator
from .audit import EventPayload, MAX_EVENTS
from .schemas import Schema, ScanView


class TransferView(Schema):
    id: str
    actor_id: str
    filename: str
    state: str
    reason: str
    file_sha256: str
    file_size: int
    created_at: datetime
    expires_at: datetime
    scan: ScanView | None
    incident_id: str | None
    release_eligible: bool


class TransferSummary(Schema):
    id: str
    actor_id: str
    filename: str
    state: str
    reason: str
    file_size: int
    created_at: datetime
    expires_at: datetime
    release_eligible: bool


class TransferPage(Schema):
    items: list[TransferSummary]
    offset: int
    limit: int


class ReceiptPayload(Schema):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: int = Field(ge=1, le=1)
    key_id: str = Field(pattern=r"^r-[0-9a-f]{32}$")
    transfer_id: str
    file_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    file_size: int = Field(ge=0, le=10485760)
    outcome: Literal["DECISION_ALLOWED", "DECISION_BLOCKED", "STREAM_FINISHED", "DELIVERY_UNKNOWN"]
    timestamp: str
    scan_id: str
    policy_version_id: str
    registry_revision: int = Field(ge=0, le=2147483647)
    audit_stream_id: str
    decision_event_id: str
    decision_sequence: int = Field(ge=1, le=MAX_EVENTS)
    outcome_event_id: str
    outcome_sequence: int = Field(ge=1, le=MAX_EVENTS)

    @field_validator("transfer_id", "scan_id", "policy_version_id", "audit_stream_id", "decision_event_id", "outcome_event_id")
    @classmethod
    def identifier(cls, value):
        return EventPayload.identifier(value)

    @field_validator("timestamp")
    @classmethod
    def timestamp_valid(cls, value):
        return EventPayload.timestamp_valid(value)


class TransferReceipt(Schema):
    model_config = ConfigDict(extra="forbid", strict=True)

    payload: ReceiptPayload
    mac: str = Field(pattern=r"^[0-9a-f]{64}$")


class ReceiptVerification(Schema):
    valid: bool


class IncidentPatch(Schema):
    expected_revision: int = Field(ge=1, strict=True)
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED"]
    note: str = Field(default="", max_length=1000)
    resolution: str = Field(default="", max_length=500)

    @field_validator("note", "resolution")
    @classmethod
    def safe_text(cls, value):
        if any(ord(c) < 32 or ord(c) == 127 for c in value) or "<" in value or ">" in value:
            raise ValueError("Use plain text without controls or markup")
        return value.strip()


class HistoryView(Schema):
    id: str
    revision: int
    actor_id: str
    status: str
    note: str
    resolution: str
    created_at: datetime


class IncidentView(Schema):
    id: str
    transfer_id: str
    scan_id: str
    severity: str
    status: str
    revision: int
    reviewer_id: str | None
    created_at: datetime
    history: list[HistoryView]
    scan: ScanView


class IncidentPage(Schema):
    items: list[dict]
    offset: int
    limit: int


class AuditVerification(Schema):
    valid: bool
    first_invalid_sequence: int | None
    reason: str
    stream_id: str
    through_sequence: int
    checkpoint_sequence: int | None


class AuditPage(Schema):
    events: list[dict]
    after: int
    limit: int


class TransparencyKey(Schema):
    key_id: str
    public_key: str


class TransparencyKeyView(Schema):
    algorithm: Literal["Ed25519"]
    active_key_id: str
    keys: list[TransparencyKey]


class TreeHeadView(Schema):
    log_id: str
    tree_size: int
    root_hash: str
    timestamp: str
    key_id: str
    signature: str


class InclusionProofView(Schema):
    leaf_index: int
    tree_size: int
    leaf_hash: str
    path: list[str]


class ConsistencyProofView(Schema):
    first: int
    second: int
    path: list[str]
