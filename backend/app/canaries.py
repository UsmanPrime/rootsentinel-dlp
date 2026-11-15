"""Canary tokens (honeytokens): a unique marker planted in a decoy document. Any scan whose content contains a
registered, active token is a confirmed leak signal and is blocked by rule set rs-policy-v3.

The token is shown once, at creation. What is stored is H = SHA-256(b"rootsentinel-canary-v1\\x00" + token), never
the token. Detection scans the whole content with one bytes regex, hashes each candidate and looks the hashes up
among the active registered hashes. The evidence of a match holds the canary id and the byte offsets only: never the
token and never its hash.
"""
import base64
from datetime import datetime
from hashlib import sha256
import re
import secrets

from pydantic import field_validator
from sqlalchemy import func, select

from .db import now
from .errors import DomainError, Indeterminate
from .models import CanaryToken
from .registry import lock_state
from .schemas import Coverage, ProfileEvidence, ProfileMatch, Schema

CANARY_ID = "rs-canary-v1"
TOKEN_PREFIX = "RSC1-"
TOKEN_BODY = 26                      # RFC 4648 base32 of 128 bits, uppercase, without padding
TOKEN_LENGTH = len(TOKEN_PREFIX) + TOKEN_BODY
HASH_DOMAIN = b"rootsentinel-canary-v1\x00"
PATTERN = re.compile(rb"RSC1-[A-Z2-7]{26}")
LABEL = re.compile(r"[A-Za-z0-9_.-]{1,64}")
MAX_CANDIDATES = 10000               # distinct format-shaped strings in one upload before the scan gives up
LOOKUP_BATCH = 500
MAX_OFFSETS_SHOWN = 100              # per canary in the stored evidence; matched_chunks is the true count
MAX_CANARIES = 200                   # registered tokens, active or revoked

# The synthetic canary of visitor mode. It is public test data (also in fixtures/canary/), not a secret: visitors
# upload it to see the rule work, and real canaries can never match a visitor's upload.
SYNTHETIC_LABEL = "synthetic-canary-sample"
SYNTHETIC_TOKEN = "RSC1-JI5F6XUJIFQDG4KSGQCXWEFMIY"


def new_token() -> str:
    """128 bits from the operating system's secure generator, as RSC1- plus 26 base32 characters."""
    return TOKEN_PREFIX + base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")


def token_hash(token) -> str:
    raw = token.encode("ascii") if isinstance(token, str) else token
    return sha256(HASH_DOMAIN + raw).hexdigest()


def valid_label(label) -> bool:
    """The label ends up in a chained audit event, whose values allow letters, digits and ._:- only. Any form of
    the token prefix is refused so that a token can never be written into an audit event through a label."""
    return isinstance(label, str) and LABEL.fullmatch(label) is not None and "rsc1" not in label.lower()


def synthetic_decoy() -> bytes:
    """The fixed synthetic decoy document (same bytes as fixtures/canary/synthetic-canary-v1.txt)."""
    return ("SYNTHETIC RootSentinel canary sample. Not a real document.\n"
            "Vendor reconciliation worksheet, internal use only (synthetic).\n"
            f"Reference: {SYNTHETIC_TOKEN}\n"
            "End of the synthetic canary sample.\n").encode("ascii")


def decoy_document(label: str, token: str) -> str:
    """Plain-text fake content with the token embedded, for the operator to plant."""
    return (f"INTERNAL USE ONLY. Vendor payment reconciliation worksheet ({label})\n"
            "Prepared for the finance operations review. Do not forward outside the review group.\n"
            "\n"
            "Account               Region    Adjustment    Status\n"
            "--------------------  --------  ------------  ----------\n"
            "Northwind Logistics   EMEA      -12,480.00    pending\n"
            "Contoso Supplies      APAC       +3,915.50    approved\n"
            "Fabrikam Services     AMER       -7,200.00    pending\n"
            "\n"
            f"Document reference: {token}\n"
            "Approvals are recorded in the finance system under the document reference above.\n")


class CanaryInput(Schema):
    label: str

    @field_validator("label")
    @classmethod
    def label_valid(cls, value):
        if not valid_label(value):
            raise ValueError("Invalid label")
        return value


class CanaryView(Schema):
    id: str
    label: str
    created_at: datetime
    revoked_at: datetime | None
    synthetic: bool


class CanaryCreated(CanaryView):
    """Returned once, at creation. The token and the decoy are not stored and cannot be fetched again."""
    token: str
    decoy: str


class CanaryPage(Schema):
    items: list[CanaryView]


def view(row: CanaryToken) -> CanaryView:
    return CanaryView(id=row.id, label=row.label, created_at=row.created_at, revoked_at=row.revoked_at, synthetic=row.synthetic)


# ---------------------------------------------------------------------------------------------------- detection
def scan(s, data: bytes) -> ProfileEvidence:
    """Evidence of one scan: which active canaries occur in ``data`` and where. The whole content is searched, not
    chunks, so no chunk boundary can split a token. A visitor's scan (run_scan sets the flag) looks at the synthetic
    canary only, so an upload can never reveal whether a real token is registered."""
    found: dict[bytes, list[int]] = {}
    for match in PATTERN.finditer(data):
        found.setdefault(match.group(), []).append(match.start())
        if len(found) > MAX_CANDIDATES:
            raise Indeterminate("EVIDENCE_LIMIT")
    by_hash = {token_hash(candidate): offsets for candidate, offsets in found.items()}
    keys = sorted(by_hash)
    scope = (CanaryToken.synthetic.is_(True),) if s.info.get("synthetic_only") else ()
    matches = []
    for start in range(0, len(keys), LOOKUP_BATCH):
        rows = s.execute(select(CanaryToken.id, CanaryToken.token_hash).where(
            CanaryToken.revoked_at.is_(None), *scope, CanaryToken.token_hash.in_(keys[start:start + LOOKUP_BATCH]))).all()
        for canary_id, digest in rows:
            offsets = sorted(by_hash[digest])
            matched = TOKEN_LENGTH * len(offsets)
            matches.append(ProfileMatch(
                asset_id=canary_id, version_id=canary_id, matched_bytes=matched, matched_chunks=len(offsets),
                coverage=Coverage(numerator=matched, denominator=len(data)),
                intervals=[(o, o + TOKEN_LENGTH) for o in offsets[:MAX_OFFSETS_SHOWN]]))
    matches.sort(key=lambda m: m.asset_id)
    return ProfileEvidence(profile_id=CANARY_ID, chunk_count=len(found), matches=matches)


def extend(s, data: bytes, view_):
    """Add the canary evidence to a detection view that already holds the asset profiles' evidence."""
    return view_.model_copy(update={"profiles": [*view_.profiles, scan(s, data)]})


# ---------------------------------------------------------------------------------------------------- service
def create(s, principal, label: str, audit):
    """Register a new canary. Returns the stored row, the token and the decoy; the last two exist only here."""
    principal.require("ADMIN")
    if not valid_label(label):
        raise DomainError("INVALID_REQUEST", 422)
    lock_state(s)
    if s.scalar(select(func.count()).select_from(CanaryToken)) >= MAX_CANARIES:
        raise DomainError("CANARY_LIMIT", 409)
    token = new_token()
    row = CanaryToken(label=label, token_hash=token_hash(token), synthetic=False, created_by=principal.id)
    s.add(row)
    s.flush()
    audit.append(s, "CANARY_CREATED", principal.id, row.id, label=label)
    return row, token, decoy_document(label, token)


def listing(s, principal):
    principal.require("ADMIN", "ANALYST")
    return [view(r) for r in s.scalars(select(CanaryToken).order_by(CanaryToken.created_at, CanaryToken.id).limit(MAX_CANARIES + 1))]


def revoke(s, principal, canary_id: str, audit):
    """Idempotent: a second revocation changes nothing and writes no event."""
    principal.require("ADMIN")
    lock_state(s)
    row = s.get(CanaryToken, canary_id)
    if row is None:
        raise DomainError("NOT_FOUND", 404)
    if row.revoked_at is None:
        row.revoked_at = now()
        s.flush()
        audit.append(s, "CANARY_REVOKED", principal.id, row.id, label=row.label)
    return view(row)
