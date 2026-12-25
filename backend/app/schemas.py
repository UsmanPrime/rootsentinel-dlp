"""Strict, allowlisted HTTP and service contracts. No ORM or secret serialization."""
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Label = Annotated[str, StringConstraints(min_length=1, max_length=120, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._()-]*$")]
Username = Annotated[str, StringConstraints(min_length=3, max_length=64, pattern=r"^[a-z0-9][a-z0-9_.-]*$")]
Role = Literal["ADMIN", "ANALYST", "EMPLOYEE", "VISITOR"]


class Schema(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginInput(Schema):
    username: Username
    password: str = Field(min_length=1, max_length=128)


class UserView(Schema):
    id: str
    username: str
    role: Role


class VisitorInfo(Schema):
    expires_at: datetime
    idle_seconds: int
    submissions_remaining: int
    submissions_total: int


class AuthView(Schema):
    user: UserView
    csrf_token: str
    visitor: VisitorInfo | None = None


RuleSet = Literal["rs-policy-v1", "rs-policy-v2", "rs-policy-v3", "rs-policy-v4", "rs-policy-v5", "rs-policy-v6", "rs-policy-v7", "rs-policy-v8"]


class PolicyInput(Schema):
    threshold: int = Field(default=1024, ge=1, le=10485760, strict=True)
    block_enabled: bool = Field(default=True, strict=True)
    expected_version: str
    # Omitted: the new version keeps the rule set of the policy it replaces.
    rule_set: RuleSet | None = None
    # Only with rs-policy-v2, rs-policy-v3 and rs-policy-v4. Omitted: the previous value, or the documented default.
    cdc_threshold: int | None = Field(default=None, ge=1, le=10485760, strict=True)
    winnowing_threshold: int | None = Field(default=None, ge=128, le=2097152, strict=True)
    # Only with rs-policy-v8, and required there unless it is zero: the current assets that have no source profile.
    confirm_unindexed_assets: int | None = Field(default=None, ge=0, strict=True)


class PolicyOptionsView(Schema):
    """What an administrator can select on this server."""
    rule_sets: list[str]
    unindexed_assets: int | None  # current assets that rs-policy-v8 cannot compare as source; None when it is not on offer


class PolicyView(Schema):
    id: str
    number: int
    threshold: int
    block_enabled: bool
    actor_id: str | None
    created_at: datetime
    rule_set: str = "rs-policy-v1"
    cdc_threshold: int | None = None
    winnowing_threshold: int | None = Field(default=None, exclude_if=lambda value: value is None)
    # Only in the answer to a change that selects rs-policy-v8.
    unindexed_assets: int | None = Field(default=None, exclude_if=lambda value: value is None)


class ProfileView(Schema):
    id: str
    version: int
    summary: str
    parameters: dict[str, int | str]


class ManifestView(Schema):
    spec_version: int
    profile_id: str
    file_size: int
    chunk_size: int
    chunk_count: int
    file_sha256: str
    merkle_root: str


class ChunkView(Schema):
    index: int
    length: int
    sha256: str


class AssetView(Schema):
    id: str
    label: str
    current_version: int
    retired: bool
    created_at: datetime


class VersionProfile(Schema):
    """Whether one asset version carries fingerprints of one detection profile, and how many chunks."""
    profile_id: str
    fingerprinted: bool
    chunk_count: int


class VersionSummary(Schema):
    id: str
    asset_id: str
    number: int
    registry_revision: int
    actor_id: str
    created_at: datetime
    manifest: ManifestView
    profiles: list[VersionProfile] = []


class VersionView(VersionSummary):
    chunks: list[ChunkView]


class ProofView(Schema):
    spec_version: int
    profile_id: str
    tree_size: int
    chunk: ChunkView
    siblings: list[str]


class IntegrityInput(Schema):
    asset_id: str
    version_id: str
    proof: dict


class IntegrityView(Schema):
    valid: bool
    verification: Literal["descriptor_inclusion"] = "descriptor_inclusion"


class BlockEvidence(Schema):
    length: int
    sha256: str
    source_indices: list[int]
    outbound_indices: list[int]


class Coverage(Schema):
    numerator: int
    denominator: int


class MatchView(Schema):
    asset_id: str
    version_id: str
    exact: bool
    matched_bytes: int
    coverage: Coverage
    intervals: list[tuple[int, int]]
    blocks: list[BlockEvidence]


class SourceMatchInfo(Schema):
    matched_tokens: int
    total_tokens: int
    structural_matches: int


class SourceBackfillView(Schema):
    profile_id: str
    version_id: str
    registry_revision: int
    added: bool


class ProfileMatch(Schema):
    """What one profile found for one protected asset version. Intervals are merged half-open byte runs of the
    submitted file; matched_chunks counts the distinct submitted chunks of that profile that matched."""
    asset_id: str
    version_id: str
    matched_bytes: int
    matched_chunks: int
    coverage: Coverage
    intervals: list[tuple[int, int]]
    distinct_fingerprints: int | None = Field(default=None, exclude_if=lambda value: value is None)
    source: SourceMatchInfo | None = Field(default=None, exclude_if=lambda value: value is None)


class EncodingInfo(Schema):
    """Present on the evidence of content that was found inside base64 (rs-policy-v4), absent everywhere else.

    A decoded entry reports what one profile found in decoded content: ``intervals`` of its matches are byte
    ranges of the decoded content, and ``encoded_span`` is where the encoded text sits in the submitted file (for
    depth 2, the span of the outermost encoded run). Identical decoded segments make one entry: the first span is
    shown and ``occurrences`` counts them. An aggregate entry (``aggregate`` true) is the sum over all decoded
    segments of one depth; it has no span and ``occurrences`` is the number of segments it combines. The last
    decoded entry shown carries ``omitted_after``, the number of further decoded entries that are not shown."""
    encoding: Literal["base64"] = "base64"
    depth: int
    variant: Literal["standard", "url-safe"] | None = None
    shift: int | None = None
    encoded_span: tuple[int, int] | None = None
    decoded_length: int | None = None
    occurrences: int = 1
    aggregate: bool = False
    omitted_after: int = 0


TransformStep = Literal["utf16-le", "utf16-be", "crlf-to-lf", "hex", "base32", "zip"]


class TransformInfo(Schema):
    """The applied steps and size of a v6 view. Intervals count bytes in that view."""
    steps: tuple[TransformStep, ...]
    transformed_size: int
    member_index: int | None = Field(default=None, exclude_if=lambda value: value is None)


class ContentViewInfo(Schema):
    """Occurrence lineage. Match intervals are relative to this view."""
    id: str
    path: tuple[str, ...]
    parent_id: str | None
    transform_id: str | None
    ordinal: int | None
    parent_span: tuple[int, int] | None
    size: int
    depth: int


class ProfileEvidence(Schema):
    profile_id: str
    chunk_count: int
    matches: list[ProfileMatch]
    # Left out of the output when absent (this field only), so the evidence of rule sets v1 to v3 is unchanged.
    encoding: EncodingInfo | None = Field(default=None, exclude_if=lambda value: value is None)
    transform: TransformInfo | None = Field(default=None, exclude_if=lambda value: value is None)
    view: ContentViewInfo | None = Field(default=None, exclude_if=lambda value: value is None)
    # rs-policy-v7 and later: different pictures that were matched by their bytes only. Nothing read what they show.
    uninspected_images: int | None = Field(default=None, exclude_if=lambda value: value is None)


class DetectionView(Schema):
    manifest: ManifestView
    registry_revision: int
    # Evidence of rs-fixed-sha256-v1, unchanged.
    matches: list[MatchView]
    # One entry per profile the active policy evaluated, the fixed profile first.
    profiles: list[ProfileEvidence] = []


class DecisionView(Schema):
    outcome: Literal["ALLOW", "BLOCK", "INDETERMINATE"]
    reason: str
    qualifying_versions: list[str]


class ScanView(Schema):
    id: str
    actor_id: str
    filename: str
    snapshot_id: str
    created_at: datetime
    policy_id: str
    detection: DetectionView
    decision: DecisionView
    release_authorized: Literal[False] = False


class AssetPage(Schema):
    items: list[AssetView]
    offset: int
    limit: int


class PolicyPage(Schema):
    items: list[PolicyView]
    offset: int
    limit: int


class ScanSummary(Schema):
    id: str
    filename: str
    created_at: datetime
    outcome: str
    reason: str


class ScanPage(Schema):
    items: list[ScanSummary]
    offset: int
    limit: int


class ErrorDetail(Schema):
    code: str
    outcome: Literal["INDETERMINATE"] = "INDETERMINATE"
    release_authorized: Literal[False] = False


class ErrorView(Schema):
    error: ErrorDetail
