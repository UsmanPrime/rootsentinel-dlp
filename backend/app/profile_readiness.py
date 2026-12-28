"""Readiness and original-byte verification for future profile backfills."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from .crypto import fingerprint_bytes
from .errors import DomainError


class RegisteredContent(Protocol):
    @property
    def file_size(self) -> int: ...

    @property
    def file_sha256(self) -> str: ...

    @property
    def merkle_root(self) -> str: ...


def verify_original(version: RegisteredContent, data: bytes) -> None:
    """Verify the unchanged fixed-profile manifest before adding any new fingerprints."""
    if type(data) is not bytes or len(data) != version.file_size:
        raise DomainError("ASSET_CONTENT_MISMATCH", 409)
    manifest = fingerprint_bytes(data).manifest
    if (manifest.file_sha256, manifest.merkle_root) != (version.file_sha256, version.merkle_root):
        raise DomainError("ASSET_CONTENT_MISMATCH", 409)


@dataclass(frozen=True)
class ProfileReadiness:
    profile_id: str
    registry_revision: int
    missing_version_ids: tuple[str, ...]

    def ready_at(self, profile_id: str, registry_revision: int) -> bool:
        return (self.profile_id == profile_id and self.registry_revision == registry_revision
                and not self.missing_version_ids)


def check_readiness(profile_id: str, registry_revision: int, current_version_ids: Iterable[str],
                    indexed_version_ids: Iterable[str]) -> ProfileReadiness:
    """Call under the registry lock with one scope and committed, complete fingerprints for this profile."""
    missing = set(current_version_ids).difference(indexed_version_ids)
    return ProfileReadiness(profile_id, registry_revision, tuple(sorted(missing)))
