"""Read-only, tenant-pinned access to byte-preserved historical metadata."""

from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import json
from pathlib import Path
import re
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .config import validate_external_path
from .errors import DomainError
from .private_files import read_private
from .settings import SOURCE_ROOT


DOMAIN = b"RootSentinelTenantArchive\x00\x01"
KINDS = frozenset({"registry-history", "fingerprint-history", "policy-history", "audit-events", "receipt",
                   "incident-history", "ownership"})
MAX_ARTIFACT = 1024 * 1024


def manifest_bytes(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


@dataclass(frozen=True)
class Artifact:
    id: str
    kind: str
    sha256: str
    size: int

    def __post_init__(self):
        if (str(UUID(self.id)) != self.id or self.kind not in KINDS or not re.fullmatch(r"[0-9a-f]{64}", self.sha256)
                or type(self.size) is not int or not 0 < self.size <= MAX_ARTIFACT):
            raise ValueError("Invalid archive artifact")


class TenantArchive:
    def __init__(self, tenant, directory: Path, public_key: bytes):
        validate_external_path(directory, SOURCE_ROOT)
        self.directory = directory
        envelope = json.loads(read_private(self.directory / "manifest.json", 65536))
        manifest = envelope["manifest"]
        if (set(envelope) != {"manifest", "signature"} or set(manifest) != {"format", "tenant", "id", "artifacts"}
                or manifest["format"] != "rs-tenant-archive-v1" or manifest["tenant"] != tenant
                or str(UUID(tenant)) != tenant or str(UUID(manifest["id"])) != manifest["id"]
                or type(manifest["artifacts"]) is not list or not 1 <= len(manifest["artifacts"]) <= 256):
            raise ValueError("Invalid tenant archive manifest")
        encoded = manifest_bytes(manifest)
        signature = bytes.fromhex(envelope["signature"])
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + encoded)
        artifacts = [Artifact(**row) for row in manifest["artifacts"]]
        self.artifacts = {row.id: row for row in artifacts}
        if len(artifacts) != len(self.artifacts):
            raise ValueError("Duplicate archive artifact")
        self.tenant, self.id, self._manifest, self._signature = tenant, manifest["id"], encoded, signature

    def index(self):
        return {"manifest": json.loads(self._manifest), "signature": self._signature.hex()}

    def capture(self, identifier):
        item = self.artifacts.get(identifier)
        if item is None:
            raise DomainError("NOT_FOUND", 404)
        try:
            validate_external_path(self.directory, SOURCE_ROOT)
            content = read_private(self.directory / (item.id + ".bin"), item.size)
        except (OSError, ValueError):
            raise DomainError("ARCHIVE_UNAVAILABLE", 503) from None
        if len(content) != item.size or not compare_digest(sha256(content).hexdigest(), item.sha256):
            raise DomainError("ARCHIVE_INTEGRITY_FAILED", 503)
        return item, content
