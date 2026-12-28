from hashlib import sha256
import json
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from app.errors import DomainError
from app.legacy_archive_export import seal_history
from app.private_files import private_directory, write_exclusive
from app.tenant_archive import DOMAIN, TenantArchive


def test_archive_pins_tenant_signature_and_original_artifact_bytes(tmp_path):
    root = tmp_path / "vault"
    private_directory(root)
    tenant, artifact = str(uuid4()), str(uuid4())
    raw = b'{"legacy_event":1}\r\n'
    manifest = dict(format="rs-tenant-archive-v1", tenant=tenant, id=str(uuid4()), artifacts=[
        dict(id=artifact, kind="audit-events", size=len(raw), sha256=sha256(raw).hexdigest()),
    ])
    key = Ed25519PrivateKey.generate()
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")
    write_exclusive(root / "manifest.unsigned.json", canonical)
    path = root / (artifact + ".bin")
    write_exclusive(path, raw)
    signature = key.sign(DOMAIN + canonical)
    seal_history(root, tenant, key.public_key().public_bytes_raw(), signature)
    seal_history(root, tenant, key.public_key().public_bytes_raw(), signature)
    archive = TenantArchive(tenant, root, key.public_key().public_bytes_raw())
    assert archive.capture(artifact)[1] == raw
    with pytest.raises(ValueError, match="Invalid tenant archive"):
        TenantArchive(str(uuid4()), root, key.public_key().public_bytes_raw())
    path.write_bytes(raw.replace(b"1", b"2"))
    with pytest.raises(ValueError, match="archive integrity"):
        seal_history(root, tenant, key.public_key().public_bytes_raw(), signature)
    with pytest.raises(DomainError, match="ARCHIVE_INTEGRITY_FAILED"):
        archive.capture(artifact)
