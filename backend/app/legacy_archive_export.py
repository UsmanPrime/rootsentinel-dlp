"""Deterministic archival export from an offline PostgreSQL restore."""

from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
from uuid import UUID, uuid5

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import select

from . import gateway_models as gateway, models
from .audit import ZERO, EventPayload, canonical
from .private_files import private_directory, read_private, sync_directory, write_exclusive
from .receipts import parse_receipt
from .tenant_archive import Artifact, DOMAIN, MAX_ARTIFACT, manifest_bytes


TABLES = {
    "policy-history": (models.PolicyVersion, models.RegistryState),
    "registry-history": (models.Asset, models.RegistryRevision, models.AssetVersion),
    "fingerprint-history": (models.AssetChunk, models.AssetCdcChunk, models.AssetWinnowingProfile, models.AssetWinnowingDigest,
                            models.AssetSourceProfile, models.AssetSourceDigest),
    "incident-history": (gateway.Transfer, gateway.ReleaseAttempt, models.ScanEvaluation, models.MatchEvidence,
                         models.PolicyDecision, gateway.Incident, gateway.IncidentHistory),
    "audit-events": (gateway.AuditHead, gateway.AuditEvent, gateway.TransparencyHead),
}


def export_history(engine, tenant, archive_id, principal_map, *, directory=None, expected=None, receipts=()):
    if engine.dialect.name != "postgresql" or str(UUID(tenant)) != tenant or str(UUID(archive_id)) != archive_id:
        raise ValueError("Use an isolated restored PostgreSQL database and fixed archive identities")
    if any(str(UUID(source)) != source or (target is not None and str(UUID(target)) != target)
           for source, target in principal_map.items()):
        raise ValueError("Invalid historical principal mapping")
    if directory is not None and (expected is None or len(expected) != 64):
        raise ValueError("Staging requires the reviewed inventory digest")
    if directory is not None:
        private_directory(directory)
    artifacts, counts, required = [], {}, set()
    namespace = UUID(archive_id)

    def store(kind, key, content):
        if len(artifacts) >= 256 or not 0 < len(content) <= MAX_ARTIFACT:
            raise ValueError("Historical archive bounds exceeded")
        identifier = str(uuid5(namespace, key))
        artifacts.append(dict(id=identifier, kind=kind, sha256=sha256(content).hexdigest(), size=len(content)))
        if directory is not None:
            target = directory / (identifier + ".bin")
            try:
                write_exclusive(target, content)
            except FileExistsError:
                if read_private(target, MAX_ARTIFACT) != content:
                    raise ValueError("Historical archive conflict") from None

    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection, connection.begin():
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        head = connection.execute(select(gateway.AuditHead.__table__)).mappings().one()
        previous_mac = ZERO
        for kind, model_group in TABLES.items():
            for model in model_group:
                table = model.__table__
                order = (table.c.sequence,) if model is gateway.AuditEvent else tuple(table.primary_key.columns)
                counts[table.name] = 0
                chunk, index = bytearray(), 0
                rows = connection.execution_options(yield_per=128).execute(select(table).order_by(*order))
                with rows:
                    for row in rows.mappings():
                        for field in ("actor_id", "reviewer_id"):
                            if row.get(field) is not None:
                                required.add(row[field])
                        if model is gateway.AuditEvent:
                            payload = EventPayload.model_validate_json(row["canonical"])
                            if (canonical(payload.model_dump()) != row["canonical"] or row["id"] != payload.id
                                    or row["resource_id"] != payload.resource_id or row["actor_id"] != payload.actor_id
                                    or payload.stream_id != row["stream_id"] or row["stream_id"] != head["stream_id"]
                                    or row["sequence"] != payload.sequence or payload.sequence != counts[table.name] + 1
                                    or payload.previous_mac != previous_mac):
                                raise ValueError("Historical audit chain is incomplete")
                            previous_mac = row["mac"]
                        data = {key: value.isoformat() if isinstance(value, datetime) else value for key, value in row.items()}
                        line = manifest_bytes({"table": table.name, "row": data}) + b"\n"
                        if len(chunk) + len(line) > MAX_ARTIFACT:
                            store(kind, f"{table.name}/{index}", bytes(chunk))
                            chunk, index = bytearray(), index + 1
                        chunk.extend(line)
                        counts[table.name] += 1
                if chunk:
                    store(kind, f"{table.name}/{index}", bytes(chunk))
        if counts["audit_events"] != head["sequence"] or previous_mac != head["mac"]:
            raise ValueError("Historical audit head does not cover the export")
    if not required.issubset(principal_map):
        raise ValueError("Historical principals require explicit mapped or archived-only disposition")
    for index, receipt in enumerate(receipts):
        content = read_private(Path(receipt), MAX_ARTIFACT)
        parse_receipt(content)
        store("receipt", f"receipt/{index}", content)
    store("ownership", "ownership", manifest_bytes({"table_counts": counts, "principal_map": principal_map,
                                                    "receipt_count": len(receipts)}))
    manifest = {"format": "rs-tenant-archive-v1", "tenant": tenant, "id": archive_id, "artifacts": artifacts}
    encoded = manifest_bytes(manifest)
    fingerprint = sha256(DOMAIN + encoded).hexdigest()
    if directory is not None:
        if fingerprint != expected:
            raise ValueError("Historical archive inventory changed. Leave the staged bytes unpublished.")
        for name, content in (("manifest.unsigned.json", encoded), ("manifest.signing-input", DOMAIN + encoded)):
            target = directory / name
            try:
                write_exclusive(target, content)
            except FileExistsError:
                if read_private(target, 65536) != content:
                    raise ValueError("Historical archive conflict") from None
        sync_directory(directory)
    return {"inventory_sha256": fingerprint, "archive": archive_id, "artifacts": len(artifacts), "table_counts": counts}


def seal_history(directory, tenant, public_key, signature):
    private_directory(directory)
    encoded = read_private(directory / "manifest.unsigned.json", 65536)
    manifest = json.loads(encoded)
    if (manifest_bytes(manifest) != encoded or set(manifest) != {"format", "tenant", "id", "artifacts"}
            or manifest["format"] != "rs-tenant-archive-v1" or manifest["tenant"] != tenant
            or str(UUID(tenant)) != tenant or str(UUID(manifest["id"])) != manifest["id"]
            or not 1 <= len(manifest["artifacts"]) <= 256):
        raise ValueError("Invalid staged archive")
    Ed25519PublicKey.from_public_bytes(public_key).verify(signature, DOMAIN + encoded)
    items = [Artifact(**entry) for entry in manifest["artifacts"]]
    if len({item.id for item in items}) != len(items):
        raise ValueError("Duplicate archive artifact")
    for item in items:
        data = read_private(directory / (item.id + ".bin"), item.size)
        if len(data) != item.size or sha256(data).hexdigest() != item.sha256:
            raise ValueError("Historical archive integrity check failed")
    envelope = manifest_bytes({"manifest": manifest, "signature": signature.hex()})
    target = directory / "manifest.json"
    try:
        write_exclusive(target, envelope)
    except FileExistsError:
        if read_private(target, 65536) != envelope:
            raise ValueError("Historical archive conflict") from None
    sync_directory(directory)
