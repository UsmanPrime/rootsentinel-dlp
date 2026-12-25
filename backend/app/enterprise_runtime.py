"""Explicit entry points for a separate enterprise deployment."""

import argparse
import hmac
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import re
import ssl
import sys
from uuid import UUID

import uvicorn
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from sqlalchemy import select, text

from .checkpoint_http import DEADLINE, HTTPSigner, HTTPWitness, TrustHTTP, create_signer_app, create_witness_app
from .checkpoint_trust import CheckpointWitness, EpochKey, ExternalSigningProvider, ReleaseTrust
from .config import boolean
from .connector_delivery import Route
from .crypto.transparency import key_id_for
from .db import Database
from .errors import DomainError
from .enterprise_identity import FederatedIdentity, OidcConfig, OidcFlow
from .enterprise_jobs import JobService, Membership, Organization, ROLES
from .enterprise_limits import SharedRateLimiter
from .job_wake_spool import LocalWakeSpool
from .models import User
from .private_files import private_directory, read_private
from .provider_calls import LOCKED_SECONDS
from .scan_process import ScanProcess, cdc_backend, document_extractor
from .snapshots import SnapshotStore
from .stream_wake import StreamWake
from .tenant_api import create_tenant_app
from .tenant_release import TenantRelease
from .tenant_mac import ExternalTenantMAC, create_mac_app
from .tenant_snapshots import TenantSnapshots
from .transparency import SigningKeys


def _private(path, limit=8192):
    return read_private(Path(path), limit)


def _text(path):
    return _private(path).decode("utf-8").strip()


def _epochs(items):
    return tuple(EpochKey(item["epoch"], bytes.fromhex(item["public_key"])) for item in items)


def _active(config):
    history = _epochs(config.get("retired_keys", []))
    local = SigningKeys.load(Path(config["active_key_file"]))
    if len(local.public) != 1:
        raise ValueError("The synthetic service requires an active-only key file")
    active = EpochKey(config["epoch"], local.public_key(local.active_id))
    return active, history, local


def _witness(config):
    active, history, local = _active(config)
    return CheckpointWitness(Path(config["database"]), config["log_id"],
                             {key_id_for(key.public_key): key.public_key for key in _epochs(config["gateway_keys"])},
                             history, active, lambda message: _local_ed25519(local, message))


def _local_ed25519(local, message):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(local.seed()).sign(message)


def _transport(config, seconds=DEADLINE):
    context = ssl.create_default_context(cafile=config.get("trust_ca_file"))
    return TrustHTTP(config["origin"], _text(config["credential_file"]), context=context, seconds=seconds)


def _release_trust(config):
    signer_cfg, witness_cfg = config["signer"], config["witness"]
    active, = _epochs([signer_cfg["active_key"]])
    signer = ExternalSigningProvider(active, _epochs(signer_cfg.get("retired_keys", [])), HTTPSigner(_transport(signer_cfg, LOCKED_SECONDS)))
    return signer, ReleaseTrust(HTTPWitness(_transport(witness_cfg)), _epochs(witness_cfg["keys"]))


def _services(config):
    db = Database(_text(config["database_url_file"]))
    root = Path(config["runtime_root"])
    private_directory(root)
    mode = config.get("snapshot_mode", "local")
    if mode == "local":
        snapshots = SnapshotStore(root / "snapshots")
    elif mode == "postgresql":
        snapshots = TenantSnapshots(db, config["tenant_id"])
    elif mode == "azure":
        from .object_snapshots import AzureRetainedProvider, ObjectSnapshots

        retained = config["retained_objects"]
        if retained.get("qualified_private_versioned_container") is not True:
            raise ValueError("Retained storage requires a qualified private versioned container")
        configured_sinks = [config.get("azure_quarantine") or {}]
        configured_sinks.extend(route.get("azure_publication") or {} for route in config.get("connector_routes", {}).values())
        if any((ref.get("account"), ref.get("container")) == (retained["account"], retained["container"])
               for ref in configured_sinks):
            raise ValueError("Retained snapshots require a container separate from connector delivery")
        provider = AzureRetainedProvider(retained["account"], retained["container"],
                                         lambda: _text(retained["credential_file"]))
        snapshots = ObjectSnapshots(db, config["tenant_id"], provider,
                                    max_age_hours=retained.get("max_age_hours", 24))
    else:
        raise ValueError("Unknown snapshot storage mode")
    wake_mode = config.get("wake_mode", "local")
    if wake_mode == "local":
        spool = LocalWakeSpool(root / "wake")
    elif wake_mode == "redis" and mode in ("postgresql", "azure"):
        spool = StreamWake.connect(config["redis"], config["tenant_id"], _text)
    else:
        raise ValueError("Distributed wakes require shared retained snapshots")
    jobs = JobService(db, snapshots, spool, snapshot_backend=mode)
    try:
        with db.transaction() as session:
            jobs._scope(session, config["tenant_id"])
            tenant = session.get(Organization, config["tenant_id"])
            if tenant is None:
                raise ValueError("The configured tenant is not provisioned")
            from .enterprise_jobs import ScanJob

            session.execute(select(ScanJob).limit(0))
    except Exception:
        if isinstance(spool, StreamWake):
            spool.close()
        db.engine.dispose()
        raise
    return db, jobs, spool, root


def _serve(app, config):
    uvicorn.run(app, host=config.get("listen", "127.0.0.1"), port=int(config["port"]), workers=1,
                ssl_certfile=config["tls_certificate"], ssl_keyfile=config["tls_key"],
                proxy_headers=False, access_log=False, server_header=False)


def _provision(config):
    tenant = str(UUID(config["tenant_id"]))
    configured = config["members"]
    if not 1 <= len(configured) <= 32 or not any(member["role"] == "TENANT_ADMIN" for member in configured):
        raise ValueError("An initial tenant administrator is required")
    db = Database(_text(config["database_url_file"]))
    try:
        if db.engine.dialect.name != "postgresql":
            raise ValueError("Enterprise provisioning requires its separate PostgreSQL database")
        with db.transaction() as s:
            s.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:tenant, 0))"), {"tenant": tenant})
            s.execute(text("SELECT set_config('rootsentinel.tenant_id', :tenant, true)"), {"tenant": tenant})
            organization = s.get(Organization, tenant)
            if organization is None:
                s.add(Organization(id=tenant, name=config["name"]))
                s.flush()
            elif organization.name != config["name"]:
                raise ValueError("Provisioning cannot rename an existing tenant")
            for member in configured:
                user = s.get(User, str(UUID(member["user_id"])))
                if user is None or not user.enabled or user.role == "VISITOR" or member["role"] not in ROLES:
                    raise ValueError("Unprovisioned enterprise principal")
                membership = s.get(Membership, (tenant, user.id))
                if membership is None:
                    s.add(Membership(tenant_id=tenant, user_id=user.id, role=member["role"]))
                    s.flush()
                elif not membership.enabled or membership.role != member["role"]:
                    raise ValueError("Provisioning cannot change an existing membership")
                identity = s.get(FederatedIdentity, (tenant, config["issuer"], member["subject"]))
                if identity is None:
                    s.add(FederatedIdentity(tenant_id=tenant, user_id=user.id, issuer=config["issuer"], subject=member["subject"]))
                elif identity.user_id != user.id:
                    raise ValueError("Provisioning cannot reassign an existing identity")
    finally:
        db.engine.dispose()


def _migrate(config):
    from alembic import command
    from alembic.config import Config
    from sqlalchemy.engine import make_url

    from .config import StoragePaths
    from .settings import Settings

    url = _text(config["database_url_file"])
    if make_url(url).get_backend_name() != "postgresql":
        raise ValueError("Enterprise migrations require a separate PostgreSQL database")
    root = Path(config["runtime_root"])
    paths = StoragePaths(root / "runtime", root / "artifacts")
    alembic = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    alembic.attributes["settings"] = Settings(paths, url, mode="local")
    command.upgrade(alembic, "head")


# Production modes that share the full tenant service configuration.
SERVICE_MODES = frozenset({"tenant-api", "worker-stream", "worker-once", "wake-init", "wake-recover", "snapshot-reap-orphans",
                           "tenant-release-anchor", "tenant-release-reap", "tenant-release-verify", "dependency-check"})
# Production modes with their own small configuration. Synthetic services and isolated imports are in neither set.
OPERATOR_MODES = frozenset({"migrate", "provision-tenant", "witness", "document-supervisor", "independent-gateway"})


SWITCHES = ("local_qualification", "production_activation", "isolated_restore", "approved_outbound_smtp",
            "azure_publication_enabled", "structured_inspection_enabled", "managed_connectors", "qualified_native_cdc")
SECTION_SWITCHES = (("tenant_release", "mac_required"), ("retained_objects", "qualified_private_versioned_container"))


def _switches(config):
    """The configuration with every switch as a boolean. Production accepts only JSON true and false, not the words."""
    production = config.get("production_activation", False)
    exact = production is not False and str(production).lower() != "false"

    def read(section, name):
        if exact and type(section[name]) is not bool:
            raise ValueError(f"{name} must be a real boolean in production")
        return boolean(name, section[name])

    result = dict(config)
    for name in SWITCHES:
        if name in config:
            result[name] = read(config, name)
    for key, name in SECTION_SWITCHES:
        section = config.get(key)
        if isinstance(section, dict) and name in section:
            result[key] = section | {name: read(section, name)}
    return result


def _require_activation(mode, config):
    config = _switches(config)
    if config.get("local_qualification") is True:
        if config.get("production_activation") is True:
            raise ValueError("Choose one enterprise activation mode")
        return
    if mode not in SERVICE_MODES | OPERATOR_MODES or config.get("production_activation") is not True:
        raise ValueError("Explicit enterprise activation is required")
    commit = os.environ.get("RS_ENTERPRISE_SOURCE_COMMIT", "")
    evidence = _private(config["qualified_evidence_file"], 8192)
    approved = config["qualified_evidence_sha256"]
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or not hmac.compare_digest(sha256(evidence).hexdigest(), approved):
        raise ValueError("Activation evidence does not match the approved candidate")
    record = json.loads(evidence)
    required = {"detection", "performance", "tenancy", "custody", "connectors", "soc", "resilience",
                "artifact_verification", "peer_review"}
    if record.get("source_commit") != commit or set(record.get("passed", [])) != required:
        raise ValueError("The enterprise deployment qualification is incomplete")
    if mode in OPERATOR_MODES:
        # These run without the tenant service settings. The file must name its one approved operation.
        if config.get("approved_operation") != mode:
            raise ValueError("This configuration does not approve the requested operation")
        return
    if (config.get("snapshot_mode") != "azure" or config.get("wake_mode") != "redis"
            or config.get("tenant_release", {}).get("mac_required") is not True):
        raise ValueError("The enterprise deployment qualification is incomplete")


def run(mode, config):
    config = _switches(config)
    if mode == "witness-init":
        _witness(config).initialize(json.loads(_private(config["trusted_anchor_file"])))
        return
    if mode == "witness-status":
        result = HTTPWitness(_transport(config)).verify_status(config["log_id"], _epochs(config["witness_keys"]))
        print(json.dumps(result, sort_keys=True))
        return
    _require_activation(mode, config)
    if mode == "migrate":
        _migrate(config)
        return
    if mode == "provision-tenant":
        _provision(config)
        return
    if mode == "azure-retention-plan":
        from .cloud_quarantine import lifecycle_policy

        policy = lifecycle_policy(config["quarantine_container"], config["publication_container"],
                                  config["quarantine_days"], config["publication_days"], config["version_grace_days"])
        print(json.dumps(policy, sort_keys=True))
        return
    if mode in ("legacy-registry-plan", "legacy-registry-apply"):
        from .legacy_registry_import import run_import

        if config.get("isolated_restore") is not True:
            raise ValueError("Legacy import is allowed only on an isolated database restore")
        db = Database(_text(config["database_url_file"]))
        try:
            digest = config["expected_inventory_sha256"] if mode == "legacy-registry-apply" else None
            if mode == "legacy-registry-apply" and (type(digest) is not str or len(digest) != 64):
                raise ValueError("Apply requires the verified plan digest")
            print(json.dumps(run_import(db, config["tenant_id"], config["principal_map"], apply_digest=digest), sort_keys=True))
        finally:
            db.engine.dispose()
        return
    if mode == "verify-history":
        from .tenant_archive import TenantArchive

        archive = TenantArchive(config["tenant_id"], Path(config["directory"]), bytes.fromhex(config["public_key"]))
        for identifier in archive.artifacts:
            archive.capture(identifier)
        print(json.dumps({"archive": archive.id, "verified_artifacts": len(archive.artifacts)}, sort_keys=True))
        return
    if mode in ("legacy-history-plan", "legacy-history-stage", "legacy-history-seal"):
        from .legacy_archive_export import export_history, seal_history

        if mode == "legacy-history-seal":
            seal_history(Path(config["directory"]), config["tenant_id"], bytes.fromhex(config["public_key"]),
                         bytes.fromhex(_text(config["manifest_signature_file"])))
            return
        if config.get("isolated_restore") is not True:
            raise ValueError("Historical export requires an isolated database restore")
        db = Database(_text(config["database_url_file"]))
        try:
            stage = mode == "legacy-history-stage"
            result = export_history(db.engine, config["tenant_id"], config["archive_id"], config["principal_map"],
                                    directory=Path(config["directory"]) if stage else None,
                                    expected=config["expected_inventory_sha256"] if stage else None,
                                    receipts=tuple(config.get("receipt_files", ())))
            print(json.dumps(result, sort_keys=True))
        finally:
            db.engine.dispose()
        return
    if mode == "witness":
        _serve(create_witness_app(bearer=_text(config["credential_file"]), witness=_witness(config)), config)
        return
    if mode == "synthetic-signer":
        active, _, local = _active(config)
        _serve(create_signer_app(bearer=_text(config["credential_file"]), log_id=config["log_id"], active=active,
                                 sign=lambda message: _local_ed25519(local, message)), config)
        return
    if mode == "synthetic-mac":
        from .audit import KeyRing

        keys = KeyRing.load(Path(config["audit_mac_key_file"]))
        epochs = config["epochs"]
        if set(epochs) != set(keys.keys) or config["active_key"] != keys.active_id:
            raise ValueError("Synthetic MAC key inventory mismatch")
        _serve(create_mac_app(_text(config["credential_file"]), config["tenant_id"], keys.active_id, epochs,
                              lambda key, payload: hmac.digest(keys.key(key), payload, "sha256").hex()), config)
        return
    if mode == "document-supervisor":
        from .document_supervisor import DocumentSupervisor
        from .document_transport import create_document_app

        if config.get("isolation_qualified_image") != config["image"]:
            raise ValueError("Supervisor requires the OCI image approved by isolation qualification")
        supervisor = DocumentSupervisor(Path(config["docker"]), config["image"])
        _serve(create_document_app(supervisor, _text(config["credential_file"])), config)
        return
    if mode == "independent-gateway":
        from .api import create_app
        from .settings import Settings

        settings = Settings.from_environment()
        if not settings.independent_release_required:
            raise ValueError("Independent release must be explicitly required")
        signer, trust = _release_trust(config)
        _serve(create_app(settings, signing_provider=signer, release_trust=trust,
                          document_extractor=document_extractor(config), cdc_backend=cdc_backend(config)), config)
        return
    db, jobs, spool, root = _services(config)
    try:
        if mode == "wake-init":
            if not isinstance(spool, StreamWake):
                raise ValueError("Local wakes need no consumer group")
            spool.initialize()
            return
        if mode in ("wake-recover", "snapshot-reap-orphans"):
            if mode == "wake-recover":
                print(json.dumps({"republished": jobs.recover_wakes(config["tenant_id"])}))
            else:
                print(json.dumps({"removed": jobs.reap_orphans(config["tenant_id"])}))
            return
        if mode in ("worker-once", "worker-stream"):
            scan = ScanProcess(config, jobs.metrics)
            if isinstance(spool, StreamWake):
                try:
                    spool.run(jobs, scan, once=mode == "worker-once")
                except KeyboardInterrupt:
                    pass
                return
            if mode == "worker-stream":
                raise ValueError("Local wake delivery uses worker-once")
            for wake in spool.deliveries():
                spool.deliver(jobs, wake, None, scoped_scan=scan)
            return
        idp = config["oidc"]
        identity = OidcConfig(idp["issuer"], idp["authorization_endpoint"], idp["token_endpoint"], idp["client_id"],
                              config["origin"], {kid: load_pem_public_key(_private(path)) for kid, path in idp["keys"].items()})
        if url_port(identity.application_origin) != int(config["port"]):
            raise ValueError("Direct HTTPS listener must match the public origin port")
        limits = SharedRateLimiter(db, _private(config["rate_key_file"], 128))
        flow = OidcFlow(jobs, limits, config["tenant_id"], identity)
        release_cfg = config.get("tenant_release")
        release = None
        if release_cfg is not None:
            mac_cfg = release_cfg.get("mac")
            if release_cfg.get("mac_required") is True and mac_cfg is None:
                raise ValueError("External MAC custody is required")
            mac = (ExternalTenantMAC(_transport(mac_cfg, LOCKED_SECONDS), flow.tenant, mac_cfg["active_key"], mac_cfg["epochs"])
                   if mac_cfg is not None else None)
            release = TenantRelease(flow, *_release_trust(release_cfg), audit_mac=mac)
        if mode in ("tenant-release-anchor", "tenant-release-reap", "tenant-release-verify"):
            if release is None:
                raise ValueError("Tenant release requires explicit signer and witness configuration")
            if mode == "tenant-release-anchor":
                print(json.dumps(release.anchor(), sort_keys=True))
            elif mode == "tenant-release-verify":
                print(json.dumps(release.verify_rotation(), sort_keys=True))
            else:
                release.reap_expired()
            return
        if mode == "dependency-check":
            from .dependency_check import check_dependencies

            report = check_dependencies(jobs, flow.tenant, release=release, parser=config.get("document_parser") is not None)
            print(json.dumps(report, sort_keys=True))
            if not report["healthy"]:
                raise DomainError("DEPENDENCY_UNHEALTHY", 503)
            return
        scratch = root / "upload"
        private_directory(scratch)
        frontend = Path(config["frontend"]) if config.get("frontend") else None
        connector_routes = {}
        for key, value in config.get("connector_routes", {}).items():
            publication = None
            relay = None
            if smtp := value.get("smtp_relay"):
                from .synthetic_mail import AuthenticatedRelay

                if config.get("approved_outbound_smtp") is not True:
                    raise ValueError("An explicitly approved SMTP pilot route is required")
                relay = AuthenticatedRelay(smtp["host"], smtp["port"], smtp["account"],
                                           lambda path=smtp["credential_file"]: _text(path),
                                           ssl.create_default_context(cafile=smtp.get("trust_ca_file")))
            if destination := value.get("azure_publication"):
                from .cloud_quarantine import AzurePublication

                if config.get("azure_publication_enabled") is not True:
                    raise ValueError("Enable Azure publication explicitly after versioning and retention verification")
                publication = AzurePublication(destination["account"], destination["container"],
                                               lambda path=destination["credential_file"]: _text(path))
            connector_routes[key] = Route(value["operation"], value["destination"],
                                          Path(value["directory"]) if "directory" in value else None,
                                          value.get("browser_origin"), value.get("smtp_port"), value.get("smtp_sender"),
                                          publication, relay,
                                          bytes.fromhex(value["observation_public_key"]) if "observation_public_key" in value else None)
        quarantine = config.get("azure_quarantine")
        cloud_source = None
        if quarantine is not None:
            from .cloud_quarantine import AzureQuarantine

            cloud_source = AzureQuarantine(quarantine["account"], quarantine["container"],
                                           lambda: _text(quarantine["credential_file"]))
            if any(route.publication is not None and route.publication.namespace == cloud_source.namespace
                   for route in connector_routes.values()):
                raise ValueError("Quarantine and publication must use distinct private containers")
        archive_config = config.get("historical_archive")
        archive = None
        if archive_config is not None:
            from .tenant_archive import TenantArchive

            archive = TenantArchive(flow.tenant, Path(archive_config["directory"]), bytes.fromhex(archive_config["public_key"]))
        _serve(create_tenant_app(flow, scratch, frontend=frontend, release=release,
                                 structured_enabled=config.get("structured_inspection_enabled") is True,
                                 document_extractor=document_extractor(config), cdc_backend=cdc_backend(config),
                                 connectors_enabled=config.get("managed_connectors") is True,
                                 connector_routes=connector_routes, cloud_source=cloud_source, archive=archive), config)
    finally:
        if isinstance(spool, StreamWake):
            spool.close()
        db.engine.dispose()


def url_port(origin):
    from urllib.parse import urlsplit

    return urlsplit(origin).port or 443


def main():
    events = logging.getLogger("rootsentinel.enterprise")
    events.setLevel(logging.INFO)
    events.addHandler(logging.StreamHandler())
    events.propagate = False
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("tenant-api", "worker-once", "worker-stream", "wake-init", "wake-recover",
                                         "snapshot-reap-orphans", "migrate", "provision-tenant", "witness-init", "witness-status", "witness",
                                         "synthetic-signer", "synthetic-mac", "independent-gateway", "tenant-release-anchor", "tenant-release-reap",
                                         "tenant-release-verify", "dependency-check",
                                         "legacy-registry-plan", "legacy-registry-apply", "verify-history",
                                         "legacy-history-plan", "legacy-history-stage", "legacy-history-seal",
                                         "azure-retention-plan", "document-supervisor"))
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        run(args.mode, json.loads(_private(args.config, 32768)))
    except Exception as error:
        # Domain codes are fixed words. Any other message could contain a path or a credential.
        code = " " + error.code if isinstance(error, DomainError) else ""
        print("ENTERPRISE_START_OR_OPERATION_FAILED" + code, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
