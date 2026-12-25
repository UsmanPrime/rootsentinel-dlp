from hashlib import sha256
import json

import pytest

from app import enterprise_runtime


def test_activation_binds_approved_evidence_and_keeps_synthetic_services_out(monkeypatch):
    commit = "a" * 40
    monkeypatch.setenv("RS_ENTERPRISE_SOURCE_COMMIT", commit)
    evidence = json.dumps({"source_commit": commit, "passed": [
        "detection", "performance", "tenancy", "custody", "connectors", "soc", "resilience",
        "artifact_verification", "peer_review",
    ]}).encode()
    monkeypatch.setattr(enterprise_runtime, "_private", lambda *args: evidence)
    config = {"production_activation": True, "qualified_evidence_file": "approved-fixture",
              "qualified_evidence_sha256": sha256(evidence).hexdigest(), "snapshot_mode": "azure",
              "wake_mode": "redis", "tenant_release": {"mac_required": True}}
    enterprise_runtime._require_activation("tenant-api", config)
    enterprise_runtime._require_activation("worker-stream", config)
    enterprise_runtime._require_activation("tenant-release-reap", config)
    with pytest.raises(ValueError):
        enterprise_runtime._require_activation("synthetic-signer", config)
    with pytest.raises(ValueError):
        enterprise_runtime._require_activation("tenant-api", config | {"snapshot_mode": "local"})
    with pytest.raises(ValueError):
        enterprise_runtime._require_activation("tenant-api", config | {"local_qualification": True})
    for mode in ("worker-once", "tenant-release-anchor", "dependency-check"):
        enterprise_runtime._require_activation(mode, config)
        with pytest.raises(ValueError):
            enterprise_runtime._require_activation(mode, config | {"wake_mode": "local"})
    evidence_only = {key: config[key] for key in ("production_activation", "qualified_evidence_file", "qualified_evidence_sha256")}
    for mode in ("migrate", "provision-tenant", "witness", "document-supervisor", "independent-gateway"):
        enterprise_runtime._require_activation(mode, evidence_only | {"approved_operation": mode})
        for wrong in ({}, {"approved_operation": "tenant-api"}, {"approved_operation": mode, "qualified_evidence_sha256": "0" * 64},
                      {"approved_operation": mode, "production_activation": "true"}):
            with pytest.raises(ValueError):
                enterprise_runtime._require_activation(mode, evidence_only | wrong)
    for mode in ("synthetic-signer", "synthetic-mac", "legacy-registry-apply", "legacy-history-stage"):
        with pytest.raises(ValueError):
            enterprise_runtime._require_activation(mode, config | {"approved_operation": mode})
    monkeypatch.setenv("RS_ENTERPRISE_SOURCE_COMMIT", "b" * 40)
    with pytest.raises(ValueError):
        enterprise_runtime._require_activation("migrate", evidence_only | {"approved_operation": "migrate"})
    with pytest.raises(ValueError):
        enterprise_runtime._require_activation("tenant-api", config)
