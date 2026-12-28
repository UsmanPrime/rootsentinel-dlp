from hashlib import sha256
import hmac
import json
from uuid import uuid4

from fastapi.testclient import TestClient
import httpx
import pytest

from app.cloud_quarantine import AzurePublication, AzureQuarantine, lifecycle_policy
from app.content_views import Inspection, InspectionStatus, Limits
from app.enterprise_inspect import _extract
from app.errors import DomainError, Indeterminate
from app.tenant_mac import ExternalTenantMAC, create_mac_app


VERSION = "2026-12-14T01:20:30.1234567Z"
CONTENT = b"synthetic quarantine data"


def test_cloud_lifecycle_limits_expiration_to_dedicated_container_prefixes():
    rules = lifecycle_policy("quarantine", "published", 7, 30, 7)["rules"]
    assert rules[0]["definition"]["filters"]["prefixMatch"] == ["quarantine/"]
    assert rules[1]["definition"]["actions"]["version"]["delete"]["daysAfterCreationGreaterThan"] == 37
    with pytest.raises(ValueError):
        lifecycle_policy("quarantine", "quarantine", 7, 30, 7)


def test_azure_publication_checks_bytes_at_the_created_version():
    event = '{"synthetic":"release"}'
    marker = sha256(event.encode("ascii")).hexdigest()
    identifier = str(uuid4())

    def respond(request):
        assert request.url.path == f"/published/{identifier}.blob"
        if request.method == "PUT":
            assert request.headers["if-none-match"] == "*"
            assert request.headers["x-ms-meta-release"] == marker
            assert request.read() == CONTENT
            return httpx.Response(201, headers={"x-ms-version-id": VERSION})
        assert request.url.params["versionid"] == VERSION
        return httpx.Response(200, headers={"x-ms-version-id": VERSION, "x-ms-meta-release": marker,
                                          "content-length": str(len(CONTENT))}, stream=httpx.ByteStream(CONTENT))

    storage = AzurePublication("synthetic", "published", lambda: "synthetic-test-token",
                               transport=httpx.MockTransport(respond))
    assert storage.publish(identifier, CONTENT, sha256(CONTENT).hexdigest(), event) == VERSION


def test_cloud_quarantine_requires_the_requested_version_and_exact_bytes():
    version = VERSION

    def respond(request):
        assert request.url.host == "synthetic.blob.core.windows.net"
        assert request.url.params["versionid"] == VERSION
        assert request.headers.get("authorization", "").startswith("Bearer ")
        return httpx.Response(200, headers={"x-ms-version-id": version, "content-length": str(len(CONTENT))},
                              stream=httpx.ByteStream(CONTENT))

    store = AzureQuarantine("synthetic", "quarantine", lambda: "synthetic-test-token",
                            transport=httpx.MockTransport(respond))
    identifier, expected = str(uuid4()), sha256(CONTENT).hexdigest()
    assert store.capture(identifier, VERSION, len(CONTENT), expected) == CONTENT
    version = "2026-12-14T01:20:31Z"
    with pytest.raises(DomainError, match="CLOUD_SNAPSHOT_MISMATCH"):
        store.capture(identifier, VERSION, len(CONTENT), expected)
    with pytest.raises(ValueError):
        AzureQuarantine("synthetic", "quarantine", "credential-not-provider")


def test_document_derived_view_reserves_budget_and_retains_origin():
    class Worker:
        calls = 0

        def extract(self, kind, payload):
            assert kind == "pdf" and payload.startswith(b"%PDF-")
            self.calls += 1
            return b"Synthetic extracted text"

    worker = Worker()
    data = b"%PDF-1.7\nSynthetic fixture"
    refused = Inspection(data, Limits(derived_bytes=32, depth=2, objects=2, work=200000, evidence=4))
    with pytest.raises(Indeterminate, match="INSPECTION_EXHAUSTED"):
        _extract(refused, lambda: None, "test.pdf", worker)
    assert worker.calls == 0
    allowed = Inspection(data, Limits(derived_bytes=145000, depth=2, objects=4, work=200000, evidence=4))
    assert _extract(allowed, lambda: None, "test.pdf", worker) is InspectionStatus.COMPLETE
    original, derived = allowed.views
    assert original.data == data and derived.provenance.parent_id == original.provenance.id
    assert derived.provenance.transform_id == "rs-document-pdf-v1"


def test_mac_rotates_and_verifies_historical_events_without_key_fallback():
    tenant = str(uuid4())
    keys = {"old": b"1" * 32, "current": b"2" * 32}
    epochs = {"old": 1, "current": 2}
    credential = "synthetic123" * 4

    def transport(active, epochs):
        client = TestClient(create_mac_app(credential, tenant, active, epochs,
                                          lambda kid, data: hmac.digest(keys[kid], data, "sha256").hex()))

        class Transport:
            def call(self, path, body):
                response = client.post(path, json=body, headers={"Authorization": "Bearer " + credential})
                if response.status_code != 200:
                    raise DomainError("AUDIT_MAC_UNAVAILABLE", 503)
                return response.json()

        return Transport()

    original = ExternalTenantMAC(transport("old", {"old": 1}), tenant, "old", {"old": 1})
    current = ExternalTenantMAC(transport("current", epochs), tenant, "current", epochs)
    event = json.dumps({"tenant_id": tenant, "kind": "TENANT_RELEASE_STARTED"})
    archived = original.sign(event)
    current.verify(event, archived)
    assert current.sign(event)["epoch"] == 2
    with pytest.raises(DomainError, match="AUDIT_MAC_INVALID"):
        current.verify(event + " ", archived)
    with pytest.raises(DomainError, match="AUDIT_MAC_UNAVAILABLE"):
        current.sign(json.dumps({"tenant_id": str(uuid4()), "kind": "TENANT_RELEASE_STARTED"}))
