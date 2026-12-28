from hashlib import sha256
import json
from email.message import EmailMessage
from email.policy import SMTP
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest
import httpx
from sqlalchemy import text

from app.checkpoint_trust import CheckpointWitness, ReleaseTrust
from app.cloud_quarantine import AzurePublication
from app.connector_delivery import Route
from app.enterprise_limits import SharedRateLimiter
from app.tenant_api import PREFIX
from app.tenant_registry import TenantRegistry
from app.tenant_release import TenantRelease

from .test_checkpoint_trust import signer
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, PROTECTED, FaultingWitness, approve


DEVICE = Ed25519PrivateKey.from_private_bytes(bytes(32))  # synthetic


@pytest.fixture
def connector_delivery(tenants, tmp_path, request):
    tenant, other, _, spool, jobs, login = tenants
    prepare = login(tenant, "admin", connectors_enabled=True)
    connectors = {}
    for kind in ("OBJECT", "WINDOWS_STAGING", "BROWSER", "SMTP"):
        result = prepare.post(PREFIX + "/connectors", json={"label": "Synthetic " + kind, "kind": kind})
        assert result.status_code == 201
        item = result.json()
        enrolled = prepare.post(PREFIX + "/connectors/" + item["id"] + "/enroll",
                                headers={"Authorization": "Bearer " + item["enrollment_code"]})
        assert enrolled.status_code == 200
        connectors[kind] = (item["id"], enrolled.json()["credential"])

    sink = tmp_path / "published"
    routes = {connectors["OBJECT"][0]: Route("OBJECT_PUBLISH", "fixture", sink),
              connectors["WINDOWS_STAGING"][0]: Route("WINDOWS_PICKUP", "removable-fixture",
                                                      observation_key=DEVICE.public_key().public_bytes_raw()),
              connectors["BROWSER"][0]: Route("BROWSER_PUBLISH", "browser-fixture", sink,
                                             "chrome-extension://" + "a" * 32),
              connectors["SMTP"][0]: Route("SMTP_SUBMIT", "recipient@example.test", smtp_port=2525,
                                          smtp_sender="sender@example.test")}
    if getattr(request, "param", None) is not None:
        routes[connectors["OBJECT"][0]] = Route("OBJECT_PUBLISH", "fixture", publication=request.param)
    custody, _ = signer(1)
    witness_signer, witness_private = signer(1)
    witness = FaultingWitness(CheckpointWitness(tmp_path / "observed.db", tenant, custody.public, (),
                                               witness_signer.active, witness_private.sign))

    def factory(flow):
        release = TenantRelease(flow, custody, ReleaseTrust(witness, (witness_signer.active,)))
        if not (tmp_path / "observed.db").exists():
            witness.witness.initialize(release.anchor())
        return release

    owner = login(tenant, "admin", factory, connectors_enabled=True, connector_routes=routes)
    reviewer = login(tenant, "reviewer", factory, connectors_enabled=True, connector_routes=routes)
    outsider = login(other, "analyst", factory, connectors_enabled=True, connector_routes=routes)
    assert upload(owner, "/assets?label=Synthetic", PROTECTED).status_code == 201
    approve(owner, reviewer, True, 0)

    def submit(kind="OBJECT", raw=CONTENT, destination=None):
        response = upload(owner, "/transfers", raw, str(uuid4()))
        assert response.status_code == 202
        job = response.json()["id"]
        wake, = spool.deliveries()
        spool.deliver(jobs, wake, None, scoped_scan=TenantRegistry(jobs).scan)
        identifier, credential = connectors[kind]
        route = routes[identifier]
        path = f"{PREFIX}/connectors/{identifier}/deliveries/{job}"
        delegated = owner.post(f"{PREFIX}/transfers/{job}/delegate",
                               json=dict(connector_id=identifier, operation=route.operation, destination=destination or route.destination))
        return delegated, path, {
            "Authorization": "Bearer " + credential,
            "X-Delivery-Grant": delegated.json().get("grant", ""),
            "X-Content-SHA256": sha256(raw).hexdigest(),
        }, job, identifier

    return owner, outsider, submit, sink, witness


def _azure_with_lost_response():
    version = "2026-12-14T01:20:30.1234567Z"
    objects = {}

    def respond(request):
        assert request.url.host == "synthetic.blob.core.windows.net"
        assert request.url.path.startswith("/outbound/")
        key = request.url.path
        if request.method == "PUT":
            assert request.headers["if-none-match"] == "*" and key not in objects
            objects[key] = request.read(), request.headers["x-ms-meta-release"]
            raise httpx.ReadTimeout("Synthetic lost response")
        if key not in objects:
            return httpx.Response(404)
        content, marker = objects[key]
        assert request.url.params.get("versionid", version) == version
        return httpx.Response(200, headers={"x-ms-version-id": version, "x-ms-meta-release": marker,
                                          "content-length": str(len(content))}, stream=httpx.ByteStream(content))

    return AzurePublication("synthetic", "outbound", lambda: "synthetic-test-token", transport=httpx.MockTransport(respond))


@pytest.mark.parametrize("connector_delivery", [_azure_with_lost_response()], indirect=True)
def test_cloud_timeout_reconciles_exact_version_without_second_put(connector_delivery):
    owner, outsider, submit, _, witness = connector_delivery
    _, path, headers, _, _ = submit()
    witness.fail = True
    assert owner.post(path, headers=headers).status_code == 503
    witness.fail = False
    assert owner.get(path, headers=headers).json()["state"] == "STARTED_UNCONFIRMED"
    _, path, headers, job, connector = submit()
    assert owner.post(path, headers=headers).status_code == 503
    assert owner.post(f"{PREFIX}/connectors/{connector}/revoke").status_code == 200
    assert owner.get(path, headers=headers).status_code == 401
    reconcile = f"{PREFIX}/transfers/{job}/reconcile"
    assert outsider.post(reconcile).status_code in (403, 404)
    receipt = owner.post(reconcile)
    assert receipt.status_code == 200 and receipt.json()["state"] == "PUBLISHED"
    assert receipt.json()["provider_version"] == "2026-12-14T01:20:30.1234567Z"
    assert owner.post(reconcile).json() == receipt.json()
    assert owner.post(path, headers=headers).status_code == 401


def test_object_publication_single_use_scoped_to_content_and_destination(connector_delivery):
    owner, outsider, submit, sink, _ = connector_delivery
    denied, _, _, eligible, connector = submit(destination="wrong")
    assert denied.status_code == 403
    options = f"{PREFIX}/transfers/{eligible}/connector-options"
    assert outsider.post(options).status_code == 404
    offered = owner.post(options).json()
    assert any(route["connector_id"] == connector and route["operation"] == "OBJECT_PUBLISH" for route in offered)
    assert all("grant" not in route and "credential" not in route for route in offered)
    assert submit(raw=PROTECTED)[0].status_code == 409
    delegated, path, headers, job, _ = submit()
    assert delegated.status_code == 201
    assert owner.post(f"{PREFIX}/transfers/{job}/release").status_code == 409
    assert owner.get(f"{PREFIX}/transfers/{job}").json()["delegated"] is True
    cross_tenant_status = outsider.post(path, headers=headers).status_code
    assert cross_tenant_status == 401
    assert owner.post(path, headers=headers | {"X-Content-SHA256": "0" * 64}).status_code == 409
    assert not sink.exists()
    result = owner.post(path, headers=headers)
    assert result.status_code == 200 and result.json()["state"] == "PUBLISHED"
    assert (sink / (job + ".blob")).read_bytes() == CONTENT
    assert owner.post(path, headers=headers).status_code == 409
    assert owner.get(path, headers=headers).json() == result.json()


def test_witness_failure_never_publishes_and_revoked_connector_cannot_pick_up(connector_delivery):
    owner, _, submit, sink, witness = connector_delivery
    delegated, path, headers, _, _ = submit()
    assert delegated.status_code == 201
    witness.fail = True
    assert owner.post(path, headers=headers).status_code == 503
    witness.fail = False
    assert owner.get(path, headers=headers).json()["state"] == "STARTED_UNCONFIRMED"
    assert not sink.exists()
    pickup, path, headers, _, connector = submit("WINDOWS_STAGING")
    assert pickup.status_code == 201
    assert owner.post(f"{PREFIX}/connectors/{connector}/revoke").status_code == 200
    denied = owner.post(path, headers=headers)
    assert denied.status_code == 401 and CONTENT not in denied.content


def observed(connector, job, raw=CONTENT, device=DEVICE, **changes):
    receipt = dict(connector_id=connector, delivery_id=job, file_sha256=sha256(raw).hexdigest(), size=len(raw), transfer_id=job)
    message = b"RootSentinelConnectorObservation\x00\x01" + json.dumps(receipt, separators=(",", ":")).encode()
    return dict(file_sha256=receipt["file_sha256"], size=len(raw), signature=device.sign(message).hex()) | changes


def test_a_windows_pickup_is_closed_only_by_the_signed_report_of_its_device(connector_delivery, system):
    owner, outsider, submit, _, witness = connector_delivery
    _, path, headers, job, connector = submit("WINDOWS_STAGING")
    url, reconcile = path + "/observation", f"{PREFIX}/transfers/{job}/reconcile"
    report = observed(connector, job)

    def code(response):
        with system[1].transaction() as s:
            s.execute(text("DELETE FROM enterprise_rate_buckets"))  # this test sends more than one minute allows
        return response.json()["error"]["code"]

    assert code(owner.post(url, headers=headers, json=report)) == "CONNECTOR_OBSERVATION_UNRECONCILED"  # nothing was released
    assert owner.post(path, headers=headers).content == CONTENT
    assert owner.post(reconcile).json()["state"] == "STARTED_UNCONFIRMED"
    stranger = Ed25519PrivateKey.from_private_bytes(b"1" * 32)
    for bad, expected in ((observed(connector, job, device=stranger), "CONNECTOR_OBSERVATION_INVALID"),
                          (observed(connector, job) | {"size": 1}, "CONNECTOR_OBSERVATION_INVALID"),
                          (observed(connector, job, raw=b"Other bytes"), "CONNECTOR_OBSERVATION_UNRECONCILED"),
                          (observed(connector, str(uuid4())), "CONNECTOR_OBSERVATION_INVALID"),
                          (report | {"state": "PUBLISHED"}, "INVALID_REQUEST")):
        assert code(owner.post(url, headers=headers, json=bad)) == expected
    assert code(owner.post(url, headers=headers | {"X-Delivery-Grant": "x" * 43}, json=report)) == "CONNECTOR_DELIVERY_DENIED"
    assert outsider.post(url, headers=headers, json=report).status_code == 401
    latest = witness.witness.latest
    witness.latest = lambda _: (_ for _ in ()).throw(OSError())
    assert code(owner.post(url, headers=headers, json=report)) == "WITNESS_UNAVAILABLE"
    witness.latest = latest
    assert owner.post(reconcile).json()["state"] == "STARTED_UNCONFIRMED"
    accepted = owner.post(url, headers=headers, json=report)
    assert accepted.status_code == 200 and accepted.json()["state"] == "PICKUP_REPORTED"
    assert owner.post(url, headers=headers, json=report).json() == accepted.json() == owner.post(reconcile).json()
    assert owner.post(path, headers=headers).status_code == 409  # the report never reopens the single release
    _, path, headers, job, connector = submit("BROWSER")
    refused = owner.post(path + "/observation", headers=headers | {"Origin": "chrome-extension://" + "a" * 32}, json=observed(connector, job))
    assert refused.status_code in (403, 409)


def test_managed_browser_requires_the_pinned_extension_origin(connector_delivery):
    owner, _, submit, sink, _ = connector_delivery
    delegated, path, headers, job, _ = submit("BROWSER")
    assert delegated.status_code == 201
    refused = owner.post(path, headers=headers | {"Origin": "https://outside.example"})
    assert refused.status_code == 403 and not sink.exists()
    response = owner.post(path, headers=headers | {"Origin": "chrome-extension://" + "a" * 32})
    assert response.status_code == 200 and (sink / (job + ".blob")).read_bytes() == CONTENT


def test_only_the_receipt_check_works_without_an_origin(connector_delivery, monkeypatch):
    """Chromium sends no Origin with the GET of an extension. Credential and grant are still needed, and another Origin is refused."""
    owner, _, submit, sink, _ = connector_delivery
    _, path, headers, job, _ = submit("BROWSER")
    monkeypatch.setattr(SharedRateLimiter, "admit_identity", lambda *_args, **_kwargs: None)  # more checks than a minute allows

    def ask(method, origin=None, **changes):
        request = owner.build_request(method, path, headers=headers | changes)
        del request.headers["origin"]
        if origin is not None:
            request.headers["origin"] = origin
        answer = owner.send(request)
        return answer.status_code, answer.json().get("state") or answer.json()["error"]["code"]

    extension = "chrome-extension://" + "a" * 32
    assert ask("GET") == ask("GET", extension) == (200, "NOT_STARTED")
    assert ask("POST") == (403, "CONNECTOR_DESTINATION_DENIED") and not sink.exists()
    assert ask("POST", extension) == (200, "PUBLISHED")
    assert ask("GET") == (200, "PUBLISHED")
    for origin in ("https://outside.example", "chrome-extension://" + "b" * 32, "null", "", extension + "/"):
        assert ask("GET", origin) == (403, "CONNECTOR_DESTINATION_DENIED"), origin
    assert ask("GET", **{"X-Delivery-Grant": "x" * 43}) == (403, "CONNECTOR_DELIVERY_DENIED")
    assert ask("GET", **{"Authorization": "Bearer " + "x" * 43})[0] == 401
    assert (sink / (job + ".blob")).read_bytes() == CONTENT


def test_authenticated_smtp_relay_uses_the_configured_tls_peer_and_envelope(monkeypatch):
    import ssl

    from app.errors import DomainError
    from app.synthetic_mail import AuthenticatedRelay

    commands = []

    class Peer:
        def __init__(self, host, port, *, context, timeout):
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            commands.append((host, port, timeout))

        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def login(self, account, credential):
            assert account == "sender@example.test" and credential == "fixture"
            commands.append("login")

        def sendmail(self, sender, recipients, message):
            commands.append((sender, recipients, message))
            return {}

    monkeypatch.setattr("app.synthetic_mail.smtplib.SMTP_SSL", Peer)
    relay = AuthenticatedRelay("smtp.example.test", 465, "sender@example.test", lambda: "fixture",
                               ssl.create_default_context())
    with pytest.raises(DomainError):
        relay.submit("forged@example.test", "allowed@example.test", CONTENT)
    assert commands == []
    relay.submit("sender@example.test", "allowed@example.test", CONTENT)
    assert commands == [("smtp.example.test", 465, 4), "login",
                        ("sender@example.test", ["allowed@example.test"], CONTENT)]


def test_smtp_protects_each_attachment_and_accepts_only_configured_envelope(connector_delivery, monkeypatch):
    owner, _, submit, _, _ = connector_delivery
    sent = []
    monkeypatch.setattr("app.synthetic_mail.submit_local", lambda *args: sent.append(args))

    def sample(attachment, recipient="recipient@example.test"):
        message = EmailMessage(policy=SMTP)
        message["From"] = "sender@example.test"
        message["To"] = recipient
        message.set_content("Synthetic message")
        message.add_attachment(attachment, maintype="application", subtype="octet-stream", filename="sample.bin")
        return message.as_bytes()

    for raw, error in ((sample(PROTECTED), "SMTP_ATTACHMENT_BLOCKED"),
                       (sample(CONTENT, "elsewhere@example.test"), "SMTP_INSPECTION_INCOMPLETE")):
        delegated, path, headers, _, _ = submit("SMTP", raw)
        assert delegated.status_code == 201
        result = owner.post(path, headers=headers)
        assert result.status_code == 409 and result.json()["error"]["code"] == error
        assert owner.get(path, headers=headers).json()["state"] == "NOT_STARTED"
        assert not sent
    raw = sample(CONTENT)
    delegated, path, headers, _, _ = submit("SMTP", raw)
    assert delegated.status_code == 201
    result = owner.post(path, headers=headers)
    assert result.status_code == 200 and result.json()["state"] == "SMTP_ACCEPTED"
    assert sent == [(2525, "sender@example.test", "recipient@example.test", raw)]
    assert owner.post(path, headers=headers).status_code == 409 and len(sent) == 1
