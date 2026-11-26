from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import hmac
import json
from threading import Event, Thread
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import text

from app import api as api_module, receipts
from app.api import create_app
from app.audit import KeyRing
from app.audit_keys import provision
from app.bootstrap import activate_rule_set, mark_synthetic, seed_assets
from app.gateway_models import Transfer

from .test_gateway import BENIGN, PROTECTED, register, release, submit
from .test_idle import DatabaseCalls, count_ticks, wait_for
from .test_visitor import Env

KEY_ID = "r-" + "a" * 32
REFERENCE_KEY = bytes(range(32))
LOCAL = "http://127.0.0.1:5173"


@contextmanager
def browser(settings, app=None):
    app = app or create_app(settings)
    with TestClient(app, base_url=LOCAL, raise_server_exceptions=False) as client:
        client.headers["origin"] = settings.origin
        yield client


@pytest.fixture
def configured(system, tmp_path):
    key_path = tmp_path / "receipt-keys.json"
    provision(key_path, key_prefix="r-")
    return replace(system[0], receipt_key_file=key_path)


@pytest.fixture
def account(configured, login):
    with browser(configured) as client:
        login(client, "employee")
        yield client


def path(identifier):
    return f"/api/v1/transfers/{identifier}/receipt"


def download(client, identifier):
    response = client.get(path(identifier))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-disposition"] == f'attachment; filename="rootsentinel-receipt-{identifier}.json"'
    return response.json()


def verify(client, identifier, receipt):
    return client.post(path(identifier) + "/verify", json=receipt)


def reference_mac(payload, key):
    data = json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    message = b"RootSentinelTransferReceipt\x00\x01" + len(data).to_bytes(4, "big") + data
    return hmac.new(key, message, "sha256").hexdigest()


def test_independent_mac_reference(account, configured):
    item = submit(account).json()
    receipt = download(account, item["id"])
    payload = receipt["payload"]
    assert payload["file_sha256"] == item["file_sha256"]
    assert payload["file_size"] == item["file_size"]
    assert payload["scan_id"] == item["scan"]["id"]
    assert payload["policy_version_id"] == item["scan"]["policy_id"]
    assert payload["decision_event_id"] == payload["outcome_event_id"]
    assert payload["decision_sequence"] == payload["outcome_sequence"]
    assert payload["outcome"] == "DECISION_ALLOWED"
    assert verify(account, item["id"], receipt).json() == {"valid": True}
    ring = KeyRing.load(configured.receipt_key_file)
    assert receipt["mac"] == reference_mac(payload, ring.key(payload["key_id"]))
    payload.update(key_id=KEY_ID, transfer_id="00000000-0000-4000-8000-000000000001",
                   scan_id="00000000-0000-4000-8000-000000000002", policy_version_id="00000000-0000-4000-8000-000000000003",
                   audit_stream_id="00000000-0000-4000-8000-000000000004", decision_event_id="00000000-0000-4000-8000-000000000005",
                   outcome_event_id="00000000-0000-4000-8000-000000000005", timestamp="2026-11-26T00:00:00.000000Z",
                   decision_sequence=3, outcome_sequence=3, file_size=0, file_sha256="0" * 64, registry_revision=0)
    vector = reference_mac(payload, REFERENCE_KEY)
    assert receipts.receipt_mac(receipts.ReceiptPayload.model_validate(payload), REFERENCE_KEY) == vector


def test_every_field_and_mac_is_authenticated(account):
    identifier = submit(account).json()["id"]
    receipt = download(account, identifier)
    payload = receipts.ReceiptPayload.model_validate(receipt["payload"])
    original_mac = receipts.receipt_mac(payload, REFERENCE_KEY)
    replacements = {"version": 2, "key_id": KEY_ID, "transfer_id": str(uuid4()), "file_sha256": "0" * 64, "file_size": 1,
                    "outcome": "DECISION_BLOCKED", "timestamp": "2026-11-26T00:00:00.000000Z", "scan_id": str(uuid4()),
                    "policy_version_id": str(uuid4()), "registry_revision": 10, "audit_stream_id": str(uuid4()),
                    "decision_event_id": str(uuid4()), "decision_sequence": 1, "outcome_event_id": str(uuid4()), "outcome_sequence": 1}
    assert set(replacements) == set(receipt["payload"])
    for field, value in replacements.items():
        changed = deepcopy(receipt)
        old = changed["payload"][field]
        assert old != value
        changed["payload"][field] = value
        assert receipts.receipt_mac(payload.model_copy(update={field: value}), REFERENCE_KEY) != original_mac
        response = verify(account, identifier, changed)
        if field == "version":
            assert response.status_code == 422
        else:
            assert response.status_code == 200 and response.json() == {"valid": False}, field
    receipt["mac"] = reference_mac(receipt["payload"], REFERENCE_KEY)
    assert verify(account, identifier, receipt).json() == {"valid": False}


def test_malformed_and_oversized_bodies(account):
    identifier = submit(account).json()["id"]
    receipt = download(account, identifier)
    body = json.dumps(receipt).encode()
    for invalid in (b"{", b"null", b"\xff", b"[" * 4096, body.replace(b'"version": 1', b'"version": 1, "version": 1'),
                    body.replace(b'"version": 1', b'"version": true'), body.replace(b'"version": 1', b'"version": "1"'),
                    body.replace(b'"version": 1', b'"version": 1.0'), body.replace(b'"version": 1', b'"version": 1, "extra": 0'),
                    body.replace(b'"mac":', b'"mac": 1, "mac":')):
        response = account.post(path(identifier) + "/verify", content=invalid, headers={"Content-Type": "application/json"})
        assert response.status_code == 422 and response.json()["error"]["code"] == "INVALID_REQUEST"
    receipt["mac"] = "A" * 64
    assert verify(account, identifier, receipt).status_code == 422
    response = account.post(path(identifier) + "/verify", content=iter([b" " * 2048, b" " * 2049]),
                            headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def test_rotation_and_historical_receipts(configured, login):
    with browser(configured) as client:
        login(client, "employee")
        identifier = submit(client).json()["id"]
        historical = download(client, identifier)
        assert release(client, identifier).status_code == 200
        assert release(client, identifier).status_code == 409
    active = provision(configured.receipt_key_file, rotate=True, key_prefix="r-")
    with browser(configured) as client:
        login(client, "employee")
        current = download(client, identifier)
        assert current["payload"]["key_id"] == active != historical["payload"]["key_id"]
        assert current["payload"]["outcome"] == "STREAM_FINISHED"
        assert current["payload"]["decision_event_id"] == historical["payload"]["outcome_event_id"]
        assert current["payload"]["decision_sequence"] < current["payload"]["outcome_sequence"]
        for item in (historical, current, historical):
            assert verify(client, identifier, item).json() == {"valid": True}


def test_transfer_and_role_bound_before_parsing(account, login, monkeypatch):
    identifier = submit(account).json()["id"]
    other_id = submit(account).json()["id"]
    receipt = download(account, identifier)
    assert verify(account, other_id, receipt).json() == {"valid": False}
    assert release(account, identifier).content == BENIGN
    assert account.post(f"/api/v1/transfers/{identifier}/release", json=receipt).status_code == 409
    for role in ("admin", "analyst"):
        login(account, role)
        assert verify(account, identifier, receipt).json() == {"valid": True}
        assert download(account, identifier)["payload"]["outcome"] == "STREAM_FINISHED"
        assert release(account, identifier).status_code == 404

    def unexpected_parse(_):
        pytest.fail("An unauthorized request reached the receipt parser")

    monkeypatch.setattr(receipts, "parse_receipt", unexpected_parse)
    login(account, "second")
    for target in (identifier, str(uuid4())):
        assert account.get(path(target)).status_code == 404
        assert verify(account, target, receipt).status_code == 404
    account.cookies.clear()
    assert account.get(path(identifier)).status_code == 401
    assert verify(account, identifier, receipt).status_code == 401


def test_visitor_routes_and_records_are_isolated(configured, login):
    settings = replace(configured, visitor_mode_enabled=True)
    with browser(settings) as client:
        env = Env(client.app, settings)
        seed_assets(env.db, env.audit)
        mark_synthetic(env.db)
        assert activate_rule_set(env.db, env.audit)
        login(client, "employee")
        identifier = submit(client).json()["id"]
        receipt = download(client, identifier)
        with env.visitor() as visitor:
            own = submit(visitor).json()["id"]
            for target in (own, identifier, str(uuid4())):
                assert visitor.get(path(target)).status_code == 403
                assert verify(visitor, target, receipt).status_code == 403
        for role in ("admin", "analyst"):
            login(client, role)
            assert client.get(path(own)).status_code == 404
            assert verify(client, own, receipt).status_code == 404


def test_block_receipt_and_separate_release(configured, login):
    with browser(configured) as client:
        login(client, "admin")
        register(client)
        item = submit(client, PROTECTED).json()
        assert item["state"] == "BLOCKED"
        receipt = download(client, item["id"])
        assert receipt["payload"]["outcome"] == "DECISION_BLOCKED"
        assert verify(client, item["id"], receipt).json() == {"valid": True}
        result = client.post(f"/api/v1/transfers/{item['id']}/release", json=receipt)
        assert result.status_code == 409 and PROTECTED not in result.content


def test_valid_chain_without_committed_final_event_cannot_issue(account):
    identifier = submit(account).json()["id"]
    gateway = account.app.state.gateway
    with gateway.db.transaction() as s:
        s.get(Transfer, identifier).state = "STREAM_FINISHED"
    result = account.get(path(identifier))
    assert result.status_code == 503 and result.json()["error"]["code"] == "RECEIPT_EVIDENCE_INVALID"


def test_finalization_rollback_and_recovery(account, monkeypatch):
    identifier = submit(account).json()["id"]
    original = download(account, identifier)
    gateway = account.app.state.gateway
    append = gateway.audit.append

    def rollback(s, kind, *args, **kwargs):
        result = append(s, kind, *args, **kwargs)
        if kind == "STREAM_FINISHED":
            raise RuntimeError("Force rollback after the final event is written")
        return result

    with monkeypatch.context() as patch:
        patch.setattr(gateway.audit, "append", rollback)
        assert release(account, identifier).content == BENIGN
    assert account.get(path(identifier)).status_code == 409
    assert verify(account, identifier, original).json() == {"valid": True}
    gateway.recover(restart=True)
    recovered = download(account, identifier)
    assert recovered["payload"]["outcome"] == "DELIVERY_UNKNOWN"
    assert verify(account, identifier, recovered).json() == {"valid": True}
    assert release(account, identifier).status_code == 409


def test_corrupted_committed_audit_fails_closed(account):
    identifier = submit(account).json()["id"]
    receipt = download(account, identifier)
    db = account.app.state.db
    with db.transaction() as s:
        if db.engine.dialect.name == "sqlite":
            s.execute(text("DROP TRIGGER immutable_audit_events_update"))
        else:
            s.execute(text("ALTER TABLE audit_events DISABLE TRIGGER immutable_audit_events"))
        s.execute(text("UPDATE audit_events SET mac = :bad WHERE id = :id"),
                  {"bad": "0" * 64, "id": receipt["payload"]["decision_event_id"]})
    for response in (account.get(path(identifier)), verify(account, identifier, receipt), release(account, identifier)):
        assert response.status_code == 503 and BENIGN not in response.content


@pytest.mark.parametrize("bad_config", ["missing", "corrupt", "audit"])
def test_bad_receipt_configuration_does_not_disable_release(system, login, tmp_path, bad_config):
    key_path = None
    if bad_config == "corrupt":
        key_path = tmp_path / "corrupt-receipt-keys.json"
        key_path.write_text("{}")
    if bad_config == "audit":
        key_path = system[0].audit_key_file
    settings = replace(system[0], receipt_key_file=key_path)
    with browser(settings) as client:
        login(client, "employee")
        identifier = submit(client).json()["id"]
        assert client.get(path(identifier)).json()["error"]["code"] == "RECEIPT_UNAVAILABLE"
        assert verify(client, identifier, {}).status_code == 503
        assert release(client, identifier).content == BENIGN


def test_one_receipt_audit_verification_at_a_time(account, monkeypatch):
    identifier = submit(account).json()["id"]
    entered, resume = Event(), Event()
    gateway = account.app.state.gateway
    original = gateway.audit.verify
    results = []

    def slow(s):
        entered.set()
        assert resume.wait(5)
        return original(s)

    monkeypatch.setattr(gateway.audit, "verify", slow)
    first = Thread(target=lambda: results.append(account.get(path(identifier)).status_code))
    first.start()
    try:
        assert entered.wait(5)
        blocked = account.get(path(identifier))
        assert blocked.status_code == 503 and blocked.json()["error"]["code"] == "RECEIPT_CAPACITY"
    finally:
        resume.set()
        first.join(5)
    assert results == [200]


def test_receipts_enabled_without_idle_database_activity(configured, monkeypatch):
    monkeypatch.setattr(api_module, "MAINTENANCE_SECONDS", 0.002)
    app = create_app(configured)
    ticks = count_ticks(app.state.gateway, monkeypatch)
    with browser(configured, app) as client, DatabaseCalls(app.state.db.engine) as calls:
        for tick in range(10, 61, 10):
            assert wait_for(lambda: len(ticks) >= tick)
            assert client.get("/health").status_code == 200
        assert calls.statements == [] and calls.checkouts == 0
