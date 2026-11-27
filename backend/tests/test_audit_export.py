from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event

from sqlalchemy import select

from app import audit_export, gateway_api
from app.errors import DomainError
from app.gateway_models import AuditEvent
from app.models import User

URL = "/api/v1/audit/export"


def seed(client, system):
    audit = client.app.state.gateway.audit
    _, db, actors, _ = system
    with db.transaction() as s:
        visitor = User(username="synthetic-export-visitor", role="VISITOR", password_hash="!disabled")
        s.add(visitor)
        s.flush()
        audit.append(s, "VISITOR_ENTERED", visitor.id, visitor.id)
        audit.append(s, "DECISION_BLOCKED", visitor.id, visitor.id)
        admin = actors["admin"].id
        first = audit.append(s, "DECISION_BLOCKED", admin, admin, digest="a" * 64, reason="SYNTHETIC_DETAIL")
        second = audit.append(s, "AUDIT_VERIFIED")
        return first.sequence, second.sequence, admin


def sequences(system):
    with system[1].transaction() as s:
        return list(s.scalars(select(AuditEvent.sequence).order_by(AuditEvent.sequence)))


def test_export_authorization_and_csrf(client, login):
    assert client.post(URL).status_code == 401
    for role in ("employee", "analyst"):
        login(client, role)
        assert client.post(URL).status_code == 403
    login(client)
    del client.headers["x-csrf-token"]
    assert client.post(URL).json()["error"]["code"] == "CSRF_REJECTED"


def test_projection_visitor_filter_and_stable_watermark(client, system, login):
    login(client)
    first, second, admin = seed(client, system)
    page = client.post(URL, params={"after": first - 3, "limit": 1})
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert page.headers["content-type"].startswith("application/x-ndjson")
    assert page.headers["x-audit-through"] == str(second)
    assert page.headers["x-audit-next-after"] == str(first)
    assert sequences(system)[-1] == second + 1
    record = json.loads(page.content)
    assert set(record) == {"@timestamp", "ecs", "event"}
    assert record["ecs"] == {"version": audit_export.ECS_VERSION}
    assert record["event"] == {"kind": "event", "dataset": "rootsentinel.audit",
                               "action": "decision_blocked", "sequence": first}
    assert all(value not in page.text for value in (admin, "a" * 64, "SYNTHETIC_DETAIL", "visitor", "mac"))
    following = client.post(URL, params={"after": first, "through": second, "limit": 1})
    assert json.loads(following.content)["event"]["sequence"] == second
    assert "x-audit-next-after" not in following.headers
    assert sequences(system)[-1] == second + 2


def test_invalid_ranges_and_response_size_fail_closed(client, system, login, monkeypatch):
    login(client)
    first, second, _ = seed(client, system)
    for params in ({"limit": 101}, {"through": second + 1}, {"after": second, "through": first}):
        assert client.post(URL, params=params).status_code == 422
    monkeypatch.setattr(audit_export, "MAX_BYTES", 1)
    failed = client.post(URL, params={"after": first - 1})
    assert failed.json()["error"]["code"] == "AUDIT_EXPORT_SIZE"
    assert "content-disposition" not in failed.headers
    assert sequences(system)[-1] == second


def test_audit_verification_and_append_failure_return_no_projection(client, system, login, monkeypatch):
    login(client)
    first, second, _ = seed(client, system)
    audit = client.app.state.gateway.audit
    with monkeypatch.context() as patch:
        patch.setattr(audit, "verify", lambda _: {"valid": False})
        failure = client.post(URL, params={"after": first})
        assert failure.json()["error"]["code"] == "AUDIT_VERIFICATION_FAILED"
    append = audit.append

    def fail_after_append(*args, **kwargs):
        append(*args, **kwargs)
        raise DomainError("AUDIT_UNAVAILABLE", 503)

    monkeypatch.setattr(audit, "append", fail_after_append)
    failure = client.post(URL, params={"after": first})
    assert failure.status_code == 503
    assert "content-disposition" not in failure.headers
    assert sequences(system)[-1] == second


def test_concurrent_export_is_rejected_before_work(client, login, monkeypatch):
    login(client)
    entered, unblock = Event(), Event()
    export = gateway_api.export_page

    def pause(*args):
        entered.set()
        assert unblock.wait(8)
        return export(*args)

    monkeypatch.setattr(gateway_api, "export_page", pause)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(client.post, URL)
        try:
            assert entered.wait(8)
            busy = client.post(URL)
            assert busy.status_code == 429
            assert busy.json()["error"]["code"] == "AUDIT_EXPORT_BUSY"
        finally:
            unblock.set()
        assert pending.result(timeout=8).status_code == 200
