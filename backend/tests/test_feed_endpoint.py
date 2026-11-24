"""The live feed endpoint: handshake refusals, delivery after commit, session lifecycle, limits and shutdown."""
import asyncio
from dataclasses import replace
from datetime import timedelta
import json
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, update
from sqlalchemy.exc import OperationalError
from starlette.websockets import WebSocket, WebSocketDisconnect

import app.auth as auth_module
import app.feed as feed
from app.api import create_app, running_lifespans
from app.db import now
from app.errors import DomainError
from app.models import SessionRecord, User
from app.visitors import VISITOR_ROUTES

from .feedsupport import (BENIGN, LOCAL, OCTET, PROTECTED, Timeout, app_client, assert_hub_drained, closed_with, connect,
                          events_until, feed_tasks, head, open_sockets, receive, receive_json, sign_in, sign_in_fresh)
from .test_idle import DatabaseCalls


def refused(session):
    with pytest.raises(WebSocketDisconnect) as caught:
        with session:
            pass
    return caught.value.code


def transfer(client, body):
    response = client.post("/api/v1/transfers", content=body, headers={**OCTET, "Idempotency-Key": str(uuid4())})
    assert response.status_code == 201, response.text
    return response.json()


# ---------------------------------------------------------------------------------------------------- handshake
def test_no_cookie_is_refused_before_accept(system):
    with app_client(system[0]) as client:
        assert refused(connect(client)) == feed.SESSION_ENDED


def test_a_wrong_origin_is_refused_before_accept_and_before_any_session_check(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with DatabaseCalls(client.app.state.db.engine) as calls:
            for origin in ("http://attacker.example", "http://127.0.0.1:5173.attacker.example", "null", "http://localhost:5173",
                           "http://127.0.0.1:8000", LOCAL + "/", "HTTP://127.0.0.1:5173"):
                assert refused(connect(client, origin=origin)) == feed.FORBIDDEN, origin
            assert calls.statements == []                       # the Origin check needs no database


def test_a_missing_origin_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        assert refused(connect(client, origin=None)) == feed.FORBIDDEN


def test_a_foreign_host_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        assert refused(connect(client, url="ws://attacker.example/api/v1/feed")) == feed.FORBIDDEN


def test_public_demo_mode_refuses_the_feed(system):
    settings = replace(system[0], mode="public_demo", secure_cookies=True)
    with app_client(settings) as client:
        assert refused(connect(client)) == feed.FORBIDDEN


def test_an_expired_session_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with system[1].transaction() as s:
            s.execute(update(SessionRecord).values(expires_at=now() - timedelta(seconds=1)))
        assert refused(connect(client)) == feed.SESSION_ENDED


def test_a_revoked_session_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with system[1].transaction() as s:
            s.execute(update(SessionRecord).values(revoked_at=now()))
        assert refused(connect(client)) == feed.SESSION_ENDED


def test_a_disabled_account_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with system[1].transaction() as s:
            s.execute(update(User).where(User.username == "analyst").values(enabled=False))
        assert refused(connect(client)) == feed.SESSION_ENDED


def test_an_employee_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "employee")
        assert refused(connect(client)) == feed.FORBIDDEN


def test_a_visitor_is_refused_and_the_route_is_not_on_the_visitor_allowlist(system):
    settings = replace(system[0], visitor_mode_enabled=True)
    with app_client(settings) as client:
        assert client.post("/api/v1/auth/visitor").status_code == 200
        assert refused(connect(client)) == feed.FORBIDDEN
    assert not any(route == feed.PATH for _, route in VISITOR_ROUTES)


def test_a_refusal_writes_no_audit_event(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        before = head(client)
        refused(connect(client, origin="http://attacker.example"))
        employee = TestClient(client.app, base_url=LOCAL)
        employee.headers["origin"] = LOCAL
        sign_in(employee, credentials, "employee")
        refused(connect(employee))
        assert head(client) == before


# ---------------------------------------------------------------------------------------------------- delivery
@pytest.mark.parametrize("role", ["admin", "analyst"])
def test_hello_then_one_message_per_event_in_order(system, credentials, role):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        assert client.post("/api/v1/assets?label=Feed", content=PROTECTED, headers=OCTET).status_code == 201
        if role != "admin":
            sign_in(client, credentials, role)
        start = head(client)
        with connect(client) as socket:
            hello = receive_json(socket)
            assert hello == {"v": 1, "type": "hello", "head": start, "heartbeat": feed.HEARTBEAT_SECONDS,
                             "lifetime": feed.LIFETIME_SECONDS}
            employee = TestClient(client.app, base_url=LOCAL)
            employee.headers["origin"] = LOCAL
            sign_in(employee, credentials, "employee")
            allowed = transfer(employee, BENIGN)
            blocked = transfer(employee, PROTECTED)
            end = head(client)
            events = events_until(socket, end)
        assert [e["seq"] for e in events] == list(range(start + 1, end + 1))
        stored = {page["event"]["sequence"]: page["event"] for page in
                  client.get(f"/api/v1/audit/events?limit=100&after={start}").json()["events"]}
        for message in events:
            assert message["kind"] == stored[message["seq"]]["kind"] and message["ts"] == stored[message["seq"]]["timestamp"]
        kinds = [e["kind"] for e in events]
        assert kinds.count("DECISION_ALLOWED") == 1 and kinds.count("DECISION_BLOCKED") == 1 and "INCIDENT_CREATED" in kinds
        assert {e["resource_id"] for e in events if e["kind"].startswith("DECISION_")} == {allowed["id"], blocked["id"]}


def test_a_failed_append_transaction_publishes_nothing(system, credentials, monkeypatch):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        start = head(client)
        with connect(client) as socket:
            receive_json(socket)
            gateway = client.app.state.gateway

            def failing():
                with gateway.db.transaction() as s:
                    gateway.audit.append(s, "AUDIT_VERIFIED", None, revision=1)
                    raise RuntimeError("roll back")
            with pytest.raises(RuntimeError):
                failing()
            with gateway.db.transaction() as s:
                gateway.audit.append(s, "CHECKPOINT_CREATED", None)
            message = receive_json(socket)
            # The rolled-back event took no sequence number and sent no message; the next committed one is start + 1.
            assert message["type"] == "event" and message["kind"] == "CHECKPOINT_CREATED" and message["seq"] == start + 1


def test_a_gap_from_an_event_the_hub_never_saw_is_filled_by_the_rest_resync(system, credentials):
    """An event written by another process (app.cli, app.bootstrap) reaches no feed. The next message shows the gap by
    its sequence number, and GET /api/v1/audit/events?after=<last contiguous> returns exactly what is missing."""
    from app.audit import AuditService, KeyRing
    from app.transparency import SigningKeys
    settings = system[0]
    with app_client(settings) as client:
        sign_in(client, credentials, "admin")
        start = head(client)
        with connect(client) as socket:
            assert receive_json(socket)["head"] == start
            elsewhere = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root,
                                     SigningKeys.load(settings.transparency_key_file))      # no hub: another process
            with system[1].transaction() as s:
                elsewhere.append(s, "AUDIT_VERIFIED", None, revision=1)
            gateway = client.app.state.gateway
            with gateway.db.transaction() as s:
                gateway.audit.append(s, "CHECKPOINT_CREATED", None)
            message = receive_json(socket)
            assert message["seq"] == start + 2                 # start + 1 never arrives: a gap
            missing = client.get(f"/api/v1/audit/events?limit=100&after={start}").json()["events"]
            assert [(e["event"]["sequence"], e["event"]["kind"]) for e in missing] == \
                [(start + 1, "AUDIT_VERIFIED"), (start + 2, "CHECKPOINT_CREATED")]


def test_a_policy_change_and_canary_create_and_revoke_are_published(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        start = head(client)
        with connect(client) as socket:
            receive_json(socket)
            canary = client.post("/api/v1/canaries", json={"label": "feed-canary"})
            assert canary.status_code == 201
            token = canary.json()["token"]
            assert client.post(f"/api/v1/canaries/{canary.json()['id']}/revoke").status_code == 200
            active = client.get("/api/v1/policies/active").json()
            changed = client.post("/api/v1/policies", json={"threshold": active["threshold"], "block_enabled": True,
                                                            "expected_version": active["id"]})
            assert changed.status_code == 201, changed.text
            events = events_until(socket, head(client))
        kinds = [e["kind"] for e in events]
        assert kinds == ["CANARY_CREATED", "CANARY_REVOKED", "POLICY_CHANGED"]
        assert all(token not in json.dumps(e) and "feed-canary" not in json.dumps(e) for e in events)
        assert events[2]["policy_id"] == changed.json()["id"] == events[2]["resource_id"]
        assert [e["seq"] for e in events] == [start + 1, start + 2, start + 3]


def test_a_canary_hit_is_a_blocked_decision_with_its_reason(system, credentials):
    from .test_profiles import use_rule_set
    use_rule_set(system, "rs-policy-v3")                       # canary tokens are evaluated from rule set v3 on
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        token = client.post("/api/v1/canaries", json={"label": "feed-hit"}).json()["token"]
        with connect(client) as socket:
            receive_json(socket)
            blocked = transfer(client, b"quarterly notes " + token.encode() + b" end\n")
            events = events_until(socket, head(client))
        decision = [e for e in events if e["kind"] == "DECISION_BLOCKED"]
        assert len(decision) == 1 and decision[0]["reason"] == "CANARY_TOKEN_MATCHED" and decision[0]["resource_id"] == blocked["id"]
        assert all(token not in json.dumps(e) for e in events)


def test_a_release_is_published(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        employee = TestClient(client.app, base_url=LOCAL)
        employee.headers["origin"] = LOCAL
        sign_in(employee, credentials, "employee")
        allowed = transfer(employee, BENIGN)
        with connect(client) as socket:
            receive_json(socket)
            released = employee.post(f"/api/v1/transfers/{allowed['id']}/release")
            assert released.status_code == 200 and released.content == BENIGN
            events = events_until(socket, head(client))
        assert [e["kind"] for e in events] == ["RELEASE_ATTEMPT", "RELEASE_STARTED", "STREAM_FINISHED"]
        assert BENIGN.decode() not in json.dumps(events)


def test_visitor_events_are_labelled_for_analysts(system, credentials):
    settings = replace(system[0], visitor_mode_enabled=True)
    with app_client(settings) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            visitor = TestClient(client.app, base_url=LOCAL)
            visitor.headers["origin"] = LOCAL
            entered = visitor.post("/api/v1/auth/visitor")
            assert entered.status_code == 200
            visitor.headers["x-csrf-token"] = entered.json()["csrf_token"]
            assert visitor.post("/api/v1/transfers/fixtures", json={"fixture": "benign"},
                                headers={"Idempotency-Key": str(uuid4())}).status_code == 201
            events = events_until(socket, head(client))
        assert events and {e["actor_kind"] for e in events} == {"VISITOR"}
        assert events[0]["kind"] == "VISITOR_ENTERED"


# ---------------------------------------------------------------------------------------------------- lifecycle
def test_sign_out_closes_that_sessions_socket_only(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        other = TestClient(client.app, base_url=LOCAL)
        other.headers["origin"] = LOCAL
        sign_in(other, credentials, "admin")
        with connect(client) as mine, connect(other) as theirs:
            receive_json(mine), receive_json(theirs)
            assert client.post("/api/v1/auth/logout").status_code == 204
            code, seen = closed_with(mine)
            assert code == feed.SESSION_ENDED and seen == []
            with pytest.raises(Timeout):
                receive(theirs, timeout=0.3)
            assert len(client.app.state.feed.connections) == 1


def test_signing_in_again_closes_the_replaced_sessions_socket(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            sign_in(client, credentials, "analyst")               # the old cookie is sent and revoked
            assert closed_with(socket)[0] == feed.SESSION_ENDED


@pytest.mark.parametrize("operation", ["logout", "replace"])
def test_pending_admission_is_invalidated_by_committed_revocation(system, credentials, monkeypatch, operation):
    original_accept = WebSocket.accept
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        hub = client.app.state.feed
        release = None

        async def accepted(socket, *args, **kwargs):
            nonlocal release
            assert len(hub.pending) == 1
            release = anyio.Event()
            await original_accept(socket, *args, **kwargs)
            with anyio.fail_after(5):
                await release.wait()

        monkeypatch.setattr(WebSocket, "accept", accepted)
        with connect(client) as socket:
            try:
                if operation == "logout":
                    assert client.post("/api/v1/auth/logout").status_code == 204
                else:
                    sign_in(client, credentials, "analyst")
            finally:
                client.portal.call(release.set)
            assert closed_with(socket) == (feed.SESSION_ENDED, [])
        assert not hub.pending and not hub.revocations
        assert_hub_drained(client, [])
        if operation == "replace":
            monkeypatch.setattr(WebSocket, "accept", original_accept)
            with connect(client) as replacement:
                assert receive_json(replacement)["type"] == "hello"


def test_committed_cutoff_protects_registered_socket_while_close_is_pending(system, credentials, monkeypatch):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        hub = client.app.state.feed
        scheduled = []
        monkeypatch.setattr(hub, "_schedule_close", lambda callback, arg: scheduled.append((callback, arg)))
        independent = TestClient(client.app, base_url=LOCAL)
        independent.headers["origin"] = LOCAL
        sign_in(independent, credentials, "analyst")
        with connect(client) as socket, connect(independent) as other:
            assert receive_json(socket)["type"] == receive_json(other)["type"] == "hello"
            connections = list(hub.connections)
            assert client.post("/api/v1/auth/logout").status_code == 204
            assert len(scheduled) == 1
            muted, = [connection for connection in connections if connection.revoked]
            live, = [connection for connection in connections if connection is not muted]
            assert not hub.permit_send(muted) and hub.permit_send(live)
            payload = {"v": 1, "type": "event", "seq": 1, "kind": "AUDIT_VERIFIED",
                       "ts": "test", "actor_kind": "SYSTEM", "resource_id": None}
            client.portal.call(hub._deliver, [payload])
            assert receive_json(other) == payload
            assert muted.queue.empty()
            callback, arg = scheduled.pop()
            client.portal.call(callback, arg)
            assert closed_with(socket) == (feed.SESSION_ENDED, [])
        assert_hub_drained(client, connections)
        assert not hub.pending and not hub.revocations


def test_replacement_rollback_closes_muted_feed_but_preserves_session(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        hub = client.app.state.feed
        engine = client.app.state.db.engine

        def fail_insert(connection, cursor, statement, parameters, context, executemany):
            if statement.startswith("INSERT INTO sessions "):
                raise OperationalError("synthetic", {}, Exception("synthetic"))

        with connect(client) as socket:
            assert receive_json(socket)["type"] == "hello"
            event.listen(engine, "before_cursor_execute", fail_insert)
            try:
                response = client.post("/api/v1/auth/login", json={"username": "analyst", "password": credentials[0]})
            finally:
                event.remove(engine, "before_cursor_execute", fail_insert)
            assert response.status_code == 503
            assert closed_with(socket) == (feed.RECONNECT, [])
        assert not hub.pending and not hub.revocations and hub.revocation_count == 0
        with connect(client) as resumed:
            assert receive_json(resumed)["type"] == "hello"


def make_admission(hub):
    principal = auth_module.Principal(uuid4(), "analyst", "ANALYST", uuid4())
    connection = feed.Connection(None, principal, "test-peer", None, 0)
    ticket = hub.begin_admission("synthetic-digest")
    assert ticket is not None
    return ticket, connection


def test_guard_limits_and_overlapping_revocation_cleanup(monkeypatch):
    monkeypatch.setattr(feed, "PENDING_CAP", 1)
    monkeypatch.setattr(feed, "REVOCATION_CAP", 2)
    hub = feed.FeedHub()
    ticket, connection = make_admission(hub)
    assert hub.begin_admission("independent") is None
    with hub.revoking(ticket.session_digest, connection.principal.session_id):
        with pytest.raises(RuntimeError):
            with hub.revoking(ticket.session_digest, connection.principal.session_id):
                with pytest.raises(DomainError) as saturated:
                    with hub.revoking("independent", uuid4()):
                        pytest.fail("admitted beyond the revocation limit")
                assert saturated.value.status == 503
                raise RuntimeError("synthetic rollback")
        assert hub.revocation_count == 1
        assert hub.begin_admission(ticket.session_digest) is None
        assert hub.admit(ticket, connection, 0) == feed.TRY_LATER
    assert hub.admit(ticket, connection, 0) == feed.SESSION_ENDED
    hub.release_admission(ticket)
    assert not hub.pending and not hub.revocations and hub.revocation_count == 0
    fresh = hub.begin_admission("independent")
    assert fresh is not None
    hub.release_admission(fresh)


def test_cutoff_allows_only_a_previously_authorized_inflight_send():
    async def scenario():
        hub = feed.FeedHub()
        hub.attach(asyncio.get_running_loop(), 0)
        ticket, connection = make_admission(hub)
        started, finish = asyncio.Event(), asyncio.Event()
        frames = []

        async def send_text(text):
            frames.append(text)
            started.set()
            await finish.wait()

        connection.websocket = SimpleNamespace(send_text=send_text)
        assert hub.admit(ticket, connection, 0) is None
        hub.offer(connection, "authorized")
        hub.offer(connection, "still queued")
        with anyio.fail_after(5):
            async with anyio.create_task_group() as group:
                group.start_soon(feed._send, hub, connection)
                await started.wait()
                with hub.revoking(ticket.session_digest, connection.principal.session_id):
                    hub.offer(connection, "forbidden")
                    assert connection.queue.qsize() == 1
                    assert not hub.permit_send(connection)
                finish.set()
        assert frames == ["authorized"]
        hub.unregister(connection)
        assert connection.queue.empty() and not hub.connections

    asyncio.run(scenario())


@pytest.mark.parametrize("error", [asyncio.CancelledError, WebSocketDisconnect])
def test_admission_ticket_is_released_when_accept_is_interrupted(system, credentials, monkeypatch, error):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        app = client.app
        hub = app.state.feed
        endpoint = next(route.endpoint for route in app.routes if route.path == feed.PATH and
                        not hasattr(route, "methods"))

        async def accept():
            assert len(hub.pending) == 1
            raise error()

        async def interrupted():
            socket = SimpleNamespace(client=None, cookies=client.cookies, accept=accept)
            with pytest.raises(error):
                await endpoint(socket)

        client.portal.call(interrupted)
        assert not hub.pending and not hub.revocations and not hub.connections


def test_session_expiry_closes_the_socket_without_a_database_call(system, credentials, monkeypatch):
    settings = replace(system[0], session_seconds=60)
    with app_client(settings) as client:
        sign_in(client, credentials, "analyst")
        with system[1].transaction() as s:
            s.execute(update(SessionRecord).values(expires_at=now() + timedelta(seconds=0.5)))
        with connect(client) as socket:
            receive_json(socket)
            with DatabaseCalls(client.app.state.db.engine) as calls:
                assert closed_with(socket, timeout=5)[0] == feed.SESSION_ENDED
                assert calls.statements == [] and calls.checkouts == 0


def test_the_lifetime_limit_asks_the_client_to_reconnect(system, credentials, monkeypatch):
    monkeypatch.setattr(feed, "LIFETIME_SECONDS", 0.3)
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            assert closed_with(socket)[0] == feed.RECONNECT


def test_a_role_change_takes_effect_at_the_next_handshake(system, credentials, monkeypatch):
    # Role changes happen in another process (app.cli, app.bootstrap), so they cannot notify this one. The bound is
    # the connection lifetime: the reconnect re-reads the account and is refused.
    monkeypatch.setattr(feed, "LIFETIME_SECONDS", 0.3)
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            with system[1].transaction() as s:
                s.execute(update(User).where(User.username == "analyst").values(role="EMPLOYEE"))
            assert closed_with(socket)[0] == feed.RECONNECT
        assert refused(connect(client)) == feed.FORBIDDEN


def test_shutdown_closes_every_socket_with_going_away_before_the_lifespan_ends(system, credentials):
    app = create_app(system[0])
    hub, calls = app.state.feed, []
    original = hub.shutdown

    async def shutdown():
        calls.append(running_lifespans())                         # the lifespan is still counted as running here
        await original()
    hub.shutdown = shutdown
    with app_client(system[0], app) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as first, connect(client) as second:
            receive_json(first), receive_json(second)
            # The shutdown the lifespan runs, called while the test client can still read the sockets.
            first.portal.call(hub.shutdown)
            assert closed_with(first)[0] == feed.GOING_AWAY and closed_with(second)[0] == feed.GOING_AWAY
            assert hub.connections == set() and feed.live_connections() == 0 and not hub.open
    # The lifespan's own call: before its counter went down (the second call finds nothing left to close).
    assert calls == [1, 1] and running_lifespans() == 0


def test_a_connection_after_shutdown_began_is_refused(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        loop = client.app.state.feed.loop
        client.app.state.feed.loop = None
        try:
            assert refused(connect(client)) == feed.GOING_AWAY
        finally:
            client.app.state.feed.loop = loop


# ---------------------------------------------------------------------------------------------------- limits
def test_a_slow_consumer_is_closed_with_resync(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        hub = client.app.state.feed
        with connect(client) as socket:
            receive_json(socket)
            connection = next(iter(hub.connections))

            async def flood():
                # The socket is not read while the queue fills: delivery to it cannot keep up.
                connection.websocket.send_text = lambda text: _never()
                for sequence in range(1, feed.QUEUE_SIZE + 3):
                    hub._deliver([{"v": 1, "type": "event", "seq": 10_000 + sequence, "kind": "AUDIT_VERIFIED",
                                   "ts": "x", "actor_kind": "SYSTEM", "resource_id": None}])
            socket.portal.call(flood)
            code, _ = closed_with(socket)
            assert code == feed.RESYNC


async def _never():
    import asyncio
    await asyncio.Event().wait()


def test_caps_refuse_with_try_later(system, credentials, monkeypatch):
    monkeypatch.setattr(feed, "PER_USER_CAP", 2)
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as first, connect(client) as second:
            receive_json(first), receive_json(second)
            with connect(client) as third:
                assert closed_with(third)[0] == feed.TRY_LATER
        monkeypatch.setattr(feed, "PER_USER_CAP", 4)
        monkeypatch.setattr(feed, "PER_IP_CAP", 1)
        with connect(client) as first:
            receive_json(first)
            with connect(client) as second:
                assert closed_with(second)[0] == feed.TRY_LATER
        monkeypatch.setattr(feed, "PER_IP_CAP", 8)
        monkeypatch.setattr(feed, "GLOBAL_CAP", 1)
        with connect(client) as first:
            receive_json(first)
            with connect(client) as second:
                assert closed_with(second)[0] == feed.TRY_LATER


def test_an_oversized_inbound_message_closes(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            socket.send_text(json.dumps({"type": "ping", "pad": "x" * feed.INBOUND_MAX_BYTES}))
            assert closed_with(socket)[0] == feed.TOO_BIG


def test_an_unexpected_inbound_message_closes(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            socket.send_text('{"type":"subscribe","all":true}')
            assert closed_with(socket)[0] == feed.POLICY


def test_an_inbound_flood_closes(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            for _ in range(feed.INBOUND_PER_WINDOW + 1):
                socket.send_text('{"type":"ping"}')
            assert closed_with(socket)[0] == feed.RATE_LIMITED


def test_pings_within_the_rate_keep_the_connection(system, credentials):
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        with connect(client) as socket:
            receive_json(socket)
            for _ in range(feed.INBOUND_PER_WINDOW):
                socket.send_text('{"type":"ping"}')
            with pytest.raises(Timeout):
                receive(socket, timeout=0.3)


def test_an_idle_client_is_closed_and_heartbeats_carry_the_head(system, credentials, monkeypatch):
    monkeypatch.setattr(feed, "HEARTBEAT_SECONDS", 0.1)
    monkeypatch.setattr(feed, "IDLE_SECONDS", 0.5)
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        start = head(client)
        with connect(client) as socket:
            receive_json(socket)
            assert receive_json(socket) == {"v": 1, "type": "heartbeat", "head": start}
            code, seen = closed_with(socket)
            assert code == feed.RECONNECT and all(m["type"] == "heartbeat" for m in seen)


def test_connection_attempts_are_rate_limited_before_the_session_check(system, credentials, monkeypatch):
    monkeypatch.setattr(feed, "ATTEMPTS_PER_IP_MINUTE", 3)
    with app_client(system[0]) as client:
        sign_in(client, credentials, "analyst")
        codes = []
        for _ in range(3):
            with connect(client) as socket:
                codes.append(receive_json(socket)["type"])
        with DatabaseCalls(client.app.state.db.engine) as calls:
            assert refused(connect(client)) == feed.RATE_LIMITED
            assert calls.statements == []
        assert codes == ["hello"] * 3


# ---------------------------------------------------------------------------------------------------- P0
def test_idle_connected_clients_make_no_database_call(system, credentials, monkeypatch):
    """N connected, idle feed clients over a compressed idle window: heartbeats and maintenance, no database call."""
    import app.api as api_module
    from .test_idle import count_ticks, wait_for
    monkeypatch.setattr(api_module, "MAINTENANCE_SECONDS", 0.002)
    monkeypatch.setattr(feed, "HEARTBEAT_SECONDS", 0.05)
    clients = 8                                       # two accounts at the per-account cap of 4
    app = create_app(system[0])
    ticks = count_ticks(app.state.gateway, monkeypatch)
    with app_client(system[0], app) as client:
        tokens = [sign_in_fresh(client, credentials, "analyst"), sign_in_fresh(client, credentials, "admin")]
        assert clients == 2 * feed.PER_USER_CAP
        with open_sockets(client, [tokens[0]] * feed.PER_USER_CAP + [tokens[1]] * feed.PER_USER_CAP) as sockets:
            connections = list(app.state.feed.connections)
            assert len(connections) == clients
            assert len(feed_tasks(client)) == 2 * clients            # the drain check below can see these tasks
            with DatabaseCalls(app.state.db.engine) as calls:
                assert wait_for(lambda: len(ticks) >= 60), "the maintenance loop stopped"
                for socket in sockets:
                    socket.send_text('{"type":"ping"}')
                    beats = [receive_json(socket) for _ in range(3)]
                    assert {b["type"] for b in beats} == {"heartbeat"}
                assert calls.statements == [] and calls.checkouts == 0
            assert len(app.state.feed.connections) == clients
        assert_hub_drained(client, connections)
