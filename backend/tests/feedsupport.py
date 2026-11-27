"""Shared helpers for the live feed tests. Every receive has a timeout, so a test can fail but never hang."""
from contextlib import contextmanager
import json

import anyio
from fastapi.testclient import TestClient

from app.api import create_app

LOCAL = "http://127.0.0.1:5173"
WS_URL = "ws://127.0.0.1:5173/api/v1/feed"
OCTET = {"Content-Type": "application/octet-stream"}
BENIGN = b"Public synthetic feed bytes.\n" * 40
PROTECTED = b"SYNTHETIC-PROTECTED-" * 128


class Timeout(Exception):
    pass


def receive(session, timeout=5.0):
    """The next ASGI message the server sent on this socket, or Timeout."""
    async def get():
        with anyio.fail_after(timeout):
            return await session._send_rx.receive()
    try:
        return session.portal.call(get)
    except TimeoutError:
        raise Timeout() from None


def receive_json(session, timeout=5.0):
    message = receive(session, timeout)
    assert message["type"] == "websocket.send", message
    return json.loads(message["text"])


def closed_with(session, timeout=5.0):
    """Read until the server closes; returns (code, data messages seen before the close)."""
    seen = []
    while True:
        message = receive(session, timeout)
        if message["type"] == "websocket.close":
            return message.get("code"), seen
        seen.append(json.loads(message["text"]))


def events_until(session, sequence, timeout=5.0):
    """Event messages up to and including ``sequence`` (heartbeats are skipped)."""
    found = []
    while not found or found[-1]["seq"] < sequence:
        message = receive_json(session, timeout)
        if message["type"] == "event":
            found.append(message)
    return found


@contextmanager
def app_client(settings, app=None):
    app = app or create_app(settings)
    with TestClient(app, base_url=LOCAL, raise_server_exceptions=False) as client:
        client.headers["origin"] = settings.origin
        yield client


def sign_in(client, credentials, name):
    result = client.post("/api/v1/auth/login", json={"username": name, "password": credentials[0]})
    assert result.status_code == 200, result.text
    client.headers["x-csrf-token"] = result.json()["csrf_token"]
    return result


def connect(client, origin=LOCAL, headers=None, url=WS_URL):
    """A not yet entered WebSocket session. origin=None sends no Origin header at all."""
    saved = client.headers.pop("origin", None)
    try:
        extra = {} if origin is None else {"origin": origin}
        extra.update(headers or {})
        return client.websocket_connect(url, headers=extra)       # the scope is built here, so the header is gone
    finally:
        if saved is not None:
            client.headers["origin"] = saved


def session_token(client):
    """The session cookie the client holds now."""
    return client.cookies.get("rs_session")


def sign_in_fresh(client, credentials, name):
    """Sign in without sending the current cookie (which a sign-in would revoke); returns the new session token."""
    client.cookies.clear()
    sign_in(client, credentials, name)
    return session_token(client)


@contextmanager
def open_sockets(client, tokens, origin=LOCAL):
    """Open one feed socket per session token, each read up to its hello. Every socket entered is exited on the way
    out, also when an assertion fails half way: an entered session that is never exited would block the test client's
    exit forever (its task waits for the exit)."""
    from contextlib import ExitStack
    saved = session_token(client)
    with ExitStack() as stack:
        sockets = []
        for token in tokens:
            client.cookies.clear()
            client.cookies.set("rs_session", token, domain="127.0.0.1", path="/api/v1")
            session = connect(client, origin=origin)
            sockets.append(stack.enter_context(session))
            hello = receive_json(sockets[-1])
            assert hello["type"] == "hello", hello
        client.cookies.clear()
        if saved:
            client.cookies.set("rs_session", saved, domain="127.0.0.1", path="/api/v1")
        yield sockets


def feed_tasks(client):
    """Feed coroutines still scheduled on the application's event loop."""
    import asyncio

    async def scan():
        # anyio names each task after its function (app.feed._receive, app.feed._send).
        return [t for t in asyncio.all_tasks() if t.get_name() in {"app.feed._receive", "app.feed._send"} and not t.done()]
    return client.portal.call(scan)


def assert_hub_drained(client, connections, timeout=5.0):
    """No registered connection, nothing queued for any connection seen, and no feed task left on the loop."""
    import time
    hub = client.app.state.feed
    deadline = time.monotonic() + timeout
    while (hub.connections or feed_tasks(client)) and time.monotonic() < deadline:
        time.sleep(0.01)
    assert hub.connections == set(), len(hub.connections)
    assert all(c.queue.qsize() == 0 for c in connections), [c.queue.qsize() for c in connections]
    assert feed_tasks(client) == []


def head(client):
    """The sequence number of the newest stored audit event."""
    events, after = [], 0
    while True:
        page = client.get(f"/api/v1/audit/events?limit=100&after={after}").json()["events"]
        if not page:
            return after
        after = page[-1]["event"]["sequence"]
