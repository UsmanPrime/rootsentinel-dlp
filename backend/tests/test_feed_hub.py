"""The live feed hub and serializer without a network: allowlists, publish after commit, savepoints, faults, cancellation."""
import asyncio
import json
from uuid import uuid4

import pytest

import app.feed as feed
from app.api import create_app
from app.audit import DETAILS, KINDS, EventPayload
from app.auth import Principal
from app.gateway_models import AuditEvent

from .feedsupport import BENIGN, OCTET, PROTECTED, app_client, sign_in

# Detail values no feed message may carry, with distinctive values so a leak cannot hide.
SECRET_DETAILS = {"digest": "d1" * 32, "size": 987654, "label": "secret-label", "scan_id": str(uuid4()),
                  "incident_id": str(uuid4()), "registry_revision": 424242, "note_digest": "a7" * 32,
                  "resolution_digest": "b8" * 32, "expires": "2026-11-16T09:00:00.000000Z", "revision": 777}
FORBIDDEN_KEYS = {"mac", "actor_id", "details", "key_id", "previous_mac", "stream_id", "schema_version", "canonical",
                  "token", "csrf", "csrf_token", "session", "session_id", "ip", "client", "content", "trace", "traceback"}


def payload(kind, sequence=1, actor_id=None, **details):
    return EventPayload(schema_version=1, id=str(uuid4()), stream_id=str(uuid4()), sequence=sequence,
                        timestamp="2026-11-16T08:00:00.000000Z", kind=kind, actor_id=actor_id, resource_id=str(uuid4()),
                        key_id="test", previous_mac="0" * 64, details=details)


# ---------------------------------------------------------------------------------------------------- serializer
def test_every_audit_kind_has_an_allowlist_and_nothing_more():
    assert set(feed.FIELDS) == KINDS
    assert all(set(fields) <= {"state", "reason", "policy_id"} for fields in feed.FIELDS.values())


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_the_message_has_exactly_the_allowed_keys(kind):
    allowed = {"state": "BLOCKED", "reason": "SOME_REASON", "policy_id": str(uuid4())}
    # The allowed fields plus as many forbidden ones as the payload accepts (at most 10 details).
    details = {**allowed, **dict(list(SECRET_DETAILS.items())[:10 - len(allowed)])}
    assert set(details) <= DETAILS
    event = payload(kind, actor_id=str(uuid4()), **details)
    message = feed.serialize(event, "ACCOUNT")
    assert set(message) == set(feed.COMMON) | set(feed.FIELDS[kind])
    assert message["seq"] == event.sequence and message["resource_id"] == event.resource_id and message["v"] == 1


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_no_forbidden_field_or_value_reaches_a_message(kind):
    actor = str(uuid4())
    event = payload(kind, actor_id=actor, **dict(list(SECRET_DETAILS.items())[:10]))
    # Keep allowed public data disjoint from the forbidden-value sentinels.
    event = event.model_copy(update={"resource_id": "00000000-0000-4000-8000-000000000001"})
    text = feed.encode(feed.serialize(event, "ACCOUNT"))
    keys = set(json.loads(text))
    assert not keys & FORBIDDEN_KEYS
    for value in [actor, event.stream_id, event.id, *map(str, SECRET_DETAILS.values())]:
        assert value not in text, (kind, value)


def test_optional_fields_are_left_out_when_the_event_has_none():
    message = feed.serialize(payload("DECISION_ALLOWED", state="ALLOWED"), "SYSTEM")
    assert "reason" not in message and message["state"] == "ALLOWED"


# ---------------------------------------------------------------------------------------------------- publish
class Recorder:
    """Stands in for the hub's publish: records what a commit hands over."""
    def __init__(self, hub):
        self.batches = []
        hub.publish = lambda messages: self.batches.append([m["seq"] for m in messages])


@pytest.fixture
def audited(system):
    app = create_app(system[0])
    return app.state.db, app.state.gateway.audit, Recorder(app.state.feed)


def stored_head(db):
    with db.transaction() as s:
        return s.query(AuditEvent).count()


def test_a_commit_publishes_its_events_once_and_in_order(audited):
    db, audit, recorder = audited
    with db.transaction() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
        audit.append(s, "CHECKPOINT_CREATED", None)
    assert recorder.batches == [[1, 2]]


def test_a_rollback_publishes_nothing(audited):
    db, audit, recorder = audited
    with pytest.raises(RuntimeError):
        with db.transaction() as s:
            audit.append(s, "AUDIT_VERIFIED", None, revision=1)
            raise RuntimeError("roll back")
    assert recorder.batches == [] and stored_head(db) == 0


def test_a_rolled_back_savepoint_publishes_nothing_of_its_own_and_keeps_the_outer_events(audited):
    # The application uses no savepoints today; the feed must still be right if one is added. (No event is appended
    # after the savepoint rollback here: the audit service's in-memory tree is not savepoint aware, which is outside
    # this chunk; see docs/threat-model.md, live feed, residual risks.)
    db, audit, recorder = audited
    with db.transaction() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
        savepoint = s.begin_nested()
        audit.append(s, "AUDIT_VERIFIED", None, revision=2)
        inner = s.begin_nested()                               # nested inside the first savepoint
        audit.append(s, "AUDIT_VERIFIED", None, revision=3)
        inner.commit()                                         # a release publishes nothing
        assert recorder.batches == []
        savepoint.rollback()                                   # takes the inner, released savepoint with it
        assert recorder.batches == []
    assert recorder.batches == [[1]] and stored_head(db) == 1


def test_a_released_savepoint_is_published_only_with_the_outer_commit(audited):
    # The outer transaction writes first: with pysqlite a savepoint opened before any write would itself be the
    # database transaction, and releasing it would commit.
    db, audit, recorder = audited
    with db.transaction() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
        savepoint = s.begin_nested()
        audit.append(s, "AUDIT_VERIFIED", None, revision=2)
        savepoint.commit()
        assert recorder.batches == []
    assert recorder.batches == [[1, 2]] and stored_head(db) == 2


def test_a_released_savepoint_under_an_outer_rollback_publishes_nothing(audited):
    # Ends with the rollback: the audit service's transparency log counts a savepoint release as a commit and would
    # refuse the next append (fails closed; the application uses no savepoints; outside this chunk).
    db, audit, recorder = audited
    with pytest.raises(RuntimeError):
        with db.transaction() as s:
            audit.append(s, "AUDIT_VERIFIED", None, revision=1)
            savepoint = s.begin_nested()
            audit.append(s, "AUDIT_VERIFIED", None, revision=2)
            savepoint.commit()
            assert recorder.batches == []
            raise RuntimeError("outer roll back")
    assert recorder.batches == [] and stored_head(db) == 0


def test_the_staging_area_is_cleared_after_commit_and_rollback(audited):
    db, audit, _ = audited
    with db.sessions.begin() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
        session = s
    assert feed.STAGED not in session.info
    with pytest.raises(RuntimeError):
        with db.sessions.begin() as s:
            audit.append(s, "AUDIT_VERIFIED", None, revision=1)
            session = s
            raise RuntimeError()
    assert feed.STAGED not in session.info


# ---------------------------------------------------------------------------------------------------- faults (R7)
def test_a_staging_fault_never_fails_the_append(system, monkeypatch):
    app = create_app(system[0])
    db, audit, hub = app.state.db, app.state.gateway.audit, app.state.feed
    monkeypatch.setattr(feed, "serialize", lambda *a: (_ for _ in ()).throw(RuntimeError("serializer broke")))
    with db.transaction() as s:
        row = audit.append(s, "AUDIT_VERIFIED", None, revision=1)
    assert row.sequence == 1 and stored_head(db) == 1 and hub.stage_failures.count == 1


def test_publishing_after_the_loop_closed_is_harmless(system):
    app = create_app(system[0])
    db, audit, hub = app.state.db, app.state.gateway.audit, app.state.feed
    loop = asyncio.new_event_loop()
    hub.attach(loop, 0)
    loop.close()
    with db.transaction() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
    hub.end_session("any")
    assert stored_head(db) == 1 and hub.publish_failures.count == 1


def test_a_publisher_that_raises_never_fails_the_committed_transaction(system):
    app = create_app(system[0])
    db, audit, hub = app.state.db, app.state.gateway.audit, app.state.feed
    hub.publish = lambda messages: (_ for _ in ()).throw(RuntimeError("publisher broke"))
    with db.transaction() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
    assert stored_head(db) == 1 and hub.publish_failures.count == 1


def test_a_hand_off_that_raises_never_fails_the_commit(system):
    app = create_app(system[0])
    db, audit, hub = app.state.db, app.state.gateway.audit, app.state.feed

    class Broken:
        def is_closed(self):
            return False

        def call_soon_threadsafe(self, *args):
            raise RuntimeError("event loop broke")
    hub.loop = Broken()
    with db.transaction() as s:
        audit.append(s, "AUDIT_VERIFIED", None, revision=1)
    assert stored_head(db) == 1 and hub.publish_failures.count == 1
    hub.loop = None


def workload(client):
    """Three transfers; their decisions and the audit events they wrote (kinds, sequence offsets, decision details)."""
    first = client.get("/api/v1/audit/events?limit=100").json()["events"]
    start = first[-1]["event"]["sequence"] if first else 0
    states = []
    for body in (BENIGN, PROTECTED, BENIGN):
        response = client.post("/api/v1/transfers", content=body, headers={**OCTET, "Idempotency-Key": str(uuid4())})
        states.append((response.status_code, response.json()["state"], response.json()["reason"]))
    events = client.get(f"/api/v1/audit/events?limit=100&after={start}").json()["events"]
    trail = [(e["event"]["sequence"] - start, e["event"]["kind"],
              {k: v for k, v in e["event"]["details"].items() if k in {"state", "reason", "size"}}) for e in events]
    return states, trail


@pytest.mark.parametrize("fault", ["publish raises", "delivery raises", "queues full"])
def test_feed_faults_change_no_decision_and_no_audit_row(system, credentials, fault, monkeypatch):
    from .feedsupport import connect, receive_json
    with app_client(system[0]) as client:
        sign_in(client, credentials, "admin")
        assert client.post("/api/v1/assets?label=Fault", content=PROTECTED, headers=OCTET).status_code == 201
        with connect(client) as socket:                        # a live client, so delivery really runs
            receive_json(socket)
            baseline = workload(client)
            hub = client.app.state.feed
            if fault == "publish raises":
                monkeypatch.setattr(hub, "publish", lambda messages: (_ for _ in ()).throw(RuntimeError("publisher broke")))
            elif fault == "delivery raises":
                monkeypatch.setattr(hub, "_deliver", lambda messages: (_ for _ in ()).throw(RuntimeError("delivery broke")))
            else:
                connection = next(iter(hub.connections))
                monkeypatch.setattr(connection, "offer", lambda text: connection.end(feed.RESYNC))   # every queue is full
            faulty = workload(client)
        assert faulty == baseline
        assert [s[1] for s in baseline[0]] == ["ALLOWED", "BLOCKED", "ALLOWED"]
        assert client.post("/api/v1/audit/verify").json()["valid"] is True


# ---------------------------------------------------------------------------------------------------- cancellation
class FakeSocket:
    """A WebSocket whose receive never returns; close can be made to block."""
    def __init__(self, close_blocks=False):
        self.sent, self.closed, self.close_blocks = [], [], close_blocks
        self.hello = asyncio.Event()

    async def send_text(self, text):
        self.sent.append(text)
        self.hello.set()

    async def receive(self):
        await asyncio.Event().wait()

    async def close(self, code):
        self.closed.append(code)
        if self.close_blocks:
            await asyncio.Event().wait()


def run_connection(close_blocks, step):
    """Start serve() for one fake connection, apply ``step``, cancel the task, and report what is left."""
    async def main():
        hub = feed.FeedHub()
        loop = asyncio.get_running_loop()
        hub.attach(loop, 0)
        principal = Principal(str(uuid4()), "analyst", "ANALYST", str(uuid4()))
        socket = FakeSocket(close_blocks)
        connection = feed.Connection(socket, principal, "198.51.100.1", None, loop.time())
        task = asyncio.create_task(feed.serve(hub, connection))
        await socket.hello.wait()
        assert connection in hub.connections
        await step(hub, connection, socket)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        hub._deliver([{"v": 1, "type": "event", "seq": 5, "kind": "AUDIT_VERIFIED", "ts": "x", "actor_kind": "SYSTEM",
                       "resource_id": None}])
        return hub, connection, socket, principal
    return asyncio.run(main())


@pytest.mark.parametrize("phase", ["while serving", "while closing"])
def test_a_cancelled_connection_still_unregisters_frees_the_caps_and_gets_no_events(phase, monkeypatch):
    monkeypatch.setattr(feed, "PER_USER_CAP", 1)
    monkeypatch.setattr(feed, "PER_IP_CAP", 1)
    monkeypatch.setattr(feed, "GLOBAL_CAP", 1)

    async def serving(hub, connection, socket):
        await asyncio.sleep(0)

    async def closing(hub, connection, socket):
        connection.end(feed.RECONNECT)           # serve() leaves its loop and blocks in close(); then it is cancelled
        for _ in range(100):
            if socket.closed:
                break
            await asyncio.sleep(0.001)
        assert socket.closed == [feed.RECONNECT]

    hub, connection, socket, principal = run_connection(phase == "while closing",
                                                        serving if phase == "while serving" else closing)
    assert hub.connections == set() and feed.live_connections() == 0
    assert hub.admits(principal, "198.51.100.1") is None                  # every cap is free again
    assert connection.queue.qsize() == 0 and len(socket.sent) == 1        # only the hello; the later event not offered
