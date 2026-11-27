"""Live feed: read-only notifications of committed audit events to signed-in administrators and analysts.

The feed is never a source of truth and never a credential. It sends a short summary of an audit event only after the
transaction that wrote the event has committed; a client that misses a message finds the gap by sequence number and
reads the events again from GET /api/v1/audit/events. Nothing here takes part in a decision or a release, and nothing
here touches the database except the one session check when a connection is opened (docs/threat-model.md, live feed).

Audit workers stage summaries and hand them to the event loop after commit. Auth workers fence revocation through
the admission lock before commit. Queue operations, socket I/O and transport closure run on the event loop.
"""
import asyncio
from collections import OrderedDict, deque
from contextlib import contextmanager
import json
import logging
import threading
import weakref

import anyio
from sqlalchemy import event

from .errors import DomainError

LOG = logging.getLogger("rootsentinel.feed")
PATH = "/api/v1/feed"

# The uvicorn WebSocket options, used by every place that starts uvicorn (docker/entrypoint.sh is checked against these
# values by tests/test_feed_config.py). wsproto is pure Python; compression is off, so a message costs no compression
# state and no compression side channel; the protocol ping detects a dead peer.
UVICORN_WS = {"ws": "wsproto", "ws_max_size": 1024, "ws_ping_interval": 25.0, "ws_ping_timeout": 20.0,
              "ws_per_message_deflate": False}

# Limits for one worker on a 512 MB, 0.15 CPU instance (docs/threat-model.md, live feed).
GLOBAL_CAP = 32                 # open feed connections in the process
PER_USER_CAP = 4                # per account
PER_IP_CAP = 8                  # per client address (the same address the HTTP limiters use)
QUEUE_SIZE = 64                 # messages waiting for one slow client; overflow closes with RESYNC
INBOUND_MAX_BYTES = 256         # the client only ever sends {"type":"ping"}
INBOUND_PER_WINDOW = 5          # inbound messages per INBOUND_WINDOW seconds
INBOUND_WINDOW = 10.0
IDLE_SECONDS = 75.0             # no inbound message for this long closes the connection (clients ping every 25 s)
HEARTBEAT_SECONDS = 25.0        # the server's own heartbeat, carrying the last published sequence
LIFETIME_SECONDS = 900.0        # every connection is re-authenticated at least this often
ATTEMPTS_PER_IP_MINUTE = 20     # connection attempts, checked before the session lookup
ATTEMPTS_GLOBAL_MINUTE = 60
PENDING_CAP = 64                # tickets held only between handshake reservation and completion
REVOCATION_CAP = 64             # in-flight transactions; never evict a fence to make room
SHUTDOWN_SECONDS = 5.0          # well inside the host's 30 s SIGTERM window
VISITOR_IDS_MAX = 4096          # bounded memory for the visitor label

# Close codes (docs/api.md, live feed). Before accept the browser sees only a failed handshake; the codes still tell
# the tests which check refused it.
SESSION_ENDED = 4401            # no session, expired, revoked, or signed out: do not reconnect
FORBIDDEN = 4403                # origin, host, mode or role: do not reconnect
RECONNECT = 4408                # lifetime or idle limit reached: reconnect
RESYNC = 4409                   # this client fell behind: read the events again, then reconnect
RATE_LIMITED = 4429             # too many attempts or inbound messages: back off
TRY_LATER = 1013                # the connection caps are full: back off
GOING_AWAY = 1001               # the application is stopping
TOO_BIG = 1009
POLICY = 1008

# ---------------------------------------------------------------------------------------------------- serializer
# One allowlist per event kind: the detail fields that may be sent besides the common ones. Every kind written by
# app.audit is listed; a kind missing here is a test failure, not a silent pass-through.
COMMON = ("v", "type", "seq", "kind", "ts", "actor_kind", "resource_id")
FIELDS = {
    "ASSET_REGISTERED": (), "ASSET_RETIRED": (), "ASSET_PROFILE_ADDED": (),
    "POLICY_CHANGED": ("policy_id",),
    "TRANSFER_SUBMITTED": (), "SCAN_COMPLETED": (),
    "DECISION_ALLOWED": ("state",), "DECISION_BLOCKED": ("state", "reason"),
    "TRANSFER_ERROR": ("state", "reason"), "TRANSFER_EXPIRED": ("reason",), "TRANSFER_STALE": ("reason",),
    "RELEASE_ATTEMPT": (), "RELEASE_DENIED": ("state", "reason"), "RELEASE_STARTED": (),
    "STREAM_FINISHED": (), "DELIVERY_UNKNOWN": ("reason",),
    "INCIDENT_CREATED": (), "INCIDENT_UPDATED": (), "EVIDENCE_EXPORTED": (),
    "AUDIT_VERIFIED": (), "CHECKPOINT_CREATED": (), "AUDIT_ECS_EXPORTED": (),
    "VISITOR_ENTERED": (), "VISITOR_ENDED": (), "VISITOR_EXPIRED": (),
    "CANARY_CREATED": (), "CANARY_REVOKED": (),
}


def serialize(payload, actor_kind):
    """The feed message for one audit event payload (app.audit.EventPayload). Only allowlisted fields are copied."""
    message = {"v": 1, "type": "event", "seq": payload.sequence, "kind": payload.kind, "ts": payload.timestamp,
               "actor_kind": actor_kind, "resource_id": payload.resource_id}
    for name in FIELDS[payload.kind]:
        if name in payload.details:
            message[name] = payload.details[name]
    return message


def encode(message):
    return json.dumps(message, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


class VisitorIds:
    """Visitor account ids known to this process, for the VISITOR label. Bounded; the oldest is forgotten first."""
    def __init__(self, limit=VISITOR_IDS_MAX):
        self.limit, self.lock, self.ids = limit, threading.Lock(), OrderedDict()

    def add(self, identifier):
        with self.lock:
            self.ids[identifier] = None
            self.ids.move_to_end(identifier)
            while len(self.ids) > self.limit:
                self.ids.popitem(last=False)

    def __contains__(self, identifier):
        with self.lock:
            return identifier in self.ids

    def __len__(self):
        with self.lock:
            return len(self.ids)


class Throttled:
    """A counter whose log line is written at 1, 10, 100, ... occurrences, so a fault cannot flood the log."""
    def __init__(self, text):
        self.text, self.count, self.lock = text, 0, threading.Lock()

    def __call__(self):
        try:
            with self.lock:
                self.count += 1
                count = self.count
            if count in {10 ** k for k in range(10)}:
                LOG.warning("%s (%d so far)", self.text, count)
        except Exception:
            return                  # counting must never raise into an audited transaction


# ---------------------------------------------------------------------------------------------------- hub
_HUBS = weakref.WeakSet()


def live_connections():
    """Open feed connections across every hub in the process. The test suite's leak check reads it."""
    return sum(len(hub.connections) for hub in list(_HUBS))


class Connection:
    def __init__(self, websocket, principal, client, expires_at, loop_time):
        self.websocket, self.principal, self.client = websocket, principal, client
        self.queue = asyncio.Queue(maxsize=QUEUE_SIZE)
        self.stop = asyncio.Event()
        self.close_code = None
        self.session_digest = None
        self.delivery_cutoff = False
        self.revoked = False
        self.lifetime_end = loop_time + LIFETIME_SECONDS
        self.expiry = expires_at          # a loop time, or None

    def offer(self, text):
        if self.close_code is not None:
            return
        try:
            self.queue.put_nowait(text)
        except asyncio.QueueFull:
            self.end(RESYNC)

    def end(self, code):
        if self.close_code is None:
            self.close_code = code
        self.stop.set()


class Admission:
    def __init__(self, session_digest):
        self.session_digest = session_digest
        self.refusal = None


class FeedHub:
    def __init__(self):
        self.loop = None
        self.connections = set()
        self.last_sequence = 0
        self.visitors = VisitorIds()
        self.stage_failures = Throttled("live feed: an event could not be staged; the feed will show a gap")
        self.publish_failures = Throttled("live feed: events could not be handed to the event loop; the feed will show a gap")
        self.refusals = Throttled("live feed: connection refused")
        self.drained = None
        self.admission_lock = threading.Lock()
        self.pending = set()
        self.revocations = {}           # digest -> count of distinct in-flight transaction tickets
        self.revocation_count = 0
        _HUBS.add(self)

    # ---- lifecycle (event loop) -------------------------------------------------------------------------------
    def attach(self, loop, last_sequence):
        self.loop, self.last_sequence = loop, last_sequence
        self.drained = asyncio.Event()
        self.drained.set()

    @property
    def open(self):
        return self.loop is not None

    async def shutdown(self):
        """Close every connection with GOING_AWAY and wait (bounded) until each has unregistered."""
        loop, self.loop = self.loop, None
        if loop is None:
            return
        for connection in list(self.connections):
            connection.end(GOING_AWAY)
        if self.connections:
            with anyio.move_on_after(SHUTDOWN_SECONDS):
                await self.drained.wait()
            if self.connections:
                LOG.warning("live feed: %d connection(s) did not close at shutdown", len(self.connections))

    def register(self, connection):
        with self.admission_lock:
            self._register(connection)

    def _register(self, connection):
        self.connections.add(connection)
        self.drained.clear()

    def unregister(self, connection):
        with self.admission_lock:
            self.connections.discard(connection)
            while not connection.queue.empty():
                connection.queue.get_nowait()
            if not self.connections and self.drained is not None:
                self.drained.set()

    def begin_admission(self, session_digest):
        with self.admission_lock:
            if len(self.pending) >= PENDING_CAP or session_digest in self.revocations:
                return None
            admission = Admission(session_digest)
            self.pending.add(admission)
            return admission

    def release_admission(self, admission):
        with self.admission_lock:
            self.pending.discard(admission)

    def admit(self, admission, connection, moment):
        with self.admission_lock:
            if admission not in self.pending:
                return TRY_LATER
            if admission.refusal is not None:
                return admission.refusal
            if connection.expiry is not None and connection.expiry <= moment:
                return SESSION_ENDED
            if not self.open:
                return GOING_AWAY
            full = self.admits(connection.principal, connection.client)
            if full is not None:
                return full
            self.pending.remove(admission)
            connection.session_digest = admission.session_digest
            self._register(connection)
            return None

    @contextmanager
    def revoking(self, session_digest, session_id):
        """Fence delivery before commit. The caller exits this context after its transaction exits."""
        with self.admission_lock:
            if self.revocation_count >= REVOCATION_CAP:
                raise DomainError("AUTHENTICATION_UNAVAILABLE", 503)
            self.revocation_count += 1
            self.revocations[session_digest] = self.revocations.get(session_digest, 0) + 1
            for admission in self.pending:
                if admission.session_digest == session_digest and admission.refusal is None:
                    admission.refusal = TRY_LATER
            for connection in self.connections:
                if connection.session_digest == session_digest:
                    connection.delivery_cutoff = True
        committed = False
        try:
            yield
            committed = True
        finally:
            retry = []
            with self.admission_lock:
                remaining = self.revocations[session_digest] - 1
                self.revocation_count -= 1
                if remaining:
                    self.revocations[session_digest] = remaining
                else:
                    del self.revocations[session_digest]
                if committed:
                    for admission in self.pending:
                        if admission.session_digest == session_digest:
                            admission.refusal = SESSION_ENDED
                for connection in self.connections:
                    if connection.session_digest == session_digest:
                        if committed:
                            connection.revoked = True
                        elif not remaining and not connection.revoked:
                            retry.append(connection)
            if committed:
                self.end_session(session_id)
            elif retry:
                self._schedule_close(self._retry_connections, retry)

    def permit_send(self, connection):
        """Authorize exactly one frame. An authorized send may finish after the cutoff."""
        with self.admission_lock:
            return not connection.delivery_cutoff and connection.close_code is None

    def offer(self, connection, text):
        with self.admission_lock:
            if not connection.delivery_cutoff:
                connection.offer(text)

    def admits(self, principal, client):
        """None when there is room, otherwise the close code."""
        if len(self.connections) >= GLOBAL_CAP:
            return TRY_LATER
        if sum(c.principal.id == principal.id for c in self.connections) >= PER_USER_CAP:
            return TRY_LATER
        if sum(c.client == client for c in self.connections) >= PER_IP_CAP:
            return TRY_LATER
        return None

    # ---- called from worker threads ---------------------------------------------------------------------------
    def stage(self, session, payload):
        """Inside an audited transaction: remember the event's message until the transaction ends. Never raises."""
        try:
            if payload.kind.startswith("VISITOR_") or (payload.actor_id is not None and payload.actor_id in self.visitors):
                kind = "VISITOR"
            else:
                kind = "SYSTEM" if payload.actor_id is None else "ACCOUNT"
            transaction = session.get_nested_transaction() or session.get_transaction()
            session.info.setdefault(STAGED, []).append((transaction, serialize(payload, kind)))
        except Exception:
            self.stage_failures()

    def publish(self, messages):
        """After a commit: hand the messages to the event loop. Never raises and never blocks."""
        try:
            loop = self.loop
            if loop is None:
                return                  # not serving (startup recovery, shutdown): there is no connection to tell
            if loop.is_closed():
                self.publish_failures()
                return
            loop.call_soon_threadsafe(self._deliver, messages)
        except Exception:
            self.publish_failures()

    def end_session(self, session_id):
        """A session was revoked in this process (sign-out, a new sign-in): close its connections. Never raises."""
        self._schedule_close(self._end_session, session_id)

    def _schedule_close(self, callback, argument):
        try:
            loop = self.loop
            if loop is not None and not loop.is_closed():
                loop.call_soon_threadsafe(callback, argument)
        except Exception:
            self.publish_failures()

    # ---- event loop ---------------------------------------------------------------------------------------------
    def _deliver(self, messages):
        try:
            for message in messages:
                self.last_sequence = max(self.last_sequence, message["seq"])
                text = encode(message)
                for connection in list(self.connections):
                    self.offer(connection, text)
        except Exception:
            self.publish_failures()

    def _end_session(self, session_id):
        for connection in list(self.connections):
            if connection.principal.session_id == session_id:
                connection.end(SESSION_ENDED)

    def _retry_connections(self, connections):
        for connection in connections:
            with self.admission_lock:
                connection.end(SESSION_ENDED if connection.revoked else RECONNECT)


STAGED = "rootsentinel.feed.staged"


def install(sessionmaker, hub):
    """Publish staged feed messages after the outermost commit; drop them on any rollback that covers them.

    SQLAlchemy also fires after_commit when a savepoint is released and after_rollback when one is rolled back, so
    those two are not used to decide: a savepoint release publishes nothing (the outer transaction may still roll
    back), a savepoint rollback drops only the events staged inside it (after_soft_rollback names it), and the end of
    the outermost transaction clears whatever is left. None of these hooks can raise into the transaction."""
    def committed(session):
        try:
            if session.in_nested_transaction():
                return                                   # a savepoint was released; the outer commit decides
            staged = session.info.pop(STAGED, None)
            if staged:
                hub.publish([message for _, message in staged])
        except Exception:
            hub.publish_failures()

    def rolled_back(session, previous_transaction):
        try:
            staged = session.info.get(STAGED)
            if not staged:
                return
            kept = [(t, m) for t, m in staged if not _within(t, previous_transaction)]
            if kept:
                session.info[STAGED] = kept
            else:
                session.info.pop(STAGED, None)
        except Exception:
            session.info.pop(STAGED, None)               # when in doubt, publish nothing
            hub.publish_failures()

    def ended(session, transaction):
        if transaction.parent is None:
            session.info.pop(STAGED, None)               # after the outermost commit (already published) or rollback

    event.listen(sessionmaker, "after_commit", committed)
    event.listen(sessionmaker, "after_soft_rollback", rolled_back)
    event.listen(sessionmaker, "after_transaction_end", ended)


def _within(transaction, ancestor):
    while transaction is not None:
        if transaction is ancestor:
            return True
        transaction = transaction.parent
    return False


# ---------------------------------------------------------------------------------------------------- one connection
class InboundLimit:
    def __init__(self):
        self.times = deque()

    def allow(self, moment):
        while self.times and moment - self.times[0] >= INBOUND_WINDOW:
            self.times.popleft()
        if len(self.times) >= INBOUND_PER_WINDOW:
            return False
        self.times.append(moment)
        return True


async def serve(hub, connection, *, registered=False):
    """Run one accepted connection until it ends; always unregisters, and closes with its code when it can.

    Built on anyio (a task group and cancel scopes), like Starlette itself: the ASGI server may cancel this task at
    any time (the client aborted, the server is stopping), and anyio's cancellation must stay balanced for the
    caller's own cancel scope to absorb it. Raw asyncio tasks, waits and timeouts in here broke that balance."""
    websocket, loop = connection.websocket, asyncio.get_running_loop()
    if not registered:
        hub.register(connection)
    try:
        hello = encode({"v": 1, "type": "hello", "head": hub.last_sequence,
                        "heartbeat": HEARTBEAT_SECONDS, "lifetime": LIFETIME_SECONDS})
        if hub.permit_send(connection):
            await websocket.send_text(hello)
        deadline = connection.lifetime_end if connection.expiry is None else min(connection.lifetime_end, connection.expiry)
        with anyio.move_on_after(max(0.0, deadline - loop.time())) as limit:
            async with anyio.create_task_group() as group:
                group.start_soon(_receive, connection)
                group.start_soon(_send, hub, connection)
                await connection.stop.wait()
                group.cancel_scope.cancel()
        if limit.cancelled_caught:
            connection.end(SESSION_ENDED if connection.expiry is not None and connection.expiry <= connection.lifetime_end
                           else RECONNECT)
    except Exception:
        connection.end(RECONNECT)            # a send to a peer that is gone, or any other fault: the client reconnects
    finally:
        # Unregister first and without awaiting: when this task is cancelled, the connection must still stop counting
        # against the caps and stop being offered events.
        hub.unregister(connection)
    # Only reached when this task was not cancelled.
    with hub.admission_lock:
        code = SESSION_ENDED if connection.revoked else connection.close_code
    if code is not None:
        try:
            await websocket.close(code=code)
        except Exception:
            return                  # the peer may already be gone; nothing is left to do for it


async def _receive(connection):
    limit = InboundLimit()
    loop = asyncio.get_running_loop()
    while True:
        message = None
        with anyio.move_on_after(IDLE_SECONDS):
            message = await connection.websocket.receive()
        if message is None:
            connection.end(RECONNECT)
            return
        if message["type"] == "websocket.disconnect":
            connection.stop.set()          # the client left; there is nobody to send a close code to
            return
        raw = message.get("text")
        size = len(raw.encode("utf-8")) if raw is not None else len(message.get("bytes") or b"")
        if size > INBOUND_MAX_BYTES:
            connection.end(TOO_BIG)
            return
        if not limit.allow(loop.time()):
            connection.end(RATE_LIMITED)
            return
        try:
            if raw is None or json.loads(raw) != {"type": "ping"}:
                raise ValueError()
        except ValueError:
            connection.end(POLICY)
            return


async def _send(hub, connection):
    while True:
        text = None
        with anyio.move_on_after(HEARTBEAT_SECONDS):
            text = await connection.queue.get()
        if text is None:
            text = encode({"v": 1, "type": "heartbeat", "head": hub.last_sequence})
        if not hub.permit_send(connection):
            return
        await connection.websocket.send_text(text)


def monotonic_deadline(expires_at, now, loop_time):
    """The loop time at which a session that expires at ``expires_at`` (aware datetime) ends."""
    return loop_time + max(0.0, (expires_at - now).total_seconds())
