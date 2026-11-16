"""The live feed endpoint: GET /api/v1/feed upgraded to a WebSocket (docs/api.md, live feed).

RequestGuard has already checked Host, mode and the exact Origin and set the client address. Here, in order, before
accept: the connection-attempt limiter (no database call), the session cookie (one read) and the role. The caps are
checked right after accept and close with TRY_LATER. A refusal writes no audit event and sends no event data.
"""
import asyncio

from fastapi import WebSocket
from starlette.concurrency import run_in_threadpool

from . import feed
from .auth import digest
from .db import now
from .errors import DomainError
from .gateway_api import TransferLimiter

FEED_ROLES = frozenset({"ADMIN", "ANALYST"})


def install_feed_routes(app, cookie_name):
    hub, auth = app.state.feed, app.state.auth
    attempts = TransferLimiter(per_account=feed.ATTEMPTS_PER_IP_MINUTE, globally=feed.ATTEMPTS_GLOBAL_MINUTE)

    async def refuse(websocket, code):
        hub.refusals()
        await websocket.close(code=code)

    @app.websocket(feed.PATH)
    async def live_feed(websocket: WebSocket):
        client = websocket.client.host if websocket.client else "unknown"
        if not hub.open:
            return await refuse(websocket, feed.GOING_AWAY)
        try:
            attempts.check("ip:" + digest(client))
        except DomainError:
            return await refuse(websocket, feed.RATE_LIMITED)
        try:
            principal, expires_at = await run_in_threadpool(auth.authenticate_socket, websocket.cookies.get(cookie_name))
        except DomainError:
            return await refuse(websocket, feed.SESSION_ENDED)
        except Exception:
            return await refuse(websocket, feed.TRY_LATER)
        if principal.role not in FEED_ROLES:
            return await refuse(websocket, feed.FORBIDDEN)
        loop = asyncio.get_running_loop()
        connection = feed.Connection(websocket, principal, client,
                                     feed.monotonic_deadline(expires_at, now(), loop.time()), loop.time())
        await websocket.accept()
        # The caps are checked after accept so that nothing is awaited between the check and the registration at the
        # start of serve(); a refused client still gets a close code it can act on.
        full = hub.admits(principal, client)
        if full is not None or not hub.open:
            hub.refusals()
            return await websocket.close(code=full or feed.GOING_AWAY)
        await feed.serve(hub, connection)
