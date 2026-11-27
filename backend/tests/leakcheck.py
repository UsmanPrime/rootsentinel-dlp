"""What a test module may not leave running: the leak check used by conftest.py.

A test module ends clean when, after a short grace period:
  - no application lifespan is still running (each one owns a maintenance loop);
  - no live feed connection is still open (app.feed);
  - no thread started during the module is still alive, other than daemon threads that are not test client portals.
    A TestClient (or a WebSocket session opened from one) runs its event loop on a daemon thread named
    asyncio-portal-*, so those are counted even though they are daemon threads.

The grace period is spent only while something is still alive, so a clean module costs one pass over the threads.
"""
import threading
import time

from app import api, feed

PORTAL_PREFIX = "asyncio-portal-"
GRACE_SECONDS = 2.0


def watched_threads():
    """Alive threads that must not outlive the module that started them."""
    return {thread for thread in threading.enumerate()
            if thread.is_alive() and thread is not threading.main_thread()
            and (not thread.daemon or thread.name.startswith(PORTAL_PREFIX))}


def leaks(baseline, grace=GRACE_SECONDS):
    """A list of human readable leaks; empty when the module ended clean."""
    deadline = time.monotonic() + grace
    while True:
        found = []
        lifespans = api.running_lifespans()
        if lifespans:
            found.append(f"{lifespans} application lifespan(s) still running")
        sockets = feed.live_connections()
        if sockets:
            found.append(f"{sockets} live feed connection(s) still open")
        threads = sorted(thread.name for thread in watched_threads() - baseline)
        if threads:
            found.append(f"threads still alive: {', '.join(threads)}")
        if not found or time.monotonic() >= deadline:
            return found
        time.sleep(0.01)
