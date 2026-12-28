"""A hard limit on the time one call to an outside provider may take.

Socket timeouts restart with every operation and do not cover name lookup, so a slow peer can hold a caller far longer
than the configured value. Calls made while the tenant row is locked go through here. The caller continues when the time
is up. The abandoned call ends by its own socket timeouts, and its outcome is unknown, which every caller treats as a
failure. It must not use the caller's database session.
"""

from threading import BoundedSemaphore, Thread

from .errors import DomainError


LOCKED_SECONDS = 3.0        # signer, MAC and witness status
LOCKED_CONTENT_SECONDS = 5.0  # one read or delete of at most 2 MiB
PUBLISH_SECONDS = 8.0       # mail submission or publication, including the read that verifies it
_OUTSTANDING = BoundedSemaphore(16)


def bounded(seconds, code, call, *args):
    """Return the result of ``call`` or raise its error. Raise ``code`` when it does not finish in time."""
    if not _OUTSTANDING.acquire(blocking=False):
        raise DomainError(code, 503)  # earlier calls are still stuck
    outcome = []

    def run():
        try:
            outcome.append((True, call(*args)))
        except Exception as error:
            outcome.append((False, error))
        finally:
            _OUTSTANDING.release()

    thread = Thread(target=run, name="provider-call", daemon=True)
    try:
        thread.start()
    except RuntimeError:
        _OUTSTANDING.release()
        raise DomainError(code, 503) from None
    thread.join(seconds)
    if not outcome:
        raise DomainError(code, 503)
    succeeded, value = outcome[0]
    if not succeeded:
        raise value
    return value
