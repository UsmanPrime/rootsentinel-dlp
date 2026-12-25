"""Scoped CDC selection. Explicit native mode fails on unavailable or invalid execution."""

from contextlib import contextmanager
from contextvars import ContextVar
from random import Random

from . import cdc

active_backend = ContextVar("cdc_backend", default="python")


@contextmanager
def use_backend(backend):
    token = active_backend.set(backend)
    try:
        yield
    finally:
        active_backend.reset(token)


class BackendMiddleware:
    """Select the backend for a request. It passes the request and the response through untouched, because a wrapper
    around the response changes which delivery record is written when a client leaves."""

    def __init__(self, app, backend):
        self.app, self.backend = app, backend

    async def __call__(self, scope, receive, send):
        with use_backend(self.backend):
            await self.app(scope, receive, send)


def validate_backend(backend):
    if backend not in ("python", "native"):
        raise ValueError("Live CDC backend must be python or native")
    if backend == "native":
        for raw in (b"", b"a" * (cdc.MAX_SIZE + 1), Random(37).randbytes(cdc.MAX_SIZE * 3)):
            if cut_points(raw, backend="native") != cdc.reference_cut_points(raw):
                raise ValueError("Native CDC failed startup parity")
    return backend


def cut_points(data: bytes, *, backend="python", qualified_native=False) -> list[int]:
    if type(data) is not bytes or len(data) > cdc.MAX_FILE_SIZE:
        raise ValueError("Invalid CDC input")
    if backend == "python" or (backend == "auto" and not qualified_native):
        return cdc.reference_cut_points(data)
    if backend not in ("native", "auto"):
        raise ValueError("Unknown CDC backend")
    try:
        from _rootsentinel_cdc import cut_points as native
    except ModuleNotFoundError as error:
        if backend == "auto" and error.name == "_rootsentinel_cdc":
            return cdc.reference_cut_points(data)
        raise

    cuts = native(data, cdc.GEAR, (cdc.MIN_SIZE, cdc.NORMAL_SIZE, cdc.MAX_SIZE), (cdc.MASK_S, cdc.MASK_L))
    previous = 0
    for end in cuts:
        if type(end) is not int or not previous < end <= min(len(data), previous + cdc.MAX_SIZE) \
                or (end != len(data) and end - previous < cdc.MIN_SIZE):
            raise ValueError("Native CDC returned invalid cuts")
        previous = end
    if previous != len(data):
        raise ValueError("Native CDC returned incomplete cuts")
    return cuts
