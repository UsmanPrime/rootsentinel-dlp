"""Authenticated, bounded gateway transport to a separately deployed OCI supervisor."""

import asyncio
from copy import copy
from hmac import compare_digest
import re
from time import monotonic
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
import httpx
from starlette.concurrency import run_in_threadpool

from .document_supervisor import IMAGE, MODES, TOTAL_SECONDS
from .document_worker import MAX_INPUT, MAX_TEXT
from .errors import DomainError, Indeterminate
from .provider_calls import bounded

_PARSER_ERRORS = frozenset({"DOCUMENT_TIMEOUT", "DOCUMENT_EXHAUSTED", "DOCUMENT_MALFORMED", "DOCUMENT_INCOMPLETE",
                            "DOCUMENT_UNSUPPORTED", "DOCUMENT_ENCRYPTED", "DOCUMENT_UNAVAILABLE"})

CLIENT_SECONDS = 9.0
NETWORK_SECONDS = 1.0  # what the client keeps back when it tells the supervisor how long it will wait
MINIMUM_SECONDS = 1.5

def create_document_app(supervisor, token):
    if not re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", token):
        raise ValueError("A scoped document transport credential is required")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    slot = asyncio.Semaphore(1)

    @app.post("/v1/extract/{kind}")
    async def extract(kind: str, request: Request):
        supplied = request.headers.get("authorization", "")
        if not supplied.isascii() or not compare_digest(supplied, "Bearer " + token):
            return Response(status_code=401)
        size = request.headers.get("content-length", "")
        if kind not in MODES or not re.fullmatch(r"[0-9]{1,7}", size) or not 0 < int(size) <= MAX_INPUT:
            return Response(status_code=422)
        if slot.locked():
            return Response(status_code=503)
        budget = request.headers.get("x-parser-budget-ms", "")
        started, seconds = monotonic(), TOTAL_SECONDS
        if re.fullmatch(r"[0-9]{1,5}", budget):
            seconds = min(seconds, int(budget) / 1000)
        async with slot:
            raw = bytearray()
            try:
                async with asyncio.timeout(min(2, seconds)):
                    async for part in request.stream():
                        if len(raw) + len(part) > int(size):
                            return Response(status_code=422)
                        raw.extend(part)
                if len(raw) != int(size):
                    return Response(status_code=422)
                within = getattr(supervisor, "within", None)
                runner = supervisor if within is None else within(seconds - (monotonic() - started))
                output = await run_in_threadpool(runner.extract, kind, bytes(raw))
                if type(output) is not bytes or not 0 < len(output) <= MAX_TEXT:
                    return Response(status_code=503)
                return Response(output, media_type="application/octet-stream",
                                headers={"X-Parser-Image": supervisor.image, "Cache-Control": "no-store"})
            except (TimeoutError, Indeterminate) as error:
                code = "DOCUMENT_TIMEOUT" if isinstance(error, TimeoutError) else error.code
                return Response(status_code=503, headers={"X-Parser-Image": supervisor.image,
                                                         "X-Parser-Outcome": code if code in _PARSER_ERRORS else "DOCUMENT_UNAVAILABLE"})
            except Exception:
                return Response(status_code=503)

    return app


class RemoteDocumentExtractor:
    seconds = CLIENT_SECONDS

    def __init__(self, origin, image, token, *, tls=True, transport=None):
        endpoint = urlsplit(origin)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
                or endpoint.path or endpoint.fragment or endpoint.query or not IMAGE.fullmatch(image)
                or not re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", token) or tls is False):
            raise ValueError("Use authenticated HTTPS and the qualified parser image")
        self.origin, self.image, self.token, self.tls, self.transport = origin, image, token, tls, transport

    def within(self, seconds):
        """This client with less time, for a caller that has less left."""
        limited = copy(self)
        limited.seconds = min(self.seconds, seconds)
        return limited

    def extract(self, kind, data):
        if self.seconds < MINIMUM_SECONDS:
            raise Indeterminate("DOCUMENT_TIMEOUT")
        try:
            return bounded(self.seconds, "DOCUMENT_TIMEOUT", self._extract, kind, data)
        except DomainError as error:
            raise Indeterminate(error.code) from None

    def _extract(self, kind, data):
        if kind not in MODES or type(data) is not bytes or not 0 < len(data) <= MAX_INPUT:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        deadline = monotonic() + self.seconds
        output = bytearray()
        try:
            with httpx.Client(verify=self.tls, transport=self.transport, timeout=self.seconds, follow_redirects=False,
                              trust_env=False) as client:
                headers = {"Authorization": "Bearer " + self.token, "Accept-Encoding": "identity",
                           "X-Parser-Budget-Ms": str(int((self.seconds - NETWORK_SECONDS) * 1000))}
                with client.stream("POST", self.origin + "/v1/extract/" + kind, content=data, headers=headers) as response:
                    size = response.headers.get("content-length", "")
                    outcome = response.headers.get("x-parser-outcome")
                    if (response.status_code == 503 and response.headers.get("x-parser-image") == self.image
                            and outcome in _PARSER_ERRORS):
                        raise Indeterminate(outcome)
                    if (response.status_code != 200 or response.headers.get("x-parser-image") != self.image
                            or response.headers.get("content-encoding", "identity") != "identity"
                            or not re.fullmatch(r"[0-9]{1,6}", size) or not 0 < int(size) <= MAX_TEXT):
                        raise Indeterminate("DOCUMENT_UNAVAILABLE")
                    for part in response.iter_raw():
                        if len(output) + len(part) > int(size) or monotonic() > deadline:
                            raise Indeterminate("DOCUMENT_EXHAUSTED")
                        output.extend(part)
            if len(output) != int(size) or monotonic() > deadline:
                raise Indeterminate("DOCUMENT_INCOMPLETE")
            return bytes(output)
        except httpx.TimeoutException:
            raise Indeterminate("DOCUMENT_TIMEOUT") from None
        except httpx.HTTPError:
            raise Indeterminate("DOCUMENT_UNAVAILABLE") from None
