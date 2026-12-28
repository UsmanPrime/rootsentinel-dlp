"""Authenticated HTTPS wire adapters for separately deployed signer and witness services."""

import base64
import binascii
from collections.abc import Callable
from datetime import datetime
from http.client import HTTPSConnection
import hmac
import json
import re
import ssl
from time import monotonic
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .checkpoint_trust import MAX_TREE_SIZE, CheckpointWitness, EpochKey, _key_map, _verify_ack
from .crypto.transparency import STH_DOMAIN, sth_bytes, verify_head
from .errors import DomainError
from .provider_calls import bounded


WIRE_LIMIT = 8192
DEADLINE = 5.0  # witness calls, made without a lock
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43,128}")
_HEX32 = re.compile(r"[0-9a-f]{64}")


class TrustHTTP:
    """The endpoint, TLS trust and role-specific credential come from operator configuration."""

    def __init__(self, origin: str, bearer: str, *, context: ssl.SSLContext | None = None,
                 seconds: float = DEADLINE):
        endpoint = urlsplit(origin)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
                or endpoint.password is not None or endpoint.path or endpoint.query or endpoint.fragment
                or not origin.isascii() or any(ord(char) <= 32 or char == "\\" for char in origin)):
            raise ValueError("Trust service requires a fixed HTTPS origin")
        if not _TOKEN.fullmatch(bearer):
            raise ValueError("Invalid trust service credential")
        self.endpoint, self._bearer, self.context = endpoint, bearer, context or ssl.create_default_context()
        self.seconds = seconds
        if not self.context.check_hostname or self.context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("Trust service requires verified TLS")

    def call(self, path, body):
        return bounded(self.seconds, "TRUST_TRANSPORT_UNAVAILABLE", self._call, path, body)

    def _call(self, path, body):
        encoded = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("ascii")
        if len(encoded) > WIRE_LIMIT:
            raise DomainError("TRUST_REQUEST_INVALID", 422)
        client = HTTPSConnection(self.endpoint.hostname, self.endpoint.port or 443, context=self.context, timeout=self.seconds)
        limit = monotonic() + self.seconds
        try:
            client.request("POST", path, encoded, {"Authorization": f"Bearer {self._bearer}",
                                                   "Content-Type": "application/json", "Connection": "close"})
            with client.getresponse() as response:
                if response.status != 200:
                    raise ValueError("Trust service refused")
                chunks, remaining = [], WIRE_LIMIT + 1
                while remaining > 0:
                    if monotonic() >= limit:
                        raise TimeoutError
                    chunk = response.read1(min(remaining, 4096))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    chunks.append(chunk)
                if not remaining or monotonic() >= limit:
                    raise ValueError("Trust response exceeds bounds")
            result = json.loads(b"".join(chunks))
            if not isinstance(result, dict):
                raise ValueError("Invalid trust response")
            return result
        except Exception:
            raise DomainError("TRUST_TRANSPORT_UNAVAILABLE", 503) from None
        finally:
            client.close()


class HTTPSigner:
    def __init__(self, transport: TrustHTTP):
        self.transport = transport

    def __call__(self, key_id: str, epoch: int, canonical: bytes) -> bytes:
        result = self.transport.call("/v1/sign", {"key_id": key_id, "epoch": epoch,
                                                   "message": base64.b64encode(canonical).decode("ascii")})
        try:
            signature = bytes.fromhex(result["signature"])
            if len(signature) != 64:
                raise ValueError("Invalid signature")
            return signature
        except (ValueError, TypeError, KeyError):
            raise DomainError("TRUST_RESPONSE_INVALID", 503) from None


class HTTPWitness:
    def __init__(self, transport: TrustHTTP):
        self.transport = transport

    def latest(self, log_id):
        return self.transport.call("/v1/checkpoint/status", {"log_id": log_id})

    def accept(self, head, proof):
        return self.transport.call("/v1/checkpoint", {"head": head, "proof": [node.hex() for node in proof]})

    def verify_status(self, log_id: str, keys: tuple[EpochKey, ...]) -> dict:
        latest = self.latest(log_id)
        _verify_ack(latest, _key_map(keys))
        if latest["log_id"] != log_id:
            raise DomainError("WITNESS_ACK_INVALID", 503)
        return latest


def _service(bearer: str):
    if not _TOKEN.fullmatch(bearer):
        raise ValueError("Invalid trust service credential")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.exception_handler(DomainError)
    async def error_response(_request, error):
        return JSONResponse({"error": {"code": error.code}}, status_code=error.status)

    @app.exception_handler(Exception)
    async def unexpected(_request, _error):
        return JSONResponse({"error": {"code": "TRUST_SERVICE_UNAVAILABLE"}}, status_code=503)

    @app.get("/health/live")
    def live():
        return {"status": "alive"}

    async def authenticated_body(request: Request, keys):
        supplied = request.headers.get("authorization", "").removeprefix("Bearer ")
        if (not request.headers.get("authorization", "").startswith("Bearer ") or not _TOKEN.fullmatch(supplied)
                or not hmac.compare_digest(supplied, bearer)):
            raise DomainError("TRUST_AUTHENTICATION_REQUIRED", 401)
        if request.headers.get("content-type") != "application/json":
            raise DomainError("TRUST_REQUEST_INVALID", 422)
        payload = bytearray()
        async for part in request.stream():
            if len(payload) + len(part) > WIRE_LIMIT:
                raise DomainError("TRUST_REQUEST_INVALID", 413)
            payload.extend(part)
        try:
            value = json.loads(payload)
            if type(value) is not dict or set(value) != set(keys):
                raise ValueError("Wrong fields")
        except (ValueError, UnicodeError):
            raise DomainError("TRUST_REQUEST_INVALID", 422) from None
        return value

    return app, authenticated_body


def create_signer_app(*, bearer: str, log_id: str, active: EpochKey, sign: Callable[[bytes], bytes]):
    app, body = _service(bearer)

    @app.post("/v1/sign")
    async def sign_request(request: Request):
        value = await body(request, ("key_id", "epoch", "message"))
        try:
            message = base64.b64decode(value["message"], validate=True)
            fields = json.loads(message.removeprefix(STH_DOMAIN))
            if (value["key_id"] != active.id or type(value["epoch"]) is not int or value["epoch"] != active.epoch
                    or fields["key_id"] != active.id or fields["log_id"] != log_id or not _HEX32.fullmatch(fields["root_hash"])
                    or not 1 <= fields["tree_size"] <= MAX_TREE_SIZE or sth_bytes(fields) != message):
                raise ValueError("Signer policy mismatch")
            if datetime.fromisoformat(fields["timestamp"].replace("Z", "+00:00")).utcoffset() is None:
                raise ValueError("Timestamp missing zone")
        except (ValueError, TypeError, KeyError, binascii.Error):
            raise DomainError("TRUST_SIGNING_REFUSED", 422) from None
        signature = await run_in_threadpool(sign, message)
        if type(signature) is not bytes or not verify_head(active.public_key, fields, signature):
            raise DomainError("TRANSPARENCY_SIGNING_FAILED", 503)
        return {"signature": signature.hex()}

    return app


def create_witness_app(*, bearer: str, witness: CheckpointWitness):
    app, body = _service(bearer)

    @app.post("/v1/checkpoint/status")
    async def status(request: Request):
        value = await body(request, ("log_id",))
        return await run_in_threadpool(witness.latest, value["log_id"])

    @app.post("/v1/checkpoint")
    async def checkpoint(request: Request):
        value = await body(request, ("head", "proof"))
        try:
            proof = value["proof"]
            if type(value["head"]) is not dict or type(proof) is not list or len(proof) > 32 or any(
                    type(node) is not str or not _HEX32.fullmatch(node) for node in proof):
                raise ValueError("Malformed proof")
        except (TypeError, ValueError):
            raise DomainError("WITNESS_PROOF_INVALID", 422) from None
        return await run_in_threadpool(witness.accept, value["head"], [bytes.fromhex(node) for node in proof])

    return app
