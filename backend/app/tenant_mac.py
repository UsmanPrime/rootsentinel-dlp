"""Purpose-scoped external HMAC custody for witnessed tenant release events."""

import hmac
import json
import re

from .checkpoint_http import _service
from .errors import DomainError
from fastapi import Request
from starlette.concurrency import run_in_threadpool


PURPOSE = "tenant-release-event-v1"
DOMAIN = b"RootSentinelTenantReleaseMAC\x00\x01"
KEY = re.compile(r"[a-zA-Z0-9_.-]{1,64}")
TAG = re.compile(r"[a-f0-9]{64}")


def _encoded(tenant, payload):
    raw = payload.encode("ascii")
    event = json.loads(raw)
    if len(raw) > 4096 or event["tenant_id"] != tenant or event["kind"] != "TENANT_RELEASE_STARTED" or "custody_mac" in event:
        raise ValueError("Invalid MAC scope")
    return DOMAIN + len(raw).to_bytes(4, "big") + raw


class ExternalTenantMAC:
    def __init__(self, transport, tenant, active, epochs):
        if (not 1 <= len(epochs) <= 32 or active not in epochs or any(not KEY.fullmatch(key) or type(epoch) is not int
                                                                    or epoch <= 0 for key, epoch in epochs.items())
                or len(set(epochs.values())) != len(epochs) or epochs[active] != max(epochs.values())):
            raise ValueError("Invalid MAC epoch configuration")
        self.transport, self.tenant, self.active, self.epochs = transport, tenant, active, dict(epochs)

    def _request(self, key, payload, supplied=None):
        if key not in self.epochs:
            raise DomainError("AUDIT_MAC_KEY_UNAVAILABLE", 503)
        reply = self.transport.call("/v1/tenant-release-mac", dict(
            tenant_id=self.tenant, purpose=PURPOSE, key_id=key, epoch=self.epochs[key], payload=payload, tag=supplied,
        ))
        if supplied is not None:
            if reply != {"valid": True}:
                raise DomainError("AUDIT_MAC_INVALID", 503)
            return None
        tag = reply.get("tag")
        if type(tag) is not str or not TAG.fullmatch(tag):
            raise DomainError("AUDIT_MAC_UNAVAILABLE", 503)
        return tag

    def sign(self, payload):
        return {"key_id": self.active, "epoch": self.epochs[self.active], "tag": self._request(self.active, payload)}

    def verify(self, payload, evidence):
        key, epoch, tag = (evidence.get(name) for name in ("key_id", "epoch", "tag"))
        if (type(key) is not str or type(epoch) is not int or self.epochs.get(key) != epoch
                or type(tag) is not str or not TAG.fullmatch(tag)):
            raise DomainError("AUDIT_MAC_INVALID", 503)
        self._request(key, payload, tag)


def create_mac_app(bearer, tenant, active, epochs, mac):
    app, body = _service(bearer)

    @app.post("/v1/tenant-release-mac")
    async def authenticate_event(request: Request):
        value = await body(request, ("tenant_id", "purpose", "key_id", "epoch", "payload", "tag"))
        key, epoch, tag = value["key_id"], value["epoch"], value["tag"]
        try:
            if (value["tenant_id"] != tenant or value["purpose"] != PURPOSE or type(key) is not str or key not in epochs
                    or type(epoch) is not int or epochs[key] != epoch
                    or (tag is None and key != active)
                    or (tag is not None and (type(tag) is not str or not TAG.fullmatch(tag)))):
                raise ValueError("Invalid key or purpose")
            message = _encoded(tenant, value["payload"])
        except (ValueError, TypeError, KeyError, AttributeError):
            raise DomainError("AUDIT_MAC_SCOPE_DENIED", 422) from None
        calculated = await run_in_threadpool(mac, key, message)
        if type(calculated) is not str or not TAG.fullmatch(calculated):
            raise DomainError("AUDIT_MAC_UNAVAILABLE", 503)
        return {"tag": calculated} if tag is None else {"valid": hmac.compare_digest(calculated, tag)}

    return app
