"""Callers without a session or credential are refused before they can hold a delivery slot or the tenant lock."""
import asyncio
import re
from uuid import uuid4

import httpx
import pytest

from app.connector_delivery import ConnectorDelivery
from app.enterprise_jobs import JobService
from app.enterprise_limits import SharedRateLimiter
from app.tenant_api import PREFIX, SESSION
from app.tenant_release import TenantRelease

from .test_connector_delivery import connector_delivery  # noqa: F401
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401
from .test_tenant_release import delivery  # noqa: F401

ID = str(uuid4())
STRANGER = [("POST", f"/transfers/{ID}/release"), ("POST", f"/transfers/{ID}/reconcile"), ("POST", "/logout"),
            ("POST", f"/connectors/{ID}/rotate"), ("POST", f"/connectors/{ID}/revoke"), ("GET", f"/connectors/{ID}/deliveries/{ID}")]


def client(owner, address):
    transport = httpx.ASGITransport(app=owner.app, client=(address, 50000))
    return httpx.AsyncClient(transport=transport, base_url=str(owner.base_url), timeout=60)


@pytest.mark.parametrize("method,path", STRANGER, ids=[path.replace(ID, "id") for _, path in STRANGER])
def test_a_stranger_never_takes_the_tenant_lock_and_is_rate_limited(connector_delivery, monkeypatch, method, path):
    owner = connector_delivery[0]
    locked, lock = [], JobService._tenant_lock
    monkeypatch.setattr(JobService, "_tenant_lock", lambda self, s, tenant: (locked.append(tenant), lock(self, s, tenant))[1])

    async def knock():
        async with client(owner, "203.0.113.7") as stranger:
            return [(await stranger.request(method, PREFIX + path, headers={
                "Authorization": "Bearer " + "x" * 43, "X-Delivery-Grant": "y" * 43})).status_code for _ in range(120)]

    codes = asyncio.run(knock())
    assert locked == []
    # A minute may end during the run, so at most two windows of 90 are open.
    assert codes[0] == 401 and set(codes) <= {401, 429}
    if 429 not in codes:
        assert 429 in asyncio.run(knock())
    assert locked == []


def test_a_flood_of_strangers_leaves_the_delivery_slots_to_signed_in_people(delivery):
    owner, _, _, scan, _, _ = delivery
    path = scan() + "/release"

    async def flood():
        done = False
        async with client(owner, "203.0.113.8") as stranger, client(owner, "198.51.100.4") as member:
            async def knock():
                while not done:
                    assert (await stranger.post(path)).status_code in (401, 429)

            crowd = [asyncio.create_task(knock()) for _ in range(8)]
            await asyncio.sleep(0.2)
            headers = dict(owner.headers) | {"Cookie": f"{SESSION}={owner.cookies[SESSION]}"}
            answers = []
            for _ in range(20):  # an invented job reaches the slot and spends nothing
                answers.append(await member.post(f"{PREFIX}/transfers/{uuid4()}/release", headers=headers))
            answers.append(await member.post(path, headers=headers))
            done = True
            await asyncio.gather(*crowd)
            return [answer.status_code for answer in answers]

    assert asyncio.run(flood()) == [404] * 20 + [200]


BODIES = {"/organization": {"name": "Refused"}, "/organization/inspection": {"profile": "rs-enterprise-exact-v1", "expected_revision": 0},
          "/members/{target}": {"role": "ANALYST", "enabled": True},
          "/incidents/{job}": {"expected_revision": 1, "state": "RESOLVED"},
          "/release-policy/proposals": {"allow": True, "base_revision": 0, "seen_action": 0},
          "/release-policy/proposals/{proposal}/decision": {"approved": True, "seen_action": 0},
          "/connectors": {"label": "Refused", "kind": "OBJECT"},
          "/transfers/{job}/delegate": {"connector_id": ID, "destination": "fixture", "operation": "OBJECT_PUBLISH"}}
ANALYST_MAY = {"/logout", "/incident-filters", "/auth/oidc/start"}


def changing(app):
    """Every route that changes something, with invented identifiers. A new route is covered without being listed here."""
    found = set()
    for route in app.routes:
        for method in (getattr(route, "methods", None) or set()) - {"GET", "HEAD"}:
            path = route.path.removeprefix(PREFIX)
            filled = re.sub(r"\{(\w+)\}", lambda m: {"kind": "canary", "enabled": "disable"}.get(m.group(1), str(uuid4())), path)
            found.add((method, path, PREFIX + filled + ("?label=Refused" if path == "/assets" else "")))
    assert len(found) > 20
    return sorted(found)


def call(client, method, path, filled):
    if path in ("/assets", "/jobs", "/transfers") or "/indicator/" in path:
        return client.request(method, filled, content=b"Synthetic refused bytes", headers={
            "Content-Type": "application/octet-stream", "Idempotency-Key": str(uuid4())})
    return client.request(method, filled, json=BODIES.get(path, {}))


@pytest.fixture
def watched(monkeypatch):
    locked, charged, lock, charge = [], [], JobService._tenant_lock, SharedRateLimiter.admit_peer
    monkeypatch.setattr(JobService, "_tenant_lock", lambda self, s, tenant: (locked.append(tenant), lock(self, s, tenant))[1])
    monkeypatch.setattr(SharedRateLimiter, "admit_peer", lambda self, *peer: (charged.append(peer), charge(self, *peer))[1])
    return locked, charged


def test_every_changing_route_counts_a_stranger_and_takes_no_lock(connector_delivery, watched):
    owner = connector_delivery[0]
    locked, charged = watched
    owner.cookies.clear()
    owner.headers["Authorization"] = "Bearer " + "x" * 43
    for method, path, filled in changing(owner.app):
        charged.clear()
        answer = call(owner, method, path, filled)
        assert answer.status_code == (200 if path == "/auth/oidc/start" else 401), (path, answer.text)
        assert (len(charged), locked) == (1, []), path


def test_an_analyst_takes_no_lock_on_a_route_for_other_roles(tenants, connector_delivery, watched):
    tenant, login = tenants[0], tenants[5]
    owner = connector_delivery[0]
    analyst = login(tenant, "analyst")
    for name in ("Cookie", "X-CSRF-Token"):
        owner.headers[name] = f"{SESSION}={analyst.cookies[SESSION]}" if name == "Cookie" else analyst.headers[name]
    owner.cookies.clear()
    watched[0].clear()
    for method, path, filled in changing(owner.app):
        if path in ANALYST_MAY or path.startswith("/incidents/") or path.startswith("/connectors/") and path.split("/")[-1] not in (
                "rotate", "revoke"):
            continue
        answer = call(owner, method, path, filled)
        assert answer.status_code == 403 and watched[0] == [], (path, answer.status_code, answer.text)


def test_invented_numbers_reach_neither_a_slot_nor_the_lock(tenants, connector_delivery, watched, monkeypatch):
    """A member who may release still cannot keep others out by asking for transfers that do not exist."""
    owner = connector_delivery[0]
    reached = []
    monkeypatch.setattr(TenantRelease, "deliver", lambda *args, **kwargs: reached.append(args))
    monkeypatch.setattr(ConnectorDelivery, "reconcile", lambda *args, **kwargs: reached.append(args))
    watched[0].clear()
    for path in (f"/transfers/{ID}/release", f"/transfers/{ID}/reconcile", f"/transfers/{ID}/connector-options", f"/jobs/{ID}/cancel"):
        assert owner.post(PREFIX + path).status_code == 404, path
    assert owner.patch(f"{PREFIX}/incidents/{ID}", json=BODIES["/incidents/{job}"]).status_code == 404
    assert watched[0] == [] and reached == []


def test_a_used_transfer_reaches_no_slot_again(delivery, watched, monkeypatch):
    owner, _, _, scan, _, _ = delivery
    path = scan() + "/release"
    assert owner.post(path).status_code == 200
    watched[0].clear()
    again = owner.post(path)
    assert (again.status_code, again.json()["error"]["code"]) == (409, "TENANT_RELEASE_CONSUMED")
    assert watched[0] == []


def test_repeated_reconciliation_by_one_member_is_limited(connector_delivery):
    owner, _, submit, _, _ = connector_delivery
    _, path, headers, job, _ = submit()
    assert owner.post(path, headers=headers).status_code == 200
    codes = [owner.post(f"{PREFIX}/transfers/{job}/reconcile").status_code for _ in range(12)]
    assert codes[0] == 200 and codes[-1] == 429
