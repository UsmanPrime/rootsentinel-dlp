"""Route and role matrix generated from the tenant application with every option switched on.

RULES names who may use each route. A new route fails the first test until its rule is written down here. The other
tests check each rule against the real application for every role, for strangers and for requests without CSRF.
"""
from hashlib import sha256
import re
from types import SimpleNamespace
from uuid import uuid4

from fastapi.routing import APIRoute
import pytest
from sqlalchemy import select

from app.checkpoint_trust import CheckpointWitness, ReleaseTrust
from app.connector_delivery import Route
from app.enterprise_identity import FederatedIdentity
from app.enterprise_jobs import Membership
from app.tenant_api import PREFIX
from app.tenant_release import TenantRelease

from .test_checkpoint_trust import signer
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401

ROLES = ("TENANT_ADMIN", "ANALYST", "OPERATOR")
SUBJECT = {"TENANT_ADMIN": "admin", "ANALYST": "analyst", "OPERATOR": "operator"}
PUBLIC, DEVICE = "public", "device"  # DEVICE: a connector credential only, never a signed-in person
MEMBER, ADMIN = set(ROLES), {"TENANT_ADMIN"}
INVESTIGATE, SUBMIT = {"TENANT_ADMIN", "ANALYST"}, {"TENANT_ADMIN", "OPERATOR"}
ID = str(uuid4())
RULES = {
    ("GET", "/health/live"): PUBLIC,
    ("GET", "/health/ready"): PUBLIC,
    ("GET", "/enterprise"): PUBLIC,
    ("GET", "/auth/oidc/callback"): PUBLIC,
    ("POST", "/auth/oidc/start"): PUBLIC,
    ("GET", "/session"): MEMBER,
    ("POST", "/logout"): MEMBER,
    ("GET", "/organization"): MEMBER,
    ("GET", "/assets"): MEMBER,
    ("GET", "/jobs"): MEMBER,
    ("GET", "/jobs/{job}"): MEMBER,
    ("GET", "/release-policy"): MEMBER,
    ("PATCH", "/organization"): ADMIN,
    ("POST", "/organization/inspection"): ADMIN,
    ("GET", "/members"): ADMIN,
    ("PATCH", "/members/{target}"): ADMIN,
    ("POST", "/assets"): ADMIN,
    ("POST", "/assets/{asset_id}/retire"): ADMIN,
    ("POST", "/assets/{asset_id}/indicator/{kind}"): ADMIN,
    ("POST", "/assets/{asset}/historical-profile/{version}/{enabled}"): ADMIN,
    ("GET", "/operations/metrics"): ADMIN,
    ("GET", "/operations/dependencies"): ADMIN,
    ("POST", "/release-policy/proposals"): ADMIN,
    ("POST", "/release-policy/proposals/{proposal}/decision"): ADMIN,
    ("POST", "/connectors"): ADMIN,
    ("POST", "/connectors/{identifier}/rotate"): ADMIN,
    ("POST", "/connectors/{identifier}/revoke"): ADMIN,
    ("GET", "/incidents"): INVESTIGATE,
    ("PATCH", "/incidents/{job}"): INVESTIGATE,
    ("GET", "/incidents/{job}/timeline"): INVESTIGATE,
    ("GET", "/incident-filters"): INVESTIGATE,
    ("POST", "/incident-filters"): INVESTIGATE,
    ("GET", "/notifications"): INVESTIGATE,
    ("GET", "/notifications/replay"): INVESTIGATE,
    ("GET", "/operations"): INVESTIGATE,
    ("GET", "/exports/incidents"): INVESTIGATE,
    ("GET", "/exports/incidents/ecs"): INVESTIGATE,
    ("GET", "/release-witness"): INVESTIGATE,
    ("GET", "/admin-actions"): INVESTIGATE,
    ("GET", "/connectors"): INVESTIGATE,
    ("GET", "/history/archive"): INVESTIGATE,
    ("GET", "/history/archive/{artifact}"): INVESTIGATE,
    ("POST", "/jobs"): SUBMIT,
    ("POST", "/jobs/{job}/cancel"): SUBMIT,
    ("POST", "/transfers"): SUBMIT,
    ("POST", "/transfers/cloud"): SUBMIT,
    ("GET", "/transfers/{job}"): SUBMIT,
    ("POST", "/transfers/{job}/release"): SUBMIT,
    ("POST", "/transfers/{job}/connector-options"): SUBMIT,
    ("POST", "/transfers/{job}/delegate"): SUBMIT,
    ("POST", "/transfers/{job}/reconcile"): SUBMIT,
    ("POST", "/connectors/{identifier}/enroll"): DEVICE,
    ("POST", "/connectors/{identifier}/heartbeat"): DEVICE,
    ("GET", "/connectors/{identifier}/deliveries/{job}"): DEVICE,
    ("POST", "/connectors/{identifier}/deliveries/{job}"): DEVICE,
    ("POST", "/connectors/{identifier}/deliveries/{job}/observation"): DEVICE,
}
BODIES = {
    "/organization": {"name": "Synthetic tenant"},
    "/organization/inspection": {"profile": "rs-enterprise-exact-v1", "expected_revision": 9999},
    "/members/{target}": {"role": "ANALYST", "enabled": True},
    "/incident-filters": {"name": "Synthetic", "remove": True},
    "/incidents/{job}": {"expected_revision": 1},
    "/release-policy/proposals": {"allow": True, "base_revision": 9999, "seen_action": 0},
    "/release-policy/proposals/{proposal}/decision": {"approved": True, "seen_action": 0},
    "/connectors": {"label": "Synthetic", "kind": "BROWSER"},
    "/transfers/{job}/delegate": {"connector_id": ID, "destination": "fixture", "operation": "OBJECT_PUBLISH"},
    "/transfers/cloud": {"object_id": ID, "version": "1", "size": 1, "sha256": "a" * 64},
}
WORDS = {"{kind}": "cdc", "{enabled}": "enable"}


def operations(app):
    return {(method, route.path.removeprefix(PREFIX)) for route in app.routes if isinstance(route, APIRoute)
            for method in route.methods}


@pytest.fixture
def world(tenants, system, tmp_path, monkeypatch):
    tenant, other, _, _, _, login = tenants
    db, actors = system[1], system[2]
    frontend = tmp_path / "frontend"
    (frontend / "assets").mkdir(parents=True)
    (frontend / "enterprise.html").write_text("<!doctype html>", encoding="utf-8")
    with db.transaction() as s:
        known = s.scalars(select(FederatedIdentity)).first()
        s.add(Membership(tenant_id=tenant, user_id=actors["employee"].id, role="OPERATOR"))
        s.flush()
        s.add(FederatedIdentity(tenant_id=tenant, issuer=known.issuer, subject="operator", user_id=actors["employee"].id))
    custody, _ = signer(1)
    witness_signer, witness_private = signer(1)

    def release(flow):
        path = tmp_path / (flow.tenant + ".db")
        fresh = not path.exists()
        witness = CheckpointWitness(path, flow.tenant, custody.public, (), witness_signer.active, witness_private.sign)
        service = TenantRelease(flow, custody, ReleaseTrust(witness, (witness_signer.active,)))
        if fresh:
            witness.initialize(service.anchor())
        return service

    def enter(where, subject):
        return login(where, subject, release, connectors_enabled=True, structured_enabled=True, frontend=frontend,
                     connector_routes={ID: Route("OBJECT_PUBLISH", "fixture", tmp_path / "published")},
                     cloud_source=SimpleNamespace(namespace="synthetic", capture=lambda *_: b"x"),
                     archive=SimpleNamespace(tenant=where, index=lambda: [], capture=lambda _: (
                         SimpleNamespace(id=ID, sha256=sha256(b"x").hexdigest()), b"x")))

    return {role: enter(tenant, subject) for role, subject in SUBJECT.items()} | {"stranger": enter(other, "analyst")}


def ask(client, method, path, *, cookies=True, headers=None):
    url = re.sub(r"\{\w+\}", lambda part: WORDS.get(part[0], ID), path)
    options = {"headers": {"Idempotency-Key": str(uuid4())} | (headers or {})}
    if path in BODIES and method != "GET":
        options["json"] = BODIES[path]
    elif method == "POST":
        options["content"] = b"x"
        options["headers"]["Content-Type"] = "application/octet-stream"
    if path == "/assets":
        options["params"] = {"label": "Synthetic " + str(uuid4())}
    kept = dict(client.cookies)
    if not cookies:
        client.cookies.clear()
    try:
        return client.request(method, url if path.startswith(("/health", "/enterprise")) else PREFIX + url, **options)
    finally:
        client.cookies.clear()
        for name, value in kept.items():
            client.cookies.set(name, value)


def refusal(response):
    return response.status_code, response.json()["error"]["code"]


def declared(kind):
    """Every operation of one kind of rule. Signing out ends the session of the client, so it runs last."""
    return sorted((operation for operation, rule in RULES.items() if kind(rule)), key=lambda item: item == ("POST", "/logout"))


def test_every_route_has_a_rule_and_an_undeclared_route_is_noticed(world):
    app = world["TENANT_ADMIN"].app
    assert operations(app) == set(RULES), "write the intended rule of the new route into RULES"
    other = {(type(route).__name__, route.path) for route in app.routes if not isinstance(route, APIRoute)}
    assert other == {("Mount", "/assets")}, "a route that is not a plain operation needs its own check"
    app.get(PREFIX + "/undeclared")(lambda: {})
    assert operations(app) - set(RULES) == {("GET", "/undeclared")}


def test_each_role_gets_exactly_the_routes_its_rule_names(world):
    for method, path in declared(lambda rule: isinstance(rule, set)):
        for role in ROLES:
            response = ask(world[role], method, path)
            if role in RULES[method, path]:
                assert response.status_code not in (401, 403, 405), (role, method, path, response.text)
            else:
                assert refusal(response) == (403, "TENANT_ACCESS_DENIED"), (role, method, path)


def test_strangers_and_other_tenants_get_nothing(world):
    foreign = dict(world["stranger"].cookies)
    for method, path in declared(lambda rule: rule != PUBLIC):
        response = ask(world["TENANT_ADMIN"], method, path, cookies=False)
        assert response.status_code == 401, (method, path)
        if RULES[method, path] != DEVICE:
            borrowed = ask(world["OPERATOR"], method, path, cookies=False,
                           headers={"Cookie": "; ".join(f"{name}={value}" for name, value in foreign.items())})
            assert borrowed.status_code == 401, (method, path)


def test_a_device_route_ignores_a_signed_in_person(world):
    for method, path in declared(lambda rule: rule == DEVICE):
        for role in ROLES:
            assert refusal(ask(world[role], method, path)) == (401, "CONNECTOR_AUTHENTICATION_REQUIRED"), (role, method, path)


def test_every_change_needs_a_csrf_token_and_the_right_origin(world):
    changes = declared(lambda rule: isinstance(rule, set))
    for method, path in changes:
        if method == "GET":
            continue
        for headers in ({"X-CSRF-Token": "wrong"}, {"Origin": "https://other.example.test"}):
            response = ask(world["TENANT_ADMIN"], method, path, headers=headers)
            assert response.status_code == 403 and refusal(response)[1] in ("CSRF_INVALID", "ORIGIN_REJECTED"), (method, path, response.text)
