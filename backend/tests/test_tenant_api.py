import base64
from contextlib import contextmanager
from functools import partial
from hashlib import sha256
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, text

from app import enterprise_identity, enterprise_runtime
from app.auth import digest
from app.db import now
from app.enterprise_identity import FederatedIdentity, OidcFlow
from app.enterprise_jobs import JobService, Membership, Organization, Wake
from app.enterprise_limits import SharedRateLimiter
from app.errors import DomainError
from app.job_wake_spool import LocalWakeSpool
from app.private_files import write_exclusive
from app.scan_process import ScanProcess
from app.snapshots import SnapshotStore
from app.tenant_api import BINDING, PREFIX, SESSION, create_tenant_app
from app.tenant_registry import AdminAction, TenantRegistry
from app.tenant_release import PolicyChange

from .test_enterprise_identity import idp  # noqa: F401


def apply_grants(db, s, runtime_role):
    """What the operator runs after the migrations, and again after every upgrade."""
    grants = Path(__file__).resolve().parents[2] / "docker" / "enterprise-runtime-grants.sql"
    schema = db.engine.dialect.identifier_preparer.quote(s.scalar(text("SELECT current_schema()")))
    sql = grants.read_text(encoding="utf-8").replace(':"runtime_role"', runtime_role)
    sql = sql.replace("ON SCHEMA public", f"ON SCHEMA {schema}").replace("public.", f"{schema}.")
    for statement in sql.split(";"):
        if statement.strip():
            s.execute(text(statement))


@pytest.fixture
def tenants(system, tmp_path, idp, monkeypatch):
    _, db, actors, _ = system
    sqlite = db.engine.dialect.name == "sqlite"
    _, config = idp
    first, second = str(uuid4()), str(uuid4())
    admin, analyst = actors["admin"].id, actors["analyst"].id
    reviewer = actors["second"].id
    with db.transaction() as s:
        s.add_all([Organization(id=tenant, name="Synthetic tenant") for tenant in (first, second)])
        s.flush()
        s.add_all([Membership(tenant_id=first, user_id=admin, role="TENANT_ADMIN"),
                   Membership(tenant_id=first, user_id=analyst, role="ANALYST"),
                   Membership(tenant_id=first, user_id=reviewer, role="TENANT_ADMIN"),
                   Membership(tenant_id=second, user_id=analyst, role="TENANT_ADMIN")])
        s.flush()
        s.add_all([FederatedIdentity(tenant_id=first, issuer=config.issuer, subject="admin", user_id=admin),
                   FederatedIdentity(tenant_id=first, issuer=config.issuer, subject="analyst", user_id=analyst),
                   FederatedIdentity(tenant_id=first, issuer=config.issuer, subject="reviewer", user_id=reviewer),
                   FederatedIdentity(tenant_id=second, issuer=config.issuer, subject="analyst", user_id=analyst)])
    runtime = db
    if not sqlite:
        runtime_role = f"rs_tenant_http_{uuid4().hex}"
        with db.transaction() as s:
            s.execute(text(f"CREATE ROLE {runtime_role} NOLOGIN NOSUPERUSER NOBYPASSRLS"))
            apply_grants(db, s, runtime_role)

        class Runtime:
            engine = db.engine

            @contextmanager
            def transaction(self):
                with db.transaction() as session:
                    session.execute(text(f"SET LOCAL ROLE {runtime_role}"))
                    yield session

        runtime = Runtime()
    spool = LocalWakeSpool(tmp_path / "wakes")
    jobs = JobService(runtime, SnapshotStore(tmp_path / "snapshots"), spool, sqlite_test_clock=now if sqlite else None)
    clock = (lambda: now().timestamp()) if sqlite else None
    limiter = SharedRateLimiter(runtime, b"Synthetic tenant HTTP test key" * 2, sqlite_test_clock=clock)
    scratch = tmp_path / "upload"
    scratch.mkdir()
    contexts = {}

    def verify(_config, code, nonce_hash):
        subject, nonce, challenge, verifier = contexts[code]
        assert digest(nonce) == nonce_hash
        assert base64.urlsafe_b64encode(sha256(verifier.encode()).digest()).rstrip(b"=").decode() == challenge
        return subject

    monkeypatch.setattr(enterprise_identity, "verify_token", verify)

    def login(tenant, subject, release_factory=None, *, connectors_enabled=False, connector_routes=None,
              structured_enabled=False, **options):
        flow = OidcFlow(jobs, limiter, tenant, config, lambda _, code, verifier: code if contexts[code][3] == verifier else "invalid")
        release = release_factory(flow) if release_factory else None
        client = TestClient(create_tenant_app(flow, scratch, release=release, connectors_enabled=connectors_enabled,
                                             connector_routes=connector_routes, structured_enabled=structured_enabled, **options),
                            base_url=config.application_origin,
                            follow_redirects=False, raise_server_exceptions=False)
        client.headers["Origin"] = config.application_origin
        started = client.post(PREFIX + "/auth/oidc/start")
        assert "SameSite=lax" in started.headers["set-cookie"].replace("samesite", "SameSite")
        params = parse_qs(urlsplit(started.json()["authorization_url"]).query)
        code = str(uuid4())
        contexts[code] = (subject, params["nonce"][0], params["code_challenge"][0], client.cookies[BINDING])
        result = client.get(PREFIX + "/auth/oidc/callback", params={"state": params["state"][0], "code": code})
        assert result.status_code == 303 and result.headers["location"] == "/enterprise"
        assert SESSION in client.cookies and BINDING not in client.cookies
        assert client.get(PREFIX + "/auth/oidc/callback", params={"state": params["state"][0], "code": code}).status_code == 401
        client.headers["X-CSRF-Token"] = client.get(PREFIX + "/session").json()["csrf_token"]
        return client

    try:
        yield first, second, analyst, spool, jobs, login
    finally:
        if not sqlite:
            with db.transaction() as s:
                s.execute(text(f"DROP OWNED BY {runtime_role}"))
                s.execute(text(f"DROP ROLE {runtime_role}"))


def upload(client, path, data, key=None):
    headers = {"Content-Type": "application/octet-stream"}
    if key:
        headers["Idempotency-Key"] = key
    return client.post(PREFIX + path, content=data, headers=headers)


def test_tenant_administration_checks_role_and_bounds_control_requests(tenants):
    first, second, _, _, _, login = tenants
    admin, analyst, outsider = login(first, "admin"), login(first, "analyst"), login(second, "analyst")
    organization = PREFIX + "/organization"
    assert analyst.patch(organization, json={"name": "Unauthorized"}).status_code == 403
    assert admin.patch(organization, json={"name": "x" * 5000}).status_code == 413
    assert admin.patch(organization, json={"name": "First tenant"}).json()["name"] == "First tenant"
    assert outsider.get(organization).json()["name"] == "Synthetic tenant"


def test_exact_job_incident_revocation_and_cross_tenant_routes(tenants, monkeypatch, tmp_path):
    first, second, analyst_id, spool, jobs, login = tenants
    admin, analyst, outsider = login(first, "admin"), login(first, "analyst"), login(second, "analyst")
    protected = b"Synthetic protected bytes for tenant first"
    asset = upload(admin, "/assets?label=Synthetic", protected).json()
    assert outsider.get(PREFIX + "/assets").json() == []
    key = str(uuid4())
    admitted = upload(admin, "/jobs", protected, key).json()
    assert upload(admin, "/jobs", protected, key).json() == admitted
    assert upload(admin, "/jobs", b"changed", key).status_code == 409
    assert outsider.get(PREFIX + "/jobs/" + admitted["id"]).status_code == 404
    assert len(spool.deliveries()) == 1
    # Dispatch the actual worker command using the fixture's disposable runtime role and spool.
    monkeypatch.setattr(enterprise_runtime, "_services", lambda _: (jobs.database, jobs, spool, None))
    if jobs.database.engine.dialect.name == "sqlite":  # the scan process needs the test clock here
        monkeypatch.setattr(enterprise_runtime, "ScanProcess", partial(ScanProcess, command=(
            sys.executable, "-B", "-m", "tests.scan_child", "real")))
    url = jobs.database.engine.url
    if url.get_backend_name() == "postgresql":  # the scan process refuses a role that can bypass row-level security
        with jobs.database.transaction() as s:
            role = s.scalar(text("SELECT current_user"))
        url = url.update_query_dict({"options": f"{url.query['options']} -crole={role}"})
    write_exclusive(tmp_path / "database-url", url.render_as_string(hide_password=False).encode())
    enterprise_runtime.run("worker-once", {"local_qualification": True, "database_url_file": str(tmp_path / "database-url")})
    assert spool.deliveries() == []
    done = analyst.get(PREFIX + "/jobs/" + admitted["id"]).json()
    assert (done["decision"], done["matched_asset"], done["release_authorized"]) == ("BLOCK", asset["id"], False)
    incident, = analyst.get(PREFIX + "/incidents").json()
    url = PREFIX + "/incidents/" + incident["job_id"]
    assert outsider.get(url + "/timeline").status_code == 404
    assert analyst.patch(url, json={"expected_revision": 1, "state": "INVESTIGATING", "assignee": analyst_id}).status_code == 200
    assert analyst.patch(url, json={"expected_revision": 1, "state": "RESOLVED"}).status_code == 409
    events = analyst.get(PREFIX + "/exports/incidents").json()["events"]
    assert [event["state"] for event in events] == ["INVESTIGATING", "OPEN"]
    assert protected.decode() not in str(events) and outsider.get(PREFIX + "/notifications").json() == []
    assert analyst.get(PREFIX + "/operations").json() == {
        "job_states": {"SUCCEEDED": 1}, "scan_outcomes": {"BLOCK": 1},
        "expired_leases": 0, "incident_states": {"INVESTIGATING": 1},
    }
    assert outsider.get(PREFIX + "/operations").json()["scan_outcomes"] == {}
    assert admin.patch(PREFIX + "/members/" + analyst_id, json={"role": "ANALYST", "enabled": False}).status_code == 200
    assert analyst.get(PREFIX + "/jobs").status_code == 401
    assert admin.patch(PREFIX + "/members/" + analyst_id, json={"role": "ANALYST", "enabled": True}).status_code == 200
    assert analyst.get(PREFIX + "/jobs").status_code == 401
    assert outsider.get(PREFIX + "/jobs").status_code == 200
    assert admin.post("/api/v1/transfers/" + admitted["id"] + "/release").status_code == 404


def test_registry_change_between_worker_scan_and_commit_holds_result(tenants):
    tenant, _, _, spool, jobs, login = tenants
    admin = login(tenant, "admin")
    raw = b"Synthetic retiring asset"
    asset = upload(admin, "/assets?label=Retiring", raw).json()
    item = upload(admin, "/jobs", raw, str(uuid4())).json()
    registry = TenantRegistry(jobs)

    def scan(lease, data):
        found = registry.scan(lease, data)
        assert found.decision == "BLOCK"
        assert admin.post(PREFIX + "/assets/" + asset["id"] + "/retire").status_code == 200
        return found

    spool.deliver(jobs, Wake(tenant, item["id"]), None, scoped_scan=scan)
    done = admin.get(PREFIX + "/jobs/" + item["id"]).json()
    assert (done["decision"], done["matched_asset"]) == ("INDETERMINATE", None)
    assert admin.get(PREFIX + "/incidents").json() == []


def test_escalation_and_saved_filters_are_scoped_and_revision_checked(tenants):
    tenant, other, _, spool, jobs, login = tenants
    admin, analyst, outsider = login(tenant, "admin"), login(tenant, "analyst"), login(other, "analyst")
    protected = b"Synthetic escalation"
    assert upload(admin, "/assets?label=Synthetic", protected).status_code == 201
    job = upload(admin, "/jobs", protected, str(uuid4())).json()["id"]
    spool.deliver(jobs, Wake(tenant, job), None, scoped_scan=TenantRegistry(jobs).scan)
    filters = PREFIX + "/incident-filters"
    feed = PREFIX + "/incidents?saved=Escalated"
    assert analyst.post(filters, json={"name": "Escalated", "escalated": True}).status_code == 200
    assert analyst.get(feed).json() == [] and outsider.get(feed).status_code == 404
    assert admin.get(feed).status_code == 404
    url = PREFIX + "/incidents/" + job
    assert analyst.patch(url, json={"expected_revision": 1, "escalation": True}).json()["escalated"]
    assert analyst.get(feed).json()[0]["job_id"] == job
    assert analyst.get(url + "/timeline").json()[-1]["action"] == "ESCALATE"
    assert analyst.patch(url, json={"expected_revision": 2, "escalation": False}).status_code == 403
    assert admin.patch(url, json={"expected_revision": 1, "escalation": False}).status_code == 409
    assert not admin.patch(url, json={"expected_revision": 2, "escalation": False}).json()["escalated"]
    assert analyst.get(feed).json() == []
    first = analyst.get(PREFIX + "/notifications/replay?after=0").json()
    assert [item["action"] for item in first["events"]] == ["OPEN", "ESCALATE", "CLEAR_ESCALATION"]
    assert analyst.get(PREFIX + f"/notifications/replay?after={first['cursor']}").json()["events"] == []
    assert outsider.get(PREFIX + "/notifications/replay?after=0").json()["events"] == []
    assert outsider.get(PREFIX + f"/notifications/replay?after={first['cursor']}").status_code == 409
    export = analyst.get(PREFIX + "/exports/incidents/ecs").json()
    assert export[0]["organization"]["id"] == tenant and "actor" not in export[0]
    assert analyst.get(PREFIX + "/operations/metrics").status_code == 403
    metrics = admin.get(PREFIX + "/operations/metrics").json()
    assert metrics["scope"] == "process" and "tenant_id" not in str(metrics)
    assert any(entry["operation"] == "scan" and entry["result"] == "block" for entry in metrics["measurements"])


def test_historical_profile_matches_only_an_explicit_current_tenant_commitment(tenants):
    from types import SimpleNamespace
    import json

    from app.crypto import CHUNK_SIZE, PROFILE_ID, fingerprint_bytes
    from app.tenant_history_match import select_profile

    tenant, other, analyst_id, spool, jobs, login = tenants
    admin = login(tenant, "admin")
    protected = b"Synthetic" * 512
    asset = upload(admin, "/assets?label=Historical", protected).json()
    user = admin.get(PREFIX + "/session").json()["user_id"]
    version = str(uuid4())
    fingerprint = fingerprint_bytes(protected)
    manifest = fingerprint.manifest
    rows = {
        "registry-history": [
            {"table": "assets", "row": dict(id=asset["id"], retired=False, synthetic=False, current_version=1)},
            {"table": "asset_versions", "row": dict(id=version, asset_id=asset["id"], number=1, profile_id=PROFILE_ID,
                                                   chunk_count=manifest.chunk_count, file_size=len(protected),
                                                   file_sha256=manifest.file_sha256, merkle_root=manifest.merkle_root)},
        ],
        "fingerprint-history": [{"table": "asset_chunks", "row": chunk.to_dict() | {"version_id": version}}
                                for chunk in fingerprint.chunks],
    }
    archive = SimpleNamespace(tenant=tenant, id=str(uuid4()),
                              artifacts={kind: SimpleNamespace(id=kind, kind=kind) for kind in rows},
                              capture=lambda kind: (None, "\n".join(json.dumps(row) for row in rows[kind]).encode()))
    with pytest.raises(DomainError):
        select_profile(jobs, other, user, archive, asset["id"], version, True)
    with pytest.raises(DomainError):
        select_profile(jobs, tenant, analyst_id, archive, asset["id"], version, True)

    def scan():
        item = upload(admin, "/jobs", b"x" * CHUNK_SIZE + protected, str(uuid4())).json()
        spool.deliver(jobs, Wake(tenant, item["id"]), None, scoped_scan=TenantRegistry(jobs).scan)
        return admin.get(PREFIX + "/jobs/" + item["id"]).json()

    assert scan()["decision"] == "ALLOW"
    select_profile(jobs, tenant, user, archive, asset["id"], version, True)
    blocked = scan()
    assert (blocked["decision"], blocked["legacy_version"]) == ("BLOCK", version)

    # One administrator cannot switch the comparison off while release is allowed.
    def decided(allow, revision):
        with jobs.database.transaction() as s:
            jobs._scope(s, tenant)
            s.add(PolicyChange(tenant_id=tenant, id=str(uuid4()), requested_by=user, decided_by=analyst_id, base_revision=revision - 1,
                               revision=revision, allow=allow, status="APPROVED", expires_at=now()))

    decided(True, 1)
    with pytest.raises(DomainError, match="HOLD_RELEASE_BEFORE_PROFILE_CHANGE"):
        select_profile(jobs, tenant, user, archive, asset["id"], version, False)
    assert scan()["decision"] == "BLOCK"
    decided(False, 2)
    select_profile(jobs, tenant, user, archive, asset["id"], version, False)
    assert scan()["decision"] == "ALLOW"
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        rows = s.scalars(select(AdminAction).where(AdminAction.target == asset["id"]).order_by(AdminAction.occurred_at)).all()
        assert [(row.action, row.actor) for row in rows] == [
            ("ASSET_PROTECTED", user), ("HISTORY_PROFILE_ENABLED", user), ("HISTORY_PROFILE_DISABLED", user)]


def test_tenant_structured_worker_keeps_new_indicators_and_derived_matches_scoped(tenants):
    from random import Random

    from .test_source_fingerprints import ORIGINAL, RENAMED

    tenant, other, _, spool, jobs, login = tenants
    admin = login(tenant, "admin", structured_enabled=True)
    analyst = login(tenant, "analyst", structured_enabled=True)
    outsider = login(other, "analyst", structured_enabled=True)
    token = b"RSC1-JI5F6XUJIFQDG4KSGQCXWEFMIY"
    plain = b"Private synthetic text for registry matching." * 4
    for client in (admin, outsider):
        assert upload(client, "/assets?label=Local", plain if client is admin else b"other tenant bytes").status_code == 201
    marker = upload(admin, "/assets?label=Marker", token).json()
    path = f"/assets/{marker['id']}/indicator/canary"
    assert upload(analyst, path, token).status_code == 403
    assert upload(admin, path, token[:-1] + b"A").status_code == 409
    assert upload(admin, path, token).json()["ready"]
    source = upload(admin, "/assets?label=Python", ORIGINAL).json()
    assert upload(admin, f"/assets/{source['id']}/indicator/python", ORIGINAL).json()["ready"]
    raw = Random(27).randbytes(8192)
    byte_asset = upload(admin, "/assets?label=Byte-fragments", raw).json()
    assert upload(admin, f"/assets/{byte_asset['id']}/indicator/winnowing", raw).json()["ready"]
    for client in (admin, outsider):
        revision = client.get(PREFIX + "/organization").json()["registry_revision"]
        response = client.post(PREFIX + "/organization/inspection", json={
            "expected_revision": revision, "profile": "rs-enterprise-structured-v2",
        })
        assert response.status_code == 200

    def scan(client, tenant_id, data):
        job = upload(client, "/jobs", data, str(uuid4())).json()["id"]
        spool.deliver(jobs, Wake(tenant_id, job), None, scoped_scan=TenantRegistry(jobs).scan)
        return client.get(PREFIX + "/jobs/" + job).json()

    encoded = base64.b64encode(plain.hex().encode())
    detected = scan(admin, tenant, encoded)
    assert detected["decision"] == "BLOCK"
    assert [item["transform"] for item in detected["view_lineage"]] == [None, "rs-base64-v1", "rs-hex-v1"]
    disguised = b"Marker " + token[:15] + b" " + token[15:]
    report = scan(admin, tenant, disguised)
    assert report["matched_asset"] == marker["id"] and len(report["view_id"]) == 64
    assert scan(outsider, other, disguised)["decision"] == "ALLOW"
    assert scan(admin, tenant, b"%PDF-1.7 synthetic")["decision"] == "INDETERMINATE"
    assert scan(admin, tenant, RENAMED)["matched_asset"] == source["id"]
    assert scan(outsider, other, RENAMED)["decision"] == "ALLOW"
    shifted = b"offset" + raw[:4000] + b"edit" + raw[4004:]
    assert scan(admin, tenant, shifted)["matched_asset"] == byte_asset["id"]
    assert scan(outsider, other, shifted)["decision"] == "ALLOW"
    actor = admin.get(PREFIX + "/session").json()["user_id"]
    legacy_worker_result = jobs.admit(tenant, actor, uuid4(), b"synthetic public work").wake
    lease = jobs.claim(legacy_worker_result)
    jobs.finish(lease, "ALLOW")
    assert admin.get(PREFIX + "/jobs/" + legacy_worker_result.job_id).json()["decision"] == "INDETERMINATE"


def test_a_failed_sign_in_returns_to_the_page_with_a_fixed_reason(tenants, monkeypatch):
    client = tenants[5](tenants[0], "analyst")
    callback, browser = PREFIX + "/auth/oidc/callback", {"Accept": "text/html,application/xhtml+xml"}
    outside = "https://outside.example/"
    session = client.cookies[SESSION]

    def back(params):
        answer = client.get(callback, params=params, headers=browser)
        assert answer.status_code == 303 and "set-cookie" not in answer.headers and not answer.content
        return answer.headers["location"]

    # Nothing that the caller sends is part of the address, and the address is always on this site.
    for params in ({"error": "access_denied", "error_description": outside}, {"state": outside, "code": outside}, {"sign_in": outside},
                   {"redirect_uri": outside}, {"next": "//outside.example"}, {"iss": outside, "state": "a", "code": "b"}, {}):
        assert back(params) == "/enterprise?sign_in=failed", params
    for code, status, word in (("TENANT_ACCESS_DENIED", 403, "not_a_member"), ("ENTERPRISE_RATE_LIMIT", 429, "busy"),
                               ("OIDC_UNAVAILABLE", 503, "unavailable"), ("OIDC_EXCHANGE_FAILED", 401, "failed"),
                               (outside, 401, "failed")):
        def refuse(*_args, **_kwargs):
            raise DomainError(code, status)

        monkeypatch.setattr(OidcFlow, "complete", refuse)
        assert back({"state": "a", "code": "b"}) == "/enterprise?sign_in=" + word
        # A program that asks for no page still gets the status and the code.
        plain = client.get(callback, params={"state": "a", "code": "b"})
        assert (plain.status_code, plain.json()["error"]["code"]) == (status, code)
    assert client.cookies[SESSION] == session and client.get(PREFIX + "/session").status_code == 200
