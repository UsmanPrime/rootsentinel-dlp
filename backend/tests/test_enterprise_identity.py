from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric import rsa
import pytest

from app import enterprise_identity as identity
from app.auth import digest
from app.db import now
from app.enterprise_identity import FederatedIdentity, OidcConfig, OidcFlow
from app.enterprise_jobs import JobService, Membership, Organization
from app.enterprise_limits import SharedRateLimiter
from app.errors import DomainError
from app.snapshots import SnapshotStore

from .test_enterprise_jobs import Publisher


@pytest.fixture
def idp():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    config = OidcConfig("https://idp.example", "https://idp.example/authorize", "https://idp.example/token",
                        "gateway", "https://application.example", {"key-id": private.public_key()})
    return private, config


def test_oidc_state_is_one_use_and_session_remains_tenant_scoped(system, tmp_path, idp, monkeypatch):
    _, db, actors, _ = system
    if db.engine.dialect.name != "sqlite":
        pytest.skip("Use an independently configured PostgreSQL runtime role for identity integration")
    _, config = idp
    tenant, other, user = str(uuid4()), str(uuid4()), actors["employee"].id
    with db.transaction() as s:
        s.add_all([Organization(id=item, name="Synthetic") for item in (tenant, other)])
        s.flush()
        s.add(Membership(tenant_id=tenant, user_id=user, role="OPERATOR"))
        s.flush()
        s.add(FederatedIdentity(tenant_id=tenant, issuer=config.issuer, subject="mapped-subject", user_id=user))
    jobs = JobService(db, SnapshotStore(tmp_path / "identity-jobs"), Publisher(), sqlite_test_clock=now)
    limiter = SharedRateLimiter(db, b"Synthetic identity rate key" * 2, sqlite_test_clock=lambda: now().timestamp())
    calls = []

    def exchange(_config, code, verifier):
        calls.append((code, verifier))
        return "synthetic-token"

    flow = OidcFlow(jobs, limiter, tenant, config, exchange)
    start = flow.begin(config.application_origin, "192.0.2.10")
    query = parse_qs(urlsplit(start.authorization_url).query)
    assert query["code_challenge_method"] == ["S256"] and query["code_challenge"] != [start.browser_binding]

    def verified(_config, token, nonce):
        assert token == "synthetic-token" and nonce == digest(query["nonce"][0])
        return "mapped-subject"

    monkeypatch.setattr(identity, "verify_token", verified)
    peer = "192.0.2.10"
    with pytest.raises(DomainError, match="OIDC_STATE_INVALID"):
        flow.complete(query["state"][0], "synthetic-code", "A" * 43, peer=peer)
    assert not calls
    session = flow.complete(query["state"][0], "synthetic-code", start.browser_binding, peer=peer)
    with pytest.raises(DomainError, match="OIDC_STATE_INVALID"):
        flow.complete(query["state"][0], "synthetic-code", start.browser_binding, peer=peer)
    assert len(calls) == 1 and flow.authenticate(session.token) == (user, "OPERATOR")
    other_flow = OidcFlow(jobs, limiter, other, config, exchange)
    with pytest.raises(DomainError, match="AUTHENTICATION_REQUIRED"):
        other_flow.authenticate(session.token)
    with pytest.raises(DomainError, match="ORIGIN_REJECTED"):
        flow.authenticate(session.token, mutation=True, csrf=session.csrf, origin="https://unrelated.example")
    flow.logout(session.token, session.csrf, config.application_origin)
    with pytest.raises(DomainError, match="AUTHENTICATION_REQUIRED"):
        flow.authenticate(session.token)


def test_real_jwt_rejects_wrong_issuer_audience_nonce_and_authorized_party(idp):
    jwt = pytest.importorskip("jwt", exc_type=ModuleNotFoundError)
    private, config = idp
    issued = int(now().timestamp())
    claims = dict(iss=config.issuer, aud=config.client_id, iat=issued, exp=issued + 60, sub="subject", nonce="synthetic")

    def token(values):
        return jwt.encode(values, private, algorithm="RS256", headers={"kid": "key-id"})

    assert identity.verify_token(config, token(claims), digest("synthetic")) == "subject"
    for changed in ({"iss": "https://unrelated.example"}, {"aud": "wrong-audience"}, {"nonce": "wrong"},
                    {"aud": [config.client_id, "another-client"], "azp": "another-client"}):
        with pytest.raises(DomainError, match="OIDC_ID_TOKEN_INVALID"):
            identity.verify_token(config, token(claims | changed), digest("synthetic"))


def test_issue_time_has_a_small_leeway_and_expiry_has_none(idp):
    jwt = pytest.importorskip("jwt", exc_type=ModuleNotFoundError)
    private, config = idp

    def verify(issued, expires):
        stamp = int(now().timestamp())
        claims = dict(iss=config.issuer, aud=config.client_id, iat=stamp + issued, exp=stamp + expires, sub="subject", nonce="synthetic")
        token = jwt.encode(claims, private, algorithm="RS256", headers={"kid": "key-id"})
        return identity.verify_token(config, token, digest("synthetic"))

    assert verify(20, 60) == "subject"
    for issued, expires in ((45, 90), (-60, -1), (20, 0), (-400, 60)):
        with pytest.raises(DomainError, match="OIDC_ID_TOKEN_INVALID"):
            verify(issued, expires)
