"""Isolated OIDC authorization-code flow with PKCE and tenant-scoped opaque sessions."""

import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from hashlib import sha256
import hmac
from http.client import HTTPSConnection
import json
import re
import secrets
from types import MappingProxyType
from urllib.parse import urlencode, urlsplit

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from sqlalchemy import ForeignKeyConstraint, Index, String, delete
from sqlalchemy.orm import Mapped, mapped_column

from .auth import csrf_for, digest
from .db import Base, UTCDateTime, now
from .enterprise_jobs import Organization, ROLES
from .errors import DomainError


ATTEMPT_SECONDS = 300
IAT_LEEWAY_SECONDS = 30  # an identity provider whose clock runs slightly ahead. Expiry gets no leeway.
SESSION_SECONDS = 1800
_SECRET = re.compile(r"[A-Za-z0-9_-]{43}")
_CSRF = re.compile(r"[a-f0-9]{64}")
_MAX_TOKEN = 16384


class FederatedIdentity(Base):
    __tablename__ = "enterprise_federated_identities"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    issuer: Mapped[str] = mapped_column(String(512), primary_key=True)
    subject: Mapped[str] = mapped_column(String(255), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36))
    __table_args__ = (ForeignKeyConstraint(("tenant_id", "user_id"),
                                           ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),)


class OidcAttempt(Base):
    __tablename__ = "enterprise_oidc_attempts"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    state_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    configuration_digest: Mapped[str] = mapped_column(String(64))
    nonce_digest: Mapped[str] = mapped_column(String(64))
    verifier_digest: Mapped[str] = mapped_column(String(64))
    expires_at = mapped_column(UTCDateTime(), nullable=False)
    __table_args__ = (Index("ix_enterprise_oidc_expiry", "tenant_id", "expires_at"),)


class EnterpriseSession(Base):
    __tablename__ = "enterprise_sessions"
    tenant_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    token_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(36))
    csrf_digest: Mapped[str] = mapped_column(String(64))
    expires_at = mapped_column(UTCDateTime(), nullable=False)
    __table_args__ = (ForeignKeyConstraint(("tenant_id", "user_id"),
                                           ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
                      Index("ix_enterprise_session_expiry", "tenant_id", "expires_at"))


def _https(value):
    url = urlsplit(value)
    if (type(value) is not str or not value.isascii() or any(ord(char) <= 32 for char in value)
            or url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.query or url.fragment or "\\" in value):
        raise ValueError("OIDC endpoints must be fixed HTTPS URLs")
    return url


@dataclass(frozen=True)
class OidcConfig:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    client_id: str
    application_origin: str
    keys: Mapping[str, RSAPublicKey] = field(repr=False)

    def __post_init__(self):
        issuer = _https(self.issuer)
        if any(_https(endpoint).netloc != issuer.netloc for endpoint in (self.authorization_endpoint, self.token_endpoint)):
            raise ValueError("OIDC endpoints must share the pinned issuer origin")
        if _https(self.application_origin).path or not 1 <= len(self.client_id) <= 256:
            raise ValueError("Invalid OIDC client configuration")
        if not 1 <= len(self.keys) <= 32 or any(not 1 <= len(kid) <= 128 or not isinstance(key, RSAPublicKey)
                                                or key.key_size < 2048 for kid, key in self.keys.items()):
            raise ValueError("OIDC requires pinned RSA signing keys of at least 2048 bits")
        object.__setattr__(self, "keys", MappingProxyType(dict(self.keys)))

    @property
    def redirect_uri(self):
        return self.application_origin + "/api/v1/enterprise/auth/oidc/callback"

    @property
    def binding(self):
        return digest(json.dumps([self.issuer, self.client_id, self.token_endpoint, self.redirect_uri], separators=(",", ":")))


@dataclass(frozen=True)
class AuthorizationStart:
    authorization_url: str = field(repr=False)
    browser_binding: str = field(repr=False)


@dataclass(frozen=True)
class ScopedSession:
    tenant_id: str
    user_id: str
    role: str
    token: str = field(repr=False)
    csrf: str = field(repr=False)


def exchange_public_client(config: OidcConfig, code: str, verifier: str) -> str:
    url = _https(config.token_endpoint)
    client = HTTPSConnection(url.hostname, url.port or 443, timeout=5)
    try:
        body = urlencode(dict(grant_type="authorization_code", code=code, code_verifier=verifier,
                              redirect_uri=config.redirect_uri, client_id=config.client_id))
        client.request("POST", url.path or "/", body=body, headers={"Content-Type": "application/x-www-form-urlencoded",
                                                                    "Accept": "application/json"})
        with client.getresponse() as response:
            if response.status != 200:
                raise ValueError("OIDC exchange rejected")
            payload = response.read(_MAX_TOKEN + 1)
        if len(payload) > _MAX_TOKEN:
            raise ValueError("OIDC response too large")
        token = json.loads(payload)["id_token"]
        if type(token) is not str:
            raise ValueError("Invalid ID token")
        return token
    except Exception:
        raise DomainError("OIDC_EXCHANGE_FAILED", 401) from None
    finally:
        client.close()


def verify_token(config: OidcConfig, token: str, nonce_digest: str) -> str:
    try:
        import jwt
    except ImportError:
        raise DomainError("OIDC_UNAVAILABLE", 503) from None
    try:
        if type(token) is not str or not token.isascii() or len(token) > _MAX_TOKEN:
            raise ValueError("Invalid ID token")
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or any(key in header for key in ("jku", "x5u", "crit")):
            raise ValueError("Unexpected ID token header")
        claims = jwt.decode(token, key=config.keys[header["kid"]], algorithms=["RS256"], audience=config.client_id,
                            issuer=config.issuer, options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"],
                                                           "verify_iat": False})
        if (type(claims["iat"]) is not int or type(claims["exp"]) is not int
                or not -IAT_LEEWAY_SECONDS <= now().timestamp() - claims["iat"] <= ATTEMPT_SECONDS
                or ("azp" in claims and claims["azp"] != config.client_id)
                or (isinstance(claims["aud"], list) and len(claims["aud"]) > 1 and claims.get("azp") != config.client_id)
                or type(claims["nonce"]) is not str or not hmac.compare_digest(digest(claims["nonce"]), nonce_digest)
                or not isinstance(claims["sub"], str) or not 0 < len(claims["sub"]) <= 255 or "\x00" in claims["sub"]):
            raise ValueError("ID token scope mismatch")
        return claims["sub"]
    except Exception:
        raise DomainError("OIDC_ID_TOKEN_INVALID", 401) from None


def _require_token(token):
    if type(token) is not str or not _SECRET.fullmatch(token):
        raise DomainError("AUTHENTICATION_REQUIRED", 401)


class OidcFlow:
    """Internal entry point. Browser adapter must keep binding cookies HttpOnly/Secure/SameSite=Lax."""

    def __init__(self, jobs, limiter, tenant: str, config: OidcConfig,
                 exchange: Callable[[OidcConfig, str, str], str] = exchange_public_client):
        self.jobs, self.limiter, self.tenant, self.config, self.exchange = jobs, limiter, tenant, config, exchange

    def begin(self, origin: str, peer: str) -> AuthorizationStart:
        if origin != self.config.application_origin:
            raise DomainError("ORIGIN_REJECTED", 403)
        state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
        # Before identity is known, admission is bounded by the network and global limits. Tenant buckets are not spent.
        self.limiter.admit_peer(peer, self.tenant)
        challenge = base64.urlsafe_b64encode(sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            if s.get(Organization, self.tenant) is None:
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            s.execute(delete(OidcAttempt).where(OidcAttempt.tenant_id == self.tenant, OidcAttempt.expires_at <= now()))
            s.add(OidcAttempt(tenant_id=self.tenant, state_digest=digest(state), configuration_digest=self.config.binding,
                              nonce_digest=digest(nonce), verifier_digest=digest(verifier),
                              expires_at=now() + timedelta(seconds=ATTEMPT_SECONDS)))
        query = urlencode(dict(response_type="code", client_id=self.config.client_id, scope="openid",
                               redirect_uri=self.config.redirect_uri, state=state, nonce=nonce,
                               code_challenge=challenge, code_challenge_method="S256"))
        return AuthorizationStart(self.config.authorization_endpoint + "?" + query, verifier)

    def complete(self, state: str, code: str, browser_binding: str, *, peer: str) -> ScopedSession:
        if any(type(value) is not str or not _SECRET.fullmatch(value) for value in (state, browser_binding)) \
                or type(code) is not str or not 0 < len(code) <= 2048:
            raise DomainError("OIDC_STATE_INVALID", 401)
        self.limiter.admit_peer(peer, self.tenant)
        # Consume the matching state before the network operation. A failed exchange is never replayed.
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            nonce = s.scalar(delete(OidcAttempt).where(
                OidcAttempt.tenant_id == self.tenant, OidcAttempt.state_digest == digest(state),
                OidcAttempt.configuration_digest == self.config.binding, OidcAttempt.verifier_digest == digest(browser_binding),
                OidcAttempt.expires_at > now()).returning(OidcAttempt.nonce_digest))
            if nonce is None:
                raise DomainError("OIDC_STATE_INVALID", 401)
        subject = verify_token(self.config, self.exchange(self.config, code, browser_binding), nonce)
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            self._member(s, subject)
        self.limiter.admit_identity(account="oidc-subject:" + digest(self.config.issuer + "\x00" + subject),
                                    tenant=self.tenant, device=None)
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            if not self.jobs._tenant_lock(s, self.tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            identity, role = self._member(s, subject)
            token = secrets.token_urlsafe(32)
            csrf = csrf_for(token)
            s.execute(delete(EnterpriseSession).where(EnterpriseSession.tenant_id == self.tenant, EnterpriseSession.expires_at <= now()))
            s.add(EnterpriseSession(tenant_id=self.tenant, user_id=identity.user_id, token_digest=digest(token),
                                    csrf_digest=digest(csrf), expires_at=now() + timedelta(seconds=SESSION_SECONDS)))
            return ScopedSession(self.tenant, identity.user_id, role, token, csrf)

    def _member(self, s, subject):
        identity = s.get(FederatedIdentity, (self.tenant, self.config.issuer, subject))
        if identity is None:
            raise DomainError("TENANT_ACCESS_DENIED", 403)
        return identity, self._role(s, identity.user_id)

    def _role(self, s, user_id):
        return self.jobs._authorize(s, self.tenant, user_id, ROLES)

    def _session(self, s, token, csrf, origin, mutation):
        _require_token(token)
        record = s.get(EnterpriseSession, (self.tenant, digest(token)))
        if record is None or record.expires_at <= now():
            raise DomainError("AUTHENTICATION_REQUIRED", 401)
        if mutation:
            if origin != self.config.application_origin:
                raise DomainError("ORIGIN_REJECTED", 403)
            if type(csrf) is not str or not _CSRF.fullmatch(csrf) or not hmac.compare_digest(record.csrf_digest, digest(csrf)):
                raise DomainError("CSRF_INVALID", 403)
        return record, self._role(s, record.user_id)

    def authenticate(self, token: str, *, csrf=None, origin=None, mutation=False) -> tuple[str, str]:
        _require_token(token)  # a stranger without a session borrows no database connection
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            record, role = self._session(s, token, csrf, origin, mutation)
            return record.user_id, role

    def logout(self, token: str, csrf: str, origin: str) -> None:
        with self.jobs.database.transaction() as s:
            self.jobs._scope(s, self.tenant)
            if not self.jobs._tenant_lock(s, self.tenant):
                raise DomainError("TENANT_ACCESS_DENIED", 403)
            record, _ = self._session(s, token, csrf, origin, True)
            s.delete(record)
