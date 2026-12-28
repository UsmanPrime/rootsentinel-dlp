"""Buckets that belong to a tenant or a device may only be spent by callers that proved who they are."""
from contextlib import suppress
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.enterprise_limits import MAX_BUCKETS, Limits, RateBucket, SharedRateLimiter
from app.errors import DomainError
from app.managed_connectors import ManagedConnectors
from app.tenant_api import PREFIX

from .test_connector_delivery import connector_delivery  # noqa: F401
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401

WRONG = "Bearer " + "A" * 43


@pytest.fixture
def connector(tenants, monkeypatch):
    tenant, _, _, _, jobs, login = tenants
    # Counts start again each minute. These tests compare counts, so all of a test happens in the minute it started in.
    read, minute = SharedRateLimiter._window, []
    monkeypatch.setattr(SharedRateLimiter, "_window", lambda self, s: minute[0] if minute else minute.append(read(self, s)) or minute[0])
    flows = []
    admin = login(tenant, "admin", lambda flow: flows.append(flow), connectors_enabled=True)
    invite = admin.post(PREFIX + "/connectors", json={"label": "Synthetic", "kind": "BROWSER"}).json()
    return flows[0], ManagedConnectors(flows[0]), invite["id"], "Bearer " + invite["enrollment_code"], jobs


def hits(flow, *parts):
    with flow.jobs.database.transaction() as s:
        return s.scalar(select(RateBucket.hits).where(RateBucket.key == flow.limiter._key(*parts))) or 0


def test_failed_device_calls_spend_only_the_peer_bucket(connector):
    flow, connectors, identifier, code, _ = connector
    before = hits(flow, "tenant", flow.tenant)
    for attempt in range(20):
        with pytest.raises(DomainError, match="CONNECTOR_AUTHENTICATION_REQUIRED"):
            connectors.device(identifier, WRONG, enroll=attempt % 2 == 0, peer="192.0.2.7")
    assert hits(flow, "tenant", flow.tenant) == before
    assert hits(flow, "device", flow.tenant, identifier) == 0
    assert hits(flow, "network", "192.0.2.7") == 20
    # The real device, behind another address, is not affected by the flood.
    accepted = connectors.device(identifier, code, enroll=True, peer="192.0.2.8")
    connectors.device(identifier, "Bearer " + accepted["credential"], enroll=False, peer="192.0.2.8")
    assert hits(flow, "device", flow.tenant, identifier) == 2
    assert hits(flow, "tenant", flow.tenant) == before + 2


def test_floods_and_authenticated_devices_are_still_limited(connector):
    flow, connectors, identifier, code, _ = connector
    credential = "Bearer " + connectors.device(identifier, code, enroll=True, peer="192.0.2.8")["credential"]
    flow.limiter.limits = Limits(network=4)
    for _ in range(4):
        with pytest.raises(DomainError, match="AUTHENTICATION_REQUIRED"):
            connectors.device(identifier, WRONG, enroll=False, peer="192.0.2.9")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        connectors.device(identifier, WRONG, enroll=False, peer="192.0.2.9")
    flow.limiter.limits = Limits(device=3, account=100)
    connectors.device(identifier, credential, enroll=False, peer="192.0.2.10")
    connectors.device(identifier, credential, enroll=False, peer="192.0.2.11")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        connectors.device(identifier, credential, enroll=False, peer="192.0.2.12")
    flow.limiter.limits = Limits(global_=1)
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        connectors.device(identifier, WRONG, enroll=False, peer="192.0.2.13")


def test_sign_in_starts_and_bad_callbacks_do_not_spend_the_tenant_bucket(connector):
    flow, _, _, _, _ = connector
    before = hits(flow, "tenant", flow.tenant), hits(flow, "network", "192.0.2.20")
    for _ in range(3):
        flow.begin(flow.config.application_origin, "192.0.2.20")
        with pytest.raises(DomainError, match="OIDC_STATE_INVALID"):
            flow.complete("A" * 43, "code", "B" * 43, peer="192.0.2.20")
    assert hits(flow, "tenant", flow.tenant) == before[0]
    assert hits(flow, "network", "192.0.2.20") == before[1] + 6
    flow.limiter.limits = Limits(network=6)
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        flow.begin(flow.config.application_origin, "192.0.2.20")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        flow.complete("A" * 43, "code", "B" * 43, peer="192.0.2.20")


def test_a_flood_against_a_delivery_cannot_block_its_connector(connector_delivery):
    owner, _, submit, sink, _ = connector_delivery
    delegated, path, headers, _, _ = submit()
    assert delegated.status_code == 201
    for _ in range(20):
        assert owner.post(path, headers=headers | {"Authorization": WRONG}).status_code == 401
        assert owner.post(path, headers=headers | {"Authorization": "none"}).status_code in (401, 403)
    sent = owner.post(path, headers=headers)
    assert sent.status_code == 200, sent.text
    assert owner.post(path.rsplit("/", 1)[0] + "/" + str(uuid4()), headers=headers).status_code in (403, 404)


def test_a_flood_of_strangers_cannot_lock_out_signed_in_users_or_devices(connector):
    flow, connectors, identifier, code, _ = connector
    credential = "Bearer " + connectors.device(identifier, code, enroll=True, peer="192.0.2.8")["credential"]
    flow.limiter.limits = Limits(global_=8)
    for number in range(8):
        with pytest.raises(DomainError, match="CONNECTOR_AUTHENTICATION_REQUIRED|ENTERPRISE_RATE_LIMIT"):
            connectors.device(identifier, WRONG, enroll=False, peer=f"198.51.100.{number}")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        flow.begin(flow.config.application_origin, "198.51.100.200")
    connectors.device(identifier, credential, enroll=False, peer="192.0.2.8")
    flow.limiter.admit(account="signed-in", tenant=flow.tenant, device=None, peer="198.51.100.1")
    # The other direction and the total of authenticated traffic are limited too.
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        for number in range(20):
            flow.limiter.admit(account=f"user-{number}", tenant=flow.tenant, device=None, peer=f"203.0.113.{number}")


def test_strangers_on_a_shared_network_do_not_spend_the_share_of_signed_in_users(connector):
    flow = connector[0]
    flow.limiter.limits = Limits(network=2)
    for _ in range(2):
        flow.limiter.admit_peer("192.0.2.77", flow.tenant)
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        flow.limiter.admit_peer("192.0.2.77", flow.tenant)
    for number in range(2):
        flow.limiter.admit(account=f"user-{number}", tenant=flow.tenant, device=None, peer="192.0.2.77")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        flow.limiter.admit(account="user-3", tenant=flow.tenant, device=None, peer="192.0.2.77")


@pytest.fixture
def shared(system):
    """One database that serves several tenants."""
    db = system[1]
    clock = {"sqlite_test_clock": lambda: 120.0} if db.engine.dialect.name == "sqlite" else {}
    return lambda **limits: SharedRateLimiter(db, b"Synthetic shared rate test key" * 2, Limits(**limits), **clock)


def spend(call, times):
    for _ in range(times):
        with suppress(DomainError):
            call()


def test_strangers_at_one_tenant_do_not_stop_the_logins_of_another(shared, monkeypatch):
    # Counts start again each minute. Every call here counts in the same minute, so the limit cannot reset halfway.
    monkeypatch.setattr(SharedRateLimiter, "_window", lambda self, s: 2)
    limiter = shared()
    for number in range(3):
        spend(lambda: limiter.admit_peer(f"203.0.113.{number}", "tenant-one"), 90)
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        limiter.admit_peer("198.51.100.1", "tenant-one")
    limiter.admit_peer("198.51.100.1", "tenant-two")
    limiter.admit_identity(account="someone", tenant="tenant-two", device=None)


def test_a_busy_tenant_does_not_spend_the_share_of_another(shared):
    limiter = shared(global_=3)
    for number in range(3):
        limiter.admit_identity(account=f"user-{number}", tenant="tenant-one", device=None)
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        limiter.admit_identity(account="user-4", tenant="tenant-one", device=None)
    limiter.admit_identity(account="user-4", tenant="tenant-two", device=None)


def test_the_database_keeps_a_higher_total_for_all_tenants_together(shared):
    limiter = shared(database=4)
    for number in range(4):
        limiter.admit_peer("203.0.113.1", f"tenant-{number}")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        limiter.admit_peer("203.0.113.2", "tenant-5")
    limiter.admit_identity(account="signed-in", tenant="tenant-5", device=None)  # the other kind of traffic has its own total
    defaults = Limits()
    assert defaults.database >= 10 * defaults.global_ and defaults.global_ > defaults.wide > defaults.network
    # The most rows that one minute can add still fit, so a flood cannot use up the table.
    assert defaults.database * (2 + 4) + 2 <= MAX_BUCKETS


def test_one_large_ipv6_network_is_limited_as_a_whole(shared):
    limiter = shared(network=2, wide=3)
    for _ in range(2):
        limiter.admit_peer("2001:db8:1:1::1", "tenant-one")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        limiter.admit_peer("2001:db8:1:1::2", "tenant-one")
    limiter.admit_peer("2001:db8:1:2::1", "tenant-one")
    with pytest.raises(DomainError, match="ENTERPRISE_RATE_LIMIT"):
        limiter.admit_peer("2001:db8:1:3::1", "tenant-one")
    limiter.admit_peer("2001:db8:2:1::1", "tenant-one")
    limiter.admit(account="signed-in", tenant="tenant-one", device=None, peer="2001:db8:1:3::1")
    assert Limits().wide < Limits().global_  # one such network cannot stop the logins of a tenant alone
