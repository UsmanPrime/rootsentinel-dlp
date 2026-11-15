"""Capacity refusals of scans and transfers (chunk T3.1).

A refusal made because the intake slots are taken, or because the registry lock could not be had within the bounded
wait, is 503 with Retry-After: 5, and it leaves nothing behind: no scan, no transfer, no audit event, and no visitor
submission charged. The decode step runs before the registry lock is taken, and the lock wait is bounded on PostgreSQL
the way SQLite's busy timeout bounds it. The PostgreSQL lock test needs ROOTSENTINEL_TEST_POSTGRES_URL.
"""
import sqlite3
from time import perf_counter
from uuid import uuid4

import anyio
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError

from app import registry, rescan, scans, transfers
from app.gateway_models import AuditEvent, AuditHead, Transfer
from app.models import ScanEvaluation, VisitorSession

from .test_visitor import OCTET, env, start  # noqa: F401  (fixtures)

BODY = b"synthetic capacity test bytes\n" * 8


def key():
    return {"Idempotency-Key": str(uuid4())}


def audit_sequence(db):
    with db.transaction() as s:
        return s.get(AuditHead, 1).sequence


def counts(db):
    """Everything a refused request must not change: the audit chain, the scans, the transfers and the visitor counters."""
    with db.transaction() as s:
        return (s.get(AuditHead, 1).sequence, s.scalar(select(func.count()).select_from(AuditEvent)),
                s.scalar(select(func.count()).select_from(ScanEvaluation)), s.scalar(select(func.count()).select_from(Transfer)),
                sorted(s.execute(select(VisitorSession.session_id, VisitorSession.submissions_used)).all()))


def fill(app):
    """Take both intake slots, as two uploads in flight would."""
    holders = [object(), object()]

    async def take():
        for holder in holders:
            app.state.intake_slots.acquire_on_behalf_of_nowait(holder)
    anyio.run(take)
    return holders


def free(app, holders):
    async def give():
        for holder in holders:
            app.state.intake_slots.release_on_behalf_of(holder)
    anyio.run(give)


def assert_capacity(response, code="SCAN_CAPACITY"):
    assert response.status_code == 503, response.text
    assert response.headers["retry-after"] == "5"
    assert response.json()["error"] == {"code": code, "outcome": "INDETERMINATE", "release_authorized": False}


def locked():
    return OperationalError("UPDATE registry_state", {}, sqlite3.OperationalError("database is locked"))


# ------------------------------------------------------------------------------------------------ the intake slots
def test_a_refusal_at_the_intake_slots_is_503_with_retry_after_and_writes_nothing(client, login, system):
    login(client)
    _, db, _, _ = system
    before = counts(db)
    holders = fill(client.app)
    try:
        assert_capacity(client.post("/api/v1/scans", content=BODY, headers=OCTET))
        assert_capacity(client.post("/api/v1/transfers", content=BODY, headers={**OCTET, **key()}))
        assert_capacity(client.post("/api/v1/transfers/fixtures", json={"fixture": "benign"}, headers=key()), "TRANSFER_CAPACITY")
    finally:
        free(client.app, holders)
    assert counts(db) == before
    assert client.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201     # the slots are free again


def test_a_visitor_refused_at_the_intake_slots_is_not_charged_and_nothing_is_audited(env):
    visitor = env.visitor()
    before = counts(env.db)
    holders = fill(env.app)
    try:
        assert_capacity(visitor.post("/api/v1/scans", content=BODY, headers=OCTET))
        assert_capacity(visitor.post("/api/v1/transfers", content=BODY, headers={**OCTET, **key()}))
    finally:
        free(env.app, holders)
    assert counts(env.db) == before
    assert any(used == 0 for _, used in before[4])                                     # the counter exists and is untouched
    assert visitor.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201
    assert max(used for _, used in counts(env.db)[4]) == 1


def test_a_third_concurrent_upload_is_refused_at_once_by_the_two_slots(client, login):
    """Two slots, immediate refusal: the third acquire fails without waiting."""
    login(client)
    holders = fill(client.app)
    try:
        started = perf_counter()
        assert_capacity(client.post("/api/v1/scans", content=BODY, headers=OCTET))
        assert perf_counter() - started < 1.0
    finally:
        free(client.app, holders)


# ------------------------------------------------------------------------------------------------ a lock wait that runs out
@pytest.mark.parametrize("target", ["scans", "transfers"])
def test_a_registry_lock_timeout_before_anything_is_written_is_a_capacity_refusal(client, login, system, monkeypatch, target):
    login(client)
    _, db, _, _ = system
    before = counts(db)
    for module in (scans, transfers):
        monkeypatch.setattr(module, "lock_state", lambda s: (_ for _ in ()).throw(locked()))
    path = "/api/v1/scans" if target == "scans" else "/api/v1/transfers"
    headers = OCTET if target == "scans" else {**OCTET, **key()}
    assert_capacity(client.post(path, content=BODY, headers=headers))
    assert counts(db) == before


@pytest.mark.parametrize("target", ["scans", "transfers"])
def test_a_visitor_whose_scan_hits_a_lock_timeout_is_not_charged(env, monkeypatch, target):
    visitor = env.visitor()
    before = counts(env.db)
    for module in (scans, transfers):
        monkeypatch.setattr(module, "lock_state", lambda s: (_ for _ in ()).throw(locked()))
    path = "/api/v1/scans" if target == "scans" else "/api/v1/transfers"
    headers = OCTET if target == "scans" else {**OCTET, **key()}
    assert_capacity(visitor.post(path, content=BODY, headers=headers))
    assert counts(env.db) == before                                                     # the submission counter was rolled back too
    monkeypatch.undo()
    assert visitor.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201


def test_a_timeout_in_the_second_transaction_of_a_transfer_ends_it_in_error_and_is_still_a_503(client, login, system, monkeypatch):
    """The first transaction has committed the transfer and its audit event, which cannot be unwritten; the transfer fails
    closed like any failed evaluation, and the answer is the same capacity refusal."""
    login(client)
    _, db, _, _ = system
    real, calls = transfers.lock_state, []

    def second_fails(s):
        calls.append(1)
        if len(calls) == 2:
            raise locked()
        return real(s)
    monkeypatch.setattr(transfers, "lock_state", second_fails)
    assert_capacity(client.post("/api/v1/transfers", content=BODY, headers={**OCTET, **key()}))
    with db.transaction() as s:
        (transfer,) = s.scalars(select(Transfer)).all()
    assert (transfer.state, transfer.reason) == ("ERROR", "EVALUATION_FAILED")
    assert client.post(f"/api/v1/transfers/{transfer.id}/release").status_code in {409, 404}      # never delivers


def test_other_database_errors_are_not_mistaken_for_a_lock_timeout(client, login, monkeypatch):
    login(client)
    monkeypatch.setattr(scans, "lock_state", lambda s: (_ for _ in ()).throw(OperationalError("UPDATE", {}, sqlite3.OperationalError("disk I/O error"))))
    response = client.post("/api/v1/scans", content=BODY, headers=OCTET)
    assert response.status_code == 503 and response.json()["error"]["code"] == "DATABASE_UNAVAILABLE"
    assert "retry-after" not in response.headers
    assert registry.is_lock_timeout(locked()) and not registry.is_lock_timeout(ValueError("database is locked"))


# ------------------------------------------------------------------------------------------------ decode before the lock
def test_the_decode_step_runs_before_the_registry_lock_in_a_scan_and_in_a_transfer(client, login, monkeypatch):
    login(client)
    order = []
    real_decode, real_lock_scan, real_lock_transfer = rescan.decode_layers, scans.lock_state, transfers.lock_state
    monkeypatch.setattr(rescan, "decode_layers", lambda data, **kw: (order.append("decode"), real_decode(data, **kw))[1])
    monkeypatch.setattr(scans, "lock_state", lambda s: (order.append("lock/scan"), real_lock_scan(s))[1])
    monkeypatch.setattr(transfers, "lock_state", lambda s: (order.append("lock/transfer"), real_lock_transfer(s))[1])
    assert client.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201
    assert order == ["decode", "lock/scan"]
    order.clear()
    assert client.post("/api/v1/transfers", content=BODY, headers={**OCTET, **key()}).status_code == 201
    assert order == ["lock/transfer", "decode", "lock/transfer", "lock/scan"]        # admission, then decode, then the scan's lock


def test_a_visitor_over_the_cap_is_refused_before_any_decode(env, monkeypatch):
    visitor = env.visitor()
    for _ in range(env.settings.visitor_scans_per_session):
        assert visitor.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201
    calls = []
    real = rescan.decode_layers
    monkeypatch.setattr(rescan, "decode_layers", lambda data, **kw: (calls.append(1), real(data, **kw))[1])
    refused = visitor.post("/api/v1/scans", content=BODY, headers=OCTET)
    assert refused.status_code == 429 and refused.json()["error"]["code"] == "VISITOR_SCAN_CAP" and calls == []


# ------------------------------------------------------------------------------------------------ PostgreSQL
@pytest.fixture
def postgres(system):
    if system[1].engine.dialect.name != "postgresql":
        pytest.skip("needs ROOTSENTINEL_TEST_POSTGRES_URL")
    return system[1]


def hold_registry_lock(db):
    connection = db.engine.connect()
    transaction = connection.begin()
    connection.execute(text("UPDATE registry_state SET revision = revision WHERE id = 1"))
    return connection, transaction


def test_postgresql_lock_wait_is_bounded_and_refused_like_a_full_queue(postgres, client, login, monkeypatch):
    login(client)
    monkeypatch.setattr(registry, "LOCK_WAIT_MS", 400)
    before = counts(postgres)
    connection, transaction = hold_registry_lock(postgres)
    try:
        for path, headers in (("/api/v1/scans", OCTET), ("/api/v1/transfers", {**OCTET, **key()})):
            started = perf_counter()
            response = client.post(path, content=BODY, headers=headers)
            elapsed = perf_counter() - started
            assert_capacity(response)
            assert 0.35 <= elapsed < 5, (path, elapsed)                               # it waited its bound, not forever
    finally:
        transaction.rollback()
        connection.close()
    assert counts(postgres) == before
    assert client.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201


def test_postgresql_lock_timeout_does_not_charge_a_visitor_and_writes_no_audit_event(postgres, env, monkeypatch):
    visitor = env.visitor()
    monkeypatch.setattr(registry, "LOCK_WAIT_MS", 400)
    before = counts(env.db)
    connection, transaction = hold_registry_lock(env.db)
    try:
        assert_capacity(visitor.post("/api/v1/scans", content=BODY, headers=OCTET))
        assert_capacity(visitor.post("/api/v1/transfers", content=BODY, headers={**OCTET, **key()}))
    finally:
        transaction.rollback()
        connection.close()
    assert counts(env.db) == before
    assert visitor.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201


def test_the_postgresql_lock_timeout_is_local_to_the_transaction(postgres, client, login):
    login(client)
    assert client.post("/api/v1/scans", content=BODY, headers=OCTET).status_code == 201
    with postgres.engine.connect() as connection:
        assert connection.execute(text("SHOW lock_timeout")).scalar() == "0"            # SET LOCAL ended with the transaction
    with postgres.transaction() as s:
        registry.bound_lock_wait(s)
        assert s.execute(text("SHOW lock_timeout")).scalar() == f"{registry.LOCK_WAIT_MS // 1000}s"
