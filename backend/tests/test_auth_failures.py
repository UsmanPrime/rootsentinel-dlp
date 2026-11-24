"""Sign-in infrastructure errors are unavailable, with safe diagnostics."""
from contextlib import contextmanager
import logging

from argon2.exceptions import InvalidHashError, VerificationError
import pytest
from sqlalchemy import event, select
from sqlalchemy.exc import OperationalError

from app.api import COOKIE
from app.auth import HASHER
from app.models import SessionRecord


@pytest.mark.parametrize("phase", ["read_user", "revoke_previous", "insert_session"])
def test_sign_in_database_error_is_logged_503_and_rolls_back(client, login, credentials, caplog, phase):
    login(client)
    previous = client.cookies.get(COOKIE)
    db = client.app.state.db
    with db.transaction() as session:
        before = set(session.scalars(select(SessionRecord.id)))

    def fail(connection, cursor, statement, parameters, context, executemany):
        matches = {
            "read_user": statement.startswith("SELECT users."),
            "revoke_previous": statement.startswith("UPDATE sessions "),
            "insert_session": statement.startswith("INSERT INTO sessions "),
        }
        if matches[phase]:
            raise OperationalError("PRIVATE_QUERY", {}, Exception("PRIVATE_DATABASE_DETAIL"))

    event.listen(db.engine, "before_cursor_execute", fail)
    try:
        with caplog.at_level(logging.ERROR, logger="rootsentinel.auth"):
            response = client.post("/api/v1/auth/login", json={"username": "admin", "password": credentials[0]})
    finally:
        event.remove(db.engine, "before_cursor_execute", fail)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "AUTHENTICATION_UNAVAILABLE"
    assert "set-cookie" not in response.headers
    assert "OperationalError" in caplog.text
    assert "PRIVATE_" not in response.text + caplog.text
    with db.transaction() as session:
        rows = list(session.scalars(select(SessionRecord)))
        assert {row.id for row in rows} == before
        assert all(row.revoked_at is None for row in rows)
    assert client.cookies.get(COOKIE) == previous
    assert client.get("/api/v1/auth/me").status_code == 200
    # Capacity is released even when the database failed.
    login(client)


@pytest.mark.parametrize("error", [
    VerificationError("Memory allocation error"),
    VerificationError("Threading failure"),
    InvalidHashError("PRIVATE_HASH_DETAIL"),
])
def test_sign_in_internal_verification_error_is_logged_503(client, credentials, monkeypatch, caplog, error):
    def fail(*args, **kwargs):
        raise error

    with monkeypatch.context() as patch:
        patch.setattr(type(HASHER), "verify", fail)
        with caplog.at_level(logging.ERROR, logger="rootsentinel.auth"):
            response = client.post("/api/v1/auth/login", json={"username": "admin", "password": credentials[0]})
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "AUTHENTICATION_UNAVAILABLE"
    assert "set-cookie" not in response.headers
    assert type(error).__name__ in caplog.text
    assert "PRIVATE_" not in response.text + caplog.text
    with client.app.state.db.transaction() as session:
        assert not session.scalars(select(SessionRecord)).all()


def test_sign_in_unexpected_error_is_logged_503(client, credentials, monkeypatch, caplog):
    @contextmanager
    def fail():
        raise RuntimeError("PRIVATE_RUNTIME_DETAIL")
        yield

    with monkeypatch.context() as patch:
        patch.setattr(client.app.state.auth.db, "transaction", fail)
        with caplog.at_level(logging.ERROR, logger="rootsentinel.auth"):
            response = client.post("/api/v1/auth/login", json={"username": "admin", "password": credentials[0]})
    assert response.status_code == 503
    assert "RuntimeError" in caplog.text
    assert "PRIVATE_" not in response.text + caplog.text
