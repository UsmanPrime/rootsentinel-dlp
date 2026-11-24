from pathlib import Path
import os
import secrets
import base64
import json
from uuid import uuid4

from alembic import command
from alembic.config import Config
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from app.api import create_app
from app.auth import HASHER, Principal
from app.config import StoragePaths
from app.crypto.transparency import key_id_for, public_key_of
from app.db import Database
from app.models import User
from app.settings import Settings

from . import leakcheck


# ---------------------------------------------------------------------------------------------- the leak check
# Every test module must stop everything it starts (docs/testing.md, leak check). The fixture is autouse and module
# scoped, so it is set up before and torn down after every other fixture of the module; a leak fails the module's last
# test as a teardown error. The session hooks are the backstop for anything started outside a module.
LEAK_BASELINE = pytest.StashKey[set]()


@pytest.fixture(scope="module", autouse=True)
def no_leaks_after_module():
    baseline = leakcheck.watched_threads()
    yield
    found = leakcheck.leaks(baseline)
    if found:
        pytest.fail("test module left work running: " + "; ".join(found), pytrace=False)


def pytest_sessionstart(session):
    session.config.stash[LEAK_BASELINE] = leakcheck.watched_threads()


def pytest_sessionfinish(session, exitstatus):
    found = leakcheck.leaks(session.config.stash.get(LEAK_BASELINE, set()))
    if found:
        print("\nleak check: the test session left work running: " + "; ".join(found))
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


def write_signing_key(path, seeds=None):
    """A throwaway Ed25519 tree-head signing key file in the documented format. Returns the path."""
    seeds = seeds or [secrets.token_bytes(32)]
    ids = [key_id_for(public_key_of(seed)) for seed in seeds]
    path.write_text(json.dumps({"version": 1, "algorithm": "Ed25519", "active_id": ids[-1],
                                "keys": {i: base64.b64encode(seed).decode() for i, seed in zip(ids, seeds)}}))
    path.chmod(0o600)
    return path


@pytest.fixture(scope="session")
def credentials():
    password = secrets.token_urlsafe(24)
    return password, HASHER.hash(password)


@pytest.fixture(params=["sqlite"] + (["postgresql"] if os.environ.get("ROOTSENTINEL_TEST_POSTGRES_URL") else []))
def system(tmp_path, credentials, request):
    paths = StoragePaths(tmp_path / "runtime", tmp_path / "artifacts")
    admin_engine = None
    schema = None
    url = f"sqlite:///{paths.database.as_posix()}"
    if request.param == "postgresql":
        base = make_url(os.environ["ROOTSENTINEL_TEST_POSTGRES_URL"])
        admin_engine = create_engine(base, hide_parameters=True)
        schema = "rs_test_" + uuid4().hex
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        url = base.update_query_dict({"options": f"-csearch_path={schema}"}).render_as_string(hide_password=False)
    key_file = tmp_path / "audit-keys.json"
    key_file.write_text(json.dumps({"version": 1, "active_id": "test", "keys": {"test": base64.b64encode(secrets.token_bytes(32)).decode()}}))
    key_file.chmod(0o600)
    settings = Settings(paths, url, "local", secure_cookies=False, audit_key_file=key_file, checkpoint_root=tmp_path / "checkpoints",
                        transparency_key_file=write_signing_key(tmp_path / "transparency-key.json"))
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.attributes["settings"] = settings
    command.upgrade(cfg, "head")
    db = Database(settings.database_url)
    actors = {}
    with db.transaction() as s:
        for username, role in [("admin", "ADMIN"), ("analyst", "ANALYST"), ("employee", "EMPLOYEE"), ("second", "EMPLOYEE")]:
            user = User(username=username, role=role, password_hash=credentials[1])
            s.add(user)
            s.flush()
            actors[username] = Principal(user.id, username, role, "unit-test")
    yield settings, db, actors, cfg
    db.engine.dispose()
    if admin_engine is not None:
        with admin_engine.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


@pytest.fixture
def client(system):
    app = create_app(system[0])
    with TestClient(app, base_url="http://127.0.0.1:5173", raise_server_exceptions=False) as client:
        client.headers["origin"] = system[0].origin
        yield client


@pytest.fixture
def login(credentials):
    def authenticate(client, name="admin"):
        result = client.post("/api/v1/auth/login", json={"username": name, "password": credentials[0]})
        assert result.status_code == 200, result.text
        client.headers["x-csrf-token"] = result.json()["csrf_token"]
        return result
    return authenticate
