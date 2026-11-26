"""Ephemeral loopback browser-test harness. Credentials stay outside the repository.

Run with ROOTSENTINEL_BROWSER_STATE pointing to a new external directory. The
state file is for the local Playwright test only; never publish it. Stop with Ctrl-C.
"""
import json
import os
from pathlib import Path
from random import Random
import secrets
import tempfile

from alembic import command
from alembic.config import Config
import uvicorn

from app.api import create_app
from app.audit import AuditService, KeyRing
from app.audit_keys import provision, provision_signing
from app.bootstrap import (activate_base64_rule_set, activate_canary_rule_set, activate_rule_set, mark_synthetic, seed_assets,
                           seed_synthetic_canary, system_actor)
from app.transparency import SigningKeys
from app.auth import HASHER
from app.config import StoragePaths, validate_external_path
from app.db import Database
from app.feed import UVICORN_WS
from app.models import User
from app.registry import register
from app.settings import Settings, SOURCE_ROOT


def main():
    visitor = os.environ.get("ROOTSENTINEL_BROWSER_VISITOR") == "1"
    state = validate_external_path(Path(os.environ["ROOTSENTINEL_BROWSER_STATE"]), SOURCE_ROOT)
    state.mkdir(mode=0o700, parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(dir=state, prefix="session-") as external:
        paths = StoragePaths(Path(external) / "runtime", Path(external) / "artifacts")
        key_file = Path(external) / "secrets" / "audit-keys.json"
        provision(key_file)
        signing_file = key_file.parent / "transparency-key.json"
        provision_signing(signing_file)
        settings = Settings(paths, f"sqlite:///{paths.database.as_posix()}", "local",
                            origin=os.environ.get("ROOTSENTINEL_ORIGIN", "http://127.0.0.1:5173"), secure_cookies=False, audit_key_file=key_file, checkpoint_root=Path(external) / "checkpoints", transparency_key_file=signing_file,
                            # Optional: serve a built interface from the API itself, as the hosted image does (enforced CSP).
                            frontend_dir=Path(os.environ["ROOTSENTINEL_FRONTEND_DIR"]).resolve() if os.environ.get("ROOTSENTINEL_FRONTEND_DIR") else None,
                            # Visitor journeys run against a separate harness (ROOTSENTINEL_BROWSER_VISITOR=1) so the other browser
                            # scripts keep an empty registry.
                            visitor_mode_enabled=visitor)
        cfg = Config(str(SOURCE_ROOT / "backend/alembic.ini"))
        cfg.attributes["settings"] = settings
        command.upgrade(cfg, "head")
        password = secrets.token_urlsafe(32)
        db = Database(settings.database_url)
        if os.environ.get("ROOTSENTINEL_BROWSER_WINNOWING") == "1":
            actor = system_actor(db)
            with db.transaction() as s:
                register(s, actor, "Synthetic legacy excerpts", Random(51801).randbytes(22000))
            command.downgrade(cfg, "0008")
            command.upgrade(cfg, "head")
        if visitor:
            # The synthetic seed assets, the synthetic canary and rule set rs-policy-v4, as the hosted bootstrap leaves them.
            audit = AuditService(KeyRing.load(key_file), settings.checkpoint_root, SigningKeys.load(signing_file))
            seed_assets(db, audit)
            mark_synthetic(db)
            seed_synthetic_canary(db, audit)
            activate_rule_set(db, audit)
            activate_canary_rule_set(db, audit)
            activate_base64_rule_set(db, audit)
        with db.transaction() as s:
            s.add(User(username="browser-admin", role="ADMIN", password_hash=HASHER.hash(password)))
            # Isolated browser-only accounts share an ephemeral random credential.
            for username, role in (("browser-analyst", "ANALYST"), ("browser-employee", "EMPLOYEE"), ("browser-other", "EMPLOYEE")):
                s.add(User(username=username, role=role, password_hash=HASHER.hash(password)))
        db.engine.dispose()
        credential_file = state / "browser-session.json"
        with credential_file.open("x", encoding="utf-8") as handle:
            json.dump({"username": "browser-admin", "password": password}, handle)
        if os.name != "nt": credential_file.chmod(0o600)
        try:
            uvicorn.run(create_app(settings), host="127.0.0.1", port=int(os.environ.get("ROOTSENTINEL_API_PORT", "8000")), access_log=False, proxy_headers=False,
                        **UVICORN_WS)
        finally:
            credential_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
