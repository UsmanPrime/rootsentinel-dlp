"""A real uvicorn process for the concurrency tests (tests/test_scan_concurrency.py). Loopback only, throwaway data.

Environment: ROOTSENTINEL_CONC_DIR (a new external directory), ROOTSENTINEL_CONC_PORT. The administrator's throwaway
password is written to a file in that directory for the test process; nothing is printed. Test-only behaviour: a scan
whose upload starts with HOLD keeps the CPU busy for ROOTSENTINEL_CONC_HOLD seconds (default 2) inside the decode step, in
pure Python, so that it competes for the interpreter exactly as a decode does. Capacity-test scans instead signal
entry into decode and wait for the test to release them. Production code has no such hooks.
"""
import json
import os
from pathlib import Path
import secrets
import time

from alembic import command
from alembic.config import Config
import uvicorn

from app import rescan
from app.api import create_app
from app.audit_keys import provision, provision_signing
from app.auth import HASHER
from app.config import StoragePaths, validate_external_path
from app.db import Database
from app.feed import UVICORN_WS
from app.models import User
from app.settings import SOURCE_ROOT, Settings

HOLD_SECONDS = float(os.environ.get("ROOTSENTINEL_CONC_HOLD", "2"))


def install_hold(root):
    original = rescan.decode_layers
    capacity_markers = {f"CAPACITY-HOLD-{index}".encode(): root / f"capacity-{index}.ready"
                        for index in range(2)}
    release = root / "capacity.release"

    def decode_layers(data, **kwargs):
        ready = capacity_markers.get(data)
        if ready is not None:
            # Decode runs inside the request's acquired intake slot.
            ready.touch(exist_ok=False)
            try:
                deadline = time.monotonic() + 45
                while not release.exists():
                    if time.monotonic() >= deadline:
                        raise TimeoutError("capacity hold was not released")
                    time.sleep(0.01)
            finally:
                ready.unlink()
        if data.startswith(b"HOLD"):
            end = time.perf_counter() + HOLD_SECONDS
            total = 0
            while time.perf_counter() < end:
                for number in range(1000):          # pure Python work that never releases the interpreter on its own
                    total += number * number
        return original(data, **kwargs)
    rescan.decode_layers = decode_layers


def main():
    root = validate_external_path(Path(os.environ["ROOTSENTINEL_CONC_DIR"]), SOURCE_ROOT)
    paths = StoragePaths(root / "runtime", root / "artifacts")
    key_file = root / "secrets" / "audit-keys.json"
    provision(key_file)
    signing_file = key_file.parent / "transparency-key.json"
    provision_signing(signing_file)
    port = int(os.environ["ROOTSENTINEL_CONC_PORT"])
    settings = Settings(paths, f"sqlite:///{paths.database.as_posix()}", "local", origin=f"http://127.0.0.1:{port}",
                        secure_cookies=False, audit_key_file=key_file, checkpoint_root=root / "checkpoints",
                        transparency_key_file=signing_file)
    cfg = Config(str(SOURCE_ROOT / "backend/alembic.ini"))
    cfg.attributes["settings"] = settings
    command.upgrade(cfg, "head")
    password = secrets.token_urlsafe(32)
    db = Database(settings.database_url)
    with db.transaction() as s:
        s.add(User(username="conc-admin", role="ADMIN", password_hash=HASHER.hash(password)))
    db.engine.dispose()
    (root / "credential.json").write_text(json.dumps({"username": "conc-admin", "password": password}), encoding="utf-8")
    install_hold(root)
    uvicorn.run(create_app(settings), host="127.0.0.1", port=port, access_log=False, proxy_headers=False, workers=1, **UVICORN_WS)


if __name__ == "__main__":
    main()
