"""The hosted image installs requirements.lock only. Migrations, bootstrap and the API must load without optional packages."""
import json
import os
from pathlib import Path
import subprocess
import sys

from .conftest import write_signing_key

BACKEND = Path(__file__).resolve().parents[1]
OPTIONAL = ("httpx", "httpcore", "jwt", "redis", "pypdf", "defusedxml", "_rootsentinel_cdc")
PROBE = """
import sys
HIDDEN = {hidden!r}
class Hide:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in HIDDEN:
            raise ModuleNotFoundError("hidden optional package " + name, name=name)
sys.meta_path.insert(0, Hide())
assert not set(HIDDEN) & set(sys.modules)
for name in HIDDEN:
    try:
        __import__(name)
    except ModuleNotFoundError:
        continue
    raise SystemExit("the probe did not hide " + name)
from alembic import command
from alembic.config import Config
command.upgrade(Config("alembic.ini"), "head")
import app.bootstrap
from app.api import create_app
create_app()
assert not set(HIDDEN) & set(sys.modules)
print("STARTED")
"""


def test_migrations_and_api_start_without_optional_packages(tmp_path):
    keys = tmp_path / "audit-keys.json"
    keys.write_text(json.dumps({"version": 1, "active_id": "test", "keys": {"test": "A" * 43 + "="}}), encoding="utf-8")
    keys.chmod(0o600)
    env = {name: value for name, value in os.environ.items() if not name.startswith("ROOTSENTINEL_")}
    env |= {
        "PYTHONDONTWRITEBYTECODE": "1",
        "ROOTSENTINEL_MODE": "local",
        "ROOTSENTINEL_RUNTIME_ROOT": str(tmp_path / "runtime"),
        "ROOTSENTINEL_ARTIFACT_ROOT": str(tmp_path / "artifacts"),
        "ROOTSENTINEL_AUDIT_KEY_FILE": str(keys),
        "ROOTSENTINEL_TRANSPARENCY_KEY_FILE": str(write_signing_key(tmp_path / "transparency-key.json")),
        "ROOTSENTINEL_CHECKPOINT_ROOT": str(tmp_path / "checkpoints"),
    }
    result = subprocess.run([sys.executable, "-B", "-c", PROBE.format(hidden=OPTIONAL)], cwd=BACKEND, env=env,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr[-3000:]
    assert result.stdout.strip().endswith("STARTED")
