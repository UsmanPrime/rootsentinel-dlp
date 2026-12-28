from hashlib import sha256
from pathlib import Path
import runpy
from uuid import uuid4

import pytest

from app.tenant_inspection import STRUCTURED
from app.tenant_registry import PROFILE


runner = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/enterprise_git_scan.py"))
blob = runner["_blob"]
evaluate = runner["evaluate"]


def test_git_connector_refuses_symlinks_and_does_not_read_unstaged_file(monkeypatch, tmp_path):
    oid = b"a" * 40
    stored = b"Synthetic staged bytes"
    (tmp_path / "example.txt").write_bytes(b"Unstaged bytes")
    mode = [b"120000"]

    def git(_root, *args):
        if args[0] == "ls-files":
            return mode[0] + b" " + oid + b" 0\texample.txt\0"
        return str(len(stored)).encode() if args[1] == "-s" else stored

    monkeypatch.setitem(blob.__globals__, "_git", git)
    with pytest.raises(ValueError, match="regular staged"):
        blob(tmp_path, "example.txt")
    mode[0] = b"100644"
    assert blob(tmp_path, "example.txt") == (oid.decode(), stored)


@pytest.mark.parametrize("before, reported, after, decision", [
    (PROFILE, PROFILE, PROFILE, "ALLOW"), (STRUCTURED, STRUCTURED, STRUCTURED, "ALLOW"),
    (STRUCTURED, PROFILE, STRUCTURED, "INDETERMINATE"), (STRUCTURED, STRUCTURED, PROFILE, "INDETERMINATE"),
    ("rs-enterprise-unknown-v9", "rs-enterprise-unknown-v9", "rs-enterprise-unknown-v9", None)])
def test_both_tenant_profiles_are_accepted_and_a_mixed_answer_is_not(monkeypatch, tmp_path, before, reported, after, decision):
    tenant, seen = str(uuid4()), []
    monkeypatch.setitem(evaluate.__globals__, "_git", lambda *_: b"https://git.example/authorized")
    monkeypatch.setitem(evaluate.__globals__, "_blob", lambda *_: ("a" * 40, b"Synthetic"))

    class Client:
        def call(self, path, *, payload=None, key=None):
            if path == "/organization":
                seen.append(path)
                return {"id": tenant, "registry_revision": 1, "profile": before if len(seen) == 1 else after}
            return {"id": str(uuid4()), "state": "SUCCEEDED", "decision": "ALLOW", "registry_revision": 1,
                    "profile": reported, "release_authorized": False}

    policy = {"tenant_id": tenant, "repository": "https://git.example/authorized", "paths": ["example.txt"]}
    if decision is None:
        with pytest.raises(ValueError, match="mismatch"):
            evaluate(tmp_path, policy, Client(), 0)
        return
    result = evaluate(tmp_path, policy, Client(), 0)
    assert (result["results"][0]["decision"], result["profile"]) == (decision, before)


def test_git_connector_checks_revision_and_redacts_results(monkeypatch, tmp_path):
    tenant, job = str(uuid4()), str(uuid4())
    payload = b"Synthetic protected bytes"
    origin = "https://git.example/authorized"
    monkeypatch.setitem(evaluate.__globals__, "_git", lambda *_: origin.encode())
    monkeypatch.setitem(evaluate.__globals__, "_blob", lambda *_: (sha256(payload).hexdigest(), payload))

    class Client:
        version = 6
        admissions = 0

        def call(self, path, *, payload=None, key=None):
            if path == "/organization":
                return {"id": tenant, "registry_revision": self.version + self.admissions, "profile": PROFILE}
            assert path == "/jobs" and payload == b"Synthetic protected bytes" and key is not None
            self.admissions += 1
            return {"id": job, "state": "SUCCEEDED", "decision": "ALLOW", "registry_revision": self.version,
                    "profile": PROFILE, "release_authorized": False}

    result = evaluate(tmp_path, {"tenant_id": tenant, "repository": origin, "paths": ["example.txt"]}, Client(), 0)
    assert result["results"][0]["decision"] == "INDETERMINATE"
    assert payload.decode() not in str(result) and result["release_authorized"] is False
