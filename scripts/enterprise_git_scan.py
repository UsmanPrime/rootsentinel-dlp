"""Submit only explicitly configured staged Git blobs to an authorized tenant scan service."""

import argparse
import json
from http.client import HTTPSConnection
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, UUID, uuid5

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.private_files import read_private
from app.tenant_inspection import STRUCTURED
from app.tenant_registry import PROFILE

PROFILES = (PROFILE, STRUCTURED)


MAX_BYTES = 1024 * 1024
MAX_PATHS = 20
MAX_RESPONSE = 16384
PREFIX = "/api/v1/enterprise"


def _git(root, *args):
    return subprocess.check_output(("git", "-C", str(root), *args), stderr=subprocess.DEVNULL, timeout=5)


def _blob(root, name):
    path = PurePosixPath(name)
    if path.is_absolute() or name != path.as_posix() or any(part in ("..", ".git") or ":" in part for part in path.parts) \
            or not path.parts or "\\" in name or any(ord(char) < 32 for char in name):
        raise ValueError("Unsafe repository path")
    records = _git(root, "ls-files", "--stage", "-z", "--", f":(literal){name}").rstrip(b"\0").split(b"\0")
    if len(records) != 1 or b"\t" not in records[0]:
        raise ValueError("Path must be tracked with a single staged entry")
    meta, stored = records[0].split(b"\t", 1)
    mode, oid, stage = meta.split()
    if mode not in (b"100644", b"100755") or stage != b"0" or stored.decode("utf-8") != name \
            or not re.fullmatch(rb"(?:[a-f0-9]{40}|[a-f0-9]{64})", oid):
        raise ValueError("Path must be a regular staged file")
    identifier = oid.decode("ascii")
    length = int(_git(root, "cat-file", "-s", identifier))
    if length > MAX_BYTES:
        raise ValueError("Staged blob exceeds client size bound")
    data = _git(root, "cat-file", "blob", identifier)
    if len(data) != length:
        raise ValueError("Incomplete staged blob")
    return identifier, data


class TenantClient:
    def __init__(self, origin, credentials):
        self.endpoint = urlsplit(origin)
        if (self.endpoint.scheme != "https" or not self.endpoint.hostname or self.endpoint.username is not None
                or self.endpoint.password is not None or self.endpoint.path or self.endpoint.query or self.endpoint.fragment
                or not origin.isascii() or any(ord(char) <= 32 or char == "\\" for char in origin)):
            raise ValueError("Use a fixed authorized HTTPS origin")
        token, csrf = credentials["token"], credentials["csrf"]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token) or not re.fullmatch(r"[a-f0-9]{64}", csrf):
            raise ValueError("Invalid tenant session file")
        self.headers = {"Cookie": f"__Host-rs-enterprise={token}", "Origin": origin, "X-CSRF-Token": csrf}

    def call(self, path, *, payload=None, key=None):
        headers = dict(self.headers, Accept="application/json")
        if payload is not None:
            headers.update({"Content-Type": "application/octet-stream", "Idempotency-Key": str(key)})
        client = HTTPSConnection(self.endpoint.hostname, self.endpoint.port or 443, timeout=5)
        try:
            client.request("GET" if payload is None else "POST", PREFIX + path, body=payload, headers=headers)
            with client.getresponse() as response:
                if response.status not in (200, 202):
                    raise ValueError("Tenant scan request refused")
                raw = response.read(MAX_RESPONSE + 1)
                if len(raw) > MAX_RESPONSE:
                    raise ValueError("Oversized tenant response")
            return json.loads(raw)
        finally:
            client.close()


def evaluate(root, policy, client, wait):
    if _git(root, "config", "--get", "remote.origin.url").decode("utf-8").strip() != policy["repository"]:
        raise ValueError("Protected repository does not match policy")
    files = policy["paths"]
    if type(files) is not list or not 0 < len(files) <= MAX_PATHS or any(type(name) is not str for name in files) \
            or len(files) != len(set(files)):
        raise ValueError("Invalid protected path list")
    organization = client.call("/organization")
    tenant, revision = str(UUID(policy["tenant_id"])), organization["registry_revision"]
    profile = organization["profile"]
    if organization["id"] != tenant or profile not in PROFILES or type(revision) is not int:
        raise ValueError("Tenant or profile mismatch")
    results = []
    for path in files:
        blob, payload = _blob(root, path)
        key = uuid5(NAMESPACE_URL, json.dumps([tenant, policy["repository"], path, blob, revision]))
        job = client.call("/jobs", payload=payload, key=key)
        identifier = str(UUID(job["id"]))
        end = monotonic() + wait
        while job["state"] in ("PENDING", "LEASED") and monotonic() < end:
            sleep(min(0.5, max(0, end - monotonic())))
            job = client.call("/jobs/" + identifier)
        decision = (job["decision"] if job["state"] == "SUCCEEDED" and job["registry_revision"] == revision
                    and job["profile"] == profile and job["release_authorized"] is False else "INDETERMINATE")
        results.append({"path": path, "job_id": identifier, "decision": decision})
    after = client.call("/organization")
    if after["registry_revision"] != revision or after["profile"] != profile:
        for item in results:
            if item["decision"] == "ALLOW":
                item["decision"] = "INDETERMINATE"
    return {"profile": profile, "registry_revision": revision, "results": results, "release_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--session-file", type=Path, required=True)
    parser.add_argument("--wait-seconds", type=int, choices=range(31), default=10)
    args = parser.parse_args()
    try:
        root = Path(_git(Path.cwd(), "rev-parse", "--show-toplevel").decode("utf-8").strip()).resolve()
        secret = args.session_file.absolute()
        if secret.resolve().is_relative_to(root):
            raise ValueError("Keep the tenant session outside the repository")
        policy = json.loads(args.policy.read_bytes())
        credentials = json.loads(read_private(secret, 2048))
        result = evaluate(root, policy, TenantClient(policy["origin"], credentials), args.wait_seconds)
    except Exception:
        print(json.dumps({"error": "PROTECTED_SCAN_UNAVAILABLE", "release_authorized": False}))
        return 2
    print(json.dumps(result))
    if any(item["decision"] == "BLOCK" for item in result["results"]):
        return 1
    return 0 if all(item["decision"] == "ALLOW" for item in result["results"]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
