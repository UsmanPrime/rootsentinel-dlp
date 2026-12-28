"""Opt-in, signed-policy pickup into an operator-owned Windows staging directory."""

import argparse
from datetime import UTC, datetime
from hashlib import sha256
from http.client import HTTPSConnection
from hmac import compare_digest
import json
import os
from pathlib import Path
import re
from time import monotonic
from urllib.parse import urlsplit
from uuid import UUID

from .fsutil import (DirHandle, InstanceLock, ensure_dir, fsync_dir, observation_of,
                     read_verified, rename_between, require_same_device, write_exclusive)
from .journal import Journal


LIMIT = 2 * 1024 * 1024
TOKEN = re.compile(r"[a-zA-Z0-9_-]{43}")
OBSERVATION_DOMAIN = b"RootSentinelConnectorObservation\x00\x01"
REPORT_TRIES = 3
POLICY_DOMAIN = b"RootSentinel Windows staging policy v1\x00"


def signed_policy(envelope, public_key):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    policy = envelope["policy"]
    if set(policy) != {"origin", "connector_id", "destination", "expires_at", "root", "operation"}:
        raise ValueError("Invalid policy fields")
    body = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(envelope["signature"]), POLICY_DOMAIN + body)
    url = urlsplit(policy["origin"])
    expires = datetime.fromisoformat(policy["expires_at"])
    if (policy["operation"] != "WINDOWS_PICKUP" or url.scheme != "https" or not url.hostname
            or url.username is not None or url.path or url.query or url.fragment
            or str(UUID(policy["connector_id"])) != policy["connector_id"] or expires <= datetime.now(UTC)):
        raise ValueError("Inactive or invalid staging policy")
    return policy


def _request(policy, secret, path, *, data=None, observation=None):
    endpoint = urlsplit(policy["origin"])
    client = HTTPSConnection(endpoint.hostname, endpoint.port or 443, timeout=5)
    bound = monotonic() + 12
    headers = {"Authorization": "Bearer " + secret["credential"]}
    body = None
    if observation is not None:
        body = json.dumps(observation).encode("ascii")
        headers.update({"X-Delivery-Grant": secret["grant"], "Content-Type": "application/json"})
    elif data is not None:
        headers.update({"X-Delivery-Grant": secret["grant"], "X-Content-SHA256": secret["sha256"]})
    try:
        client.request("POST", "/api/v1/enterprise/connectors/" + policy["connector_id"] + path, body=body, headers=headers)
        with client.getresponse() as response:
            if response.status != 200:
                raise ValueError("Managed delivery held")
            if data is None:
                return b""
            if response.getheader("Content-Type") != "application/octet-stream":
                raise ValueError("Unexpected pickup response")
            if response.getheader("Content-Length") != str(secret["size"]):
                raise ValueError("Unexpected pickup length")
            payload = bytearray()
            while len(payload) <= secret["size"] and monotonic() < bound:
                piece = response.read1(min(65536, secret["size"] + 1 - len(payload)))
                if not piece:
                    break
                payload.extend(piece)
            if len(payload) != secret["size"] or monotonic() >= bound:
                raise ValueError("Incomplete pickup")
            return bytes(payload)
    finally:
        client.close()


def report(policy, secret, key, request=_request):
    """Sign what was placed and tell the service. The file is already delivered, so a failure here never holds it."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    receipt = dict(connector_id=policy["connector_id"], delivery_id=secret["id"], transfer_id=secret["id"],
                   file_sha256=secret["sha256"], size=secret["size"])
    message = OBSERVATION_DOMAIN + json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    observation = dict(file_sha256=receipt["file_sha256"], size=receipt["size"],
                       signature=Ed25519PrivateKey.from_private_bytes(key).sign(message).hex())
    for _ in range(REPORT_TRIES):
        try:
            request(policy, secret, "/deliveries/" + secret["id"] + "/observation", observation=observation)
            return True
        except Exception:  # noqa: S112 - the service keeps showing the pickup as unconfirmed
            continue
    return False


def pickup(policy, secret, request=_request):
    identifier = secret["id"]
    if (str(UUID(identifier)) != identifier or secret["connector_id"] != policy["connector_id"]
            or secret["operation"] != policy["operation"] or secret["destination"] != policy["destination"]
            or not TOKEN.fullmatch(secret["credential"]) or not TOKEN.fullmatch(secret["grant"])
            or not re.fullmatch(r"[a-f0-9]{64}", secret["sha256"])
            or type(secret["size"]) is not int or not 0 < secret["size"] <= LIMIT):
        raise ValueError("Pickup does not match current policy")
    root = ensure_dir(Path(policy["root"]), "managed staging root", private=True)
    staged = ensure_dir(root / "staged", "staged pickup", private=True)
    outbound = ensure_dir(root / "outbound", "managed outbound", private=True)
    require_same_device({"staged": staged, "outbound": outbound})
    filename = identifier + ".blob"
    journal = Journal(root / "connector-pickup.jsonl")
    with InstanceLock(root / "connector.lock"):
        journal.open()
        source_dir, target_dir = DirHandle(staged), DirHandle(outbound)
        try:
            def check(directory):
                observation = observation_of(directory.lstat(filename))
                if observation_of(directory.lstat(filename)) != observation or observation.size != secret["size"]:
                    raise ValueError("Staged content was altered")
                data = read_verified(directory, filename, observation)
                if not compare_digest(sha256(data).hexdigest(), secret["sha256"]):
                    raise ValueError("Pickup digest mismatch")

            entry = journal.entries.get(identifier)
            if entry is not None and (entry["sha256"], entry["size"]) != (secret["sha256"], secret["size"]):
                raise ValueError("Pickup identity already used")
            if target_dir.exists(filename) and entry is not None and entry["state"] in ("STAGED", "DELIVERED"):
                check(target_dir)
                if entry["state"] != "DELIVERED":
                    journal.append(identifier, "DELIVERED")
                return
            if entry is None:
                journal.append(identifier, "RELEASING", sha256=secret["sha256"], size=secret["size"])
                data = request(policy, secret, "/deliveries/" + identifier, data=True)
                if len(data) != secret["size"] or not compare_digest(sha256(data).hexdigest(), secret["sha256"]):
                    journal.append(identifier, "HELD", reason="PICKUP_INTEGRITY")
                    raise ValueError("Pickup digest mismatch")
                write_exclusive(staged / filename, data)
                fsync_dir(staged)
            elif entry["state"] in ("HELD", "DELIVERED") or not source_dir.exists(filename):
                raise ValueError("Previous pickup requires reconciliation")
            check(source_dir)
            request(policy, secret, "/heartbeat")
            if datetime.fromisoformat(policy["expires_at"]) <= datetime.now(UTC) or target_dir.exists(filename):
                raise ValueError("Staging destination held")
            journal.append(identifier, "STAGED")
            rename_between(source_dir, filename, target_dir, filename)
            fsync_dir(outbound)
            fsync_dir(staged)
            journal.append(identifier, "DELIVERED")
        finally:
            source_dir.close()
            target_dir.close()
            journal.close()


def _read(path, limit):
    directory = DirHandle(path.parent)
    try:
        observation = observation_of(directory.lstat(path.name))
        if observation.size > limit:
            raise ValueError("Oversized configuration")
        return read_verified(directory, path.name, observation)
    finally:
        directory.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("policy", "trusted-public-key", "pickup"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--observation-key", type=Path, help="private Ed25519 key of this device, as hexadecimal text")
    args = parser.parse_args()
    try:
        if os.name != "nt":
            raise ValueError("Use Windows-managed staging")
        policy = signed_policy(json.loads(_read(args.policy, 8192)), bytes.fromhex(_read(args.trusted_public_key, 128).decode().strip()))
        key = bytes.fromhex(_read(args.observation_key, 128).decode().strip()) if args.observation_key else None
        secret = json.loads(_read(args.pickup, 4096))
        pickup(policy, secret)
        if key is not None and not report(policy, secret, key):
            print("The service did not accept the pickup report. It still shows this transfer as unconfirmed.")
    except Exception:
        print("Managed pickup held. Inspect the local journal before retrying.")
        return 2
    print("Managed pickup placed in the authorized staging directory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
