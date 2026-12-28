from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
from uuid import uuid4

import pytest

from rootsentinel_agent.managed_pickup import OBSERVATION_DOMAIN, POLICY_DOMAIN, pickup, report, signed_policy
from rootsentinel_agent.managed_service import process_slot
from rootsentinel_agent.fsutil import ensure_dir, write_exclusive


def test_signed_staging_pickup_never_replays_a_consumed_transfer(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    policy = dict(origin="https://gateway.example.test", connector_id=str(uuid4()), destination="staging",
                  expires_at=(datetime.now(UTC) + timedelta(minutes=10)).isoformat(), root=str(tmp_path / "managed"),
                  operation="WINDOWS_PICKUP")
    key = Ed25519PrivateKey.generate()
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    envelope = {"policy": policy, "signature": key.sign(POLICY_DOMAIN + canonical).hex()}
    verified = signed_policy(envelope, key.public_key().public_bytes_raw())
    data = b"Synthetic managed pickup"
    grant = policy | dict(id=str(uuid4()), credential="r" * 43, grant="g" * 43, size=len(data), sha256=sha256(data).hexdigest())
    calls = []

    def request(_policy, _secret, path, **kwargs):
        calls.append(path)
        return data if kwargs.get("data") else b""

    pickup(verified, grant, request)
    path = tmp_path / "managed" / "outbound" / (grant["id"] + ".blob")
    assert path.read_bytes() == data
    pickup(verified, grant, request)
    assert calls == ["/deliveries/" + grant["id"], "/heartbeat"]

    def disconnected(_policy, _secret, _path, **_kwargs):
        raise TimeoutError

    uncertain = grant | {"id": str(uuid4())}
    with pytest.raises(TimeoutError):
        pickup(verified, uncertain, disconnected)
    with pytest.raises(ValueError, match="requires reconciliation"):
        pickup(verified, uncertain, request)
    assert not (path.parent / (uncertain["id"] + ".blob")).exists()


def test_the_report_is_signed_bounded_and_never_undoes_a_delivery(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.from_private_bytes(bytes(32))  # synthetic
    policy = {"connector_id": "11111111-1111-4111-8111-111111111111"}
    secret = {"id": "22222222-2222-4222-8222-222222222222", "sha256": "ab" * 32, "size": 7}
    calls = []

    def accept(_policy, _secret, path, *, observation):
        calls.append(path)
        # The service rebuilds these exact bytes (backend/tests/test_connector_delivery.py uses the same text).
        key.public_key().verify(bytes.fromhex(observation["signature"]), OBSERVATION_DOMAIN + (
            '{"connector_id":"11111111-1111-4111-8111-111111111111","delivery_id":"22222222-2222-4222-8222-222222222222",'
            '"file_sha256":"' + "ab" * 32 + '","size":7,"transfer_id":"22222222-2222-4222-8222-222222222222"}').encode())
        assert set(observation) == {"file_sha256", "size", "signature"}

    assert report(policy, secret, bytes(32), accept) is True
    assert calls == ["/deliveries/" + secret["id"] + "/observation"]

    def refuse(*_args, **_kwargs):
        calls.append("refused")
        raise ValueError

    assert report(policy, secret, bytes(32), refuse) is False
    assert calls.count("refused") == 3

    root = ensure_dir(tmp_path / "control", "control", private=True)
    inbox = ensure_dir(root / "inbox", "inbox", private=True)
    policy = dict(origin="https://gateway.example.test", connector_id=str(uuid4()), destination="staging",
                  expires_at=(datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                  root=str(tmp_path / "managed"), operation="WINDOWS_PICKUP")
    body = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("ascii")
    write_exclusive(root / "policy.json", json.dumps({"policy": policy, "signature": key.sign(POLICY_DOMAIN + body).hex()}).encode())
    write_exclusive(root / "public-key.hex", key.public_key().public_bytes_raw().hex().encode())
    write_exclusive(root / "observation-key.hex", bytes(32).hex().encode())
    for accepted, state in ((True, "DELIVERED"), (False, "DELIVERED_UNREPORTED")):
        write_exclusive(inbox / "pickup.json", b'{"synthetic":true}')
        assert process_slot(root, deliver=lambda *_: None, tell=lambda *_, accepted=accepted: accepted) == state
        assert process_slot(root) == "IDLE"


def test_service_holds_failed_slot_across_restart(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    root = ensure_dir(tmp_path / "control", "control", private=True)
    inbox = ensure_dir(root / "inbox", "inbox", private=True)
    key = Ed25519PrivateKey.generate()
    policy = dict(origin="https://gateway.example.test", connector_id=str(uuid4()), destination="staging",
                  expires_at=(datetime.now(UTC) + timedelta(minutes=10)).isoformat(),
                  root=str(tmp_path / "managed"), operation="WINDOWS_PICKUP")
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":")).encode("ascii")
    write_exclusive(root / "policy.json", json.dumps(
        {"policy": policy, "signature": key.sign(POLICY_DOMAIN + canonical).hex()}).encode())
    write_exclusive(root / "public-key.hex", key.public_key().public_bytes_raw().hex().encode())
    write_exclusive(inbox / "processing.json", b'{"synthetic":true}')
    attempts = []

    def fail(_policy, request):
        attempts.append(request)
        raise TimeoutError

    assert process_slot(root, deliver=fail) == "HELD"
    assert process_slot(root, deliver=fail) == "HELD"
    assert attempts == [{"synthetic": True}] and not (inbox / "processing.json").exists()
