import base64
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
import socket
import ssl
from threading import Thread
from time import monotonic, sleep

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import pytest
import uvicorn

from app.checkpoint_http import HTTPSigner, TrustHTTP, create_signer_app, create_witness_app
from app.checkpoint_trust import CheckpointWitness
from app.crypto.transparency import MerkleLog, STH_FIELDS, leaf_hash, sth_bytes, verify_head
from app.errors import DomainError

from .test_checkpoint_trust import head, signer


def test_signer_authentication_epoch_and_log_binding():
    provider, key = signer(1)
    service = create_signer_app(bearer="S" * 43, log_id="synthetic-log", active=provider.active, sign=key.sign)
    tree = MerkleLog()
    tree.append(leaf_hash(b"synthetic"))
    fields = {name: value for name, value in head(provider, tree, "synthetic-log").items() if name in STH_FIELDS}
    body = dict(key_id=provider.active_id, epoch=1, message=base64.b64encode(sth_bytes(fields)).decode("ascii"))
    with TestClient(service) as client:
        assert client.post("/v1/sign", json=body).status_code == 401
        headers = {"Authorization": "Bearer " + "S" * 43}
        assert client.post("/v1/sign", json=body | {"epoch": 2}, headers=headers).status_code == 422
        wrong = base64.b64encode(sth_bytes(fields | {"log_id": "different"})).decode("ascii")
        assert client.post("/v1/sign", json=body | {"message": wrong}, headers=headers).status_code == 422
        response = client.post("/v1/sign", json=body, headers=headers)
        assert response.status_code == 200
        assert verify_head(provider.active.public_key, fields, bytes.fromhex(response.json()["signature"]))


def test_witness_http_acks_commit_and_refuses_rollback(tmp_path):
    gateway, _ = signer(1)
    witness_key, private = signer(1)
    witness = CheckpointWitness(tmp_path / "witness.db", "synthetic-log", gateway.public, (), witness_key.active, private.sign)
    tree = MerkleLog()
    tree.append(leaf_hash(b"initial synthetic leaf"))
    first = head(gateway, tree, "synthetic-log")
    witness.initialize(first)
    tree.append(leaf_hash(b"next synthetic leaf"))
    next_head = head(gateway, tree, "synthetic-log")
    proof = [node.hex() for node in tree.consistency_proof(1, 2)]
    with TestClient(create_witness_app(bearer="W" * 43, witness=witness)) as client:
        assert client.post("/v1/checkpoint", json={"head": next_head, "proof": proof}).status_code == 401
        headers = {"Authorization": "Bearer " + "W" * 43}
        accepted = client.post("/v1/checkpoint", json={"head": next_head, "proof": proof}, headers=headers)
        assert accepted.json()["tree_size"] == 2
        assert client.post("/v1/checkpoint", json={"head": first, "proof": []}, headers=headers).status_code == 503
        assert client.post("/v1/checkpoint/status", json={"log_id": "synthetic-log"}, headers=headers).json() == accepted.json()


def test_external_signer_transport_requires_trusted_tls_and_bearer(tmp_path):
    tls_key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic loopback test")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(tls_key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(minutes=5))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(tls_key, None))
    certfile, keyfile = tmp_path / "loopback-cert.pem", tmp_path / "loopback-key.pem"
    certfile.write_bytes(cert.public_bytes(Encoding.PEM))
    keyfile.write_bytes(tls_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    keyfile.chmod(0o600)

    provider, signing_key = signer(1)
    service = create_signer_app(bearer="S" * 43, log_id="synthetic-log", active=provider.active, sign=signing_key.sign)
    tree = MerkleLog()
    tree.append(leaf_hash(b"synthetic TLS request"))
    fields = {name: value for name, value in head(provider, tree, "synthetic-log").items() if name in STH_FIELDS}
    message = sth_bytes(fields)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(service, ssl_certfile=str(certfile), ssl_keyfile=str(keyfile),
                                               lifespan="off", access_log=False, log_config=None))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            deadline = monotonic() + 5
            while not server.started and thread.is_alive() and monotonic() < deadline:
                sleep(0.01)
            assert server.started
            origin = f"https://127.0.0.1:{listener.getsockname()[1]}"
            context = ssl.create_default_context(cafile=str(certfile))
            for transport in (TrustHTTP(origin, "S" * 43), TrustHTTP(origin, "X" * 43, context=context)):
                with pytest.raises(DomainError, match="TRUST_TRANSPORT_UNAVAILABLE"):
                    HTTPSigner(transport)(provider.active_id, 1, message)
            authenticated = HTTPSigner(TrustHTTP(origin, "S" * 43, context=context))
            assert verify_head(provider.active.public_key, fields, authenticated(provider.active_id, 1, message))
        finally:
            server.should_exit = True
            thread.join(timeout=5)
    assert not thread.is_alive()
