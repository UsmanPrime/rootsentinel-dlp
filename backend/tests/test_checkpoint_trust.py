from dataclasses import replace
import json
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest

from app.api import create_app
from app.checkpoint_trust import CheckpointWitness, EpochKey, ExternalSigningProvider, ReleaseTrust
from app.crypto.transparency import MerkleLog, event_leaf, leaf_hash
from app.errors import DomainError
from app.receipt_reconciliation import ReceiptReconciler, observation_bytes

from .test_gateway import release, submit


def signer(epoch, history=()):
    private = Ed25519PrivateKey.generate()
    public = EpochKey(epoch, private.public_key().public_bytes_raw())
    return ExternalSigningProvider(public, history, lambda _key, _epoch, data: private.sign(data)), private


def head(provider, tree, log_id):
    fields = dict(log_id=log_id, tree_size=tree.size, root_hash=tree.root().hex(),
                  timestamp="2026-12-14T00:00:00.000000Z", key_id=provider.active_id)
    return fields | {"signature": provider.sign(fields).hex()}


def test_independent_witness_conflict_rollback_restart_and_key_rotation(tmp_path):
    old, _ = signer(1)
    current, _ = signer(2, (old.active,))
    witness_signer, witness_private = signer(1)
    tree = MerkleLog()
    tree.append(leaf_hash(b"first"))
    initial = head(old, tree, "test-log")
    path = tmp_path / "witness.db"
    witness = CheckpointWitness(path, "test-log", current.public, (), witness_signer.active, witness_private.sign)
    witness.initialize(initial)
    tree.append(leaf_hash(b"second"))
    committed = head(current, tree, "test-log")
    ReleaseTrust(witness, (witness_signer.active,)).require_ack(committed, tree.consistency_proof)

    reopened = CheckpointWitness(path, "test-log", current.public, (), witness_signer.active, witness_private.sign)
    assert reopened.latest("test-log")["tree_size"] == 2
    with pytest.raises(DomainError, match="WITNESS_ROLLBACK"):
        reopened.accept(initial, [])
    tree.truncate(1)
    tree.append(leaf_hash(b"conflicting"))
    with pytest.raises(DomainError, match="WITNESS_CONFLICT"):
        reopened.accept(head(current, tree, "test-log"), [])
    assert reopened.latest("test-log")["root_hash"] == committed["root_hash"]


def test_invalid_external_signer_response_never_falls_back():
    provider, _ = signer(1)
    bad = ExternalSigningProvider(provider.active, (), lambda *_: bytes(64))
    tree = MerkleLog()
    tree.append(leaf_hash(b"example"))
    with pytest.raises(DomainError, match="TRANSPARENCY_SIGNING_FAILED"):
        head(bad, tree, "test-log")


def test_connector_receipt_matches_only_its_witnessed_release(tmp_path):
    gateway, _ = signer(1)
    witness_signer, witness_private = signer(1)
    connector_signer, connector_private = signer(1)
    receipt = dict(connector_id=str(uuid4()), delivery_id=str(uuid4()), transfer_id=str(uuid4()),
                   file_sha256="a" * 64, size=87)
    canonical = json.dumps(dict(kind="RELEASE_STARTED", sequence=1, stream_id="test-log", resource_id=receipt["transfer_id"],
                                details=dict(digest=receipt["file_sha256"], size=receipt["size"])))
    mac = "b" * 64
    tree = MerkleLog()
    tree.append(leaf_hash(event_leaf(canonical, mac)))
    witness = CheckpointWitness(tmp_path / "receipt-witness.db", "test-log", gateway.public, (),
                                witness_signer.active, witness_private.sign)
    witness.initialize(head(gateway, tree, "test-log"))
    reconciler = ReceiptReconciler({receipt["connector_id"]: connector_signer.active.public_key}, (witness_signer.active,))
    proof = dict(checkpoint=witness.latest("test-log"), canonical=canonical, mac=mac, path=[])
    reconciler.verify_observation(receipt, connector_private.sign(observation_bytes(receipt)), **proof)
    wrong = receipt | {"file_sha256": "c" * 64}
    with pytest.raises(DomainError, match="CONNECTOR_OBSERVATION_UNRECONCILED"):
        reconciler.verify_observation(wrong, connector_private.sign(observation_bytes(wrong)), **proof)


def test_authenticated_release_requires_durable_ack_and_remains_single_use(system, login, tmp_path):
    gateway_signer, _ = signer(1)
    witness_signer, witness_private = signer(1)
    settings = replace(system[0], independent_release_required=True, transparency_key_file=None)
    with pytest.raises(ValueError, match="requires an external signer"):
        create_app(settings)

    class Endpoint:
        witness = None

        def latest(self, log_id):
            if self.witness is None:
                raise OSError("Synthetic outage")
            return self.witness.latest(log_id)

        def accept(self, received, proof):
            return self.witness.accept(received, proof)

    endpoint = Endpoint()
    trust = ReleaseTrust(endpoint, (witness_signer.active,))
    app = create_app(settings, signing_provider=gateway_signer, release_trust=trust)
    with TestClient(app, base_url=settings.origin, raise_server_exceptions=False) as client:
        client.headers["origin"] = settings.origin
        login(client)
        first = submit(client, b"Synthetic failed delivery").json()["id"]
        denied = release(client, first)
        assert denied.status_code == 503 and b"Synthetic failed delivery" not in denied.content
        assert release(client, first).status_code == 409

        with app.state.db.transaction() as session:
            anchor = app.state.gateway.audit.sign_head(session)
        witness = CheckpointWitness(tmp_path / "worker-witness.db", anchor["log_id"], gateway_signer.public, (),
                                    witness_signer.active, witness_private.sign)
        witness.initialize(anchor)
        endpoint.witness = witness
        second = submit(client, b"Synthetic confirmed delivery").json()["id"]
        issued = release(client, second)
        assert issued.status_code == 200 and issued.content == b"Synthetic confirmed delivery"
        assert witness.latest(anchor["log_id"])["tree_size"] > anchor["tree_size"]
        assert release(client, second).status_code == 409
