"""Two transfers may reach the witness out of order. A consumed release must still deliver, and only on proof."""
from dataclasses import replace

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import update

from app.api import create_app
from app.checkpoint_trust import CheckpointWitness, ReleaseTrust
from app.crypto.transparency import MerkleLog, leaf_hash
from app.errors import DomainError
from app.models import SessionRecord

from .test_checkpoint_trust import head, signer
from .test_enterprise_identity import idp  # noqa: F401
from .test_gateway import register, release, submit
from .test_tenant_api import tenants  # noqa: F401
from .test_tenant_release import CONTENT, delivery  # noqa: F401


class Interleaved:
    """Run one callback at a chosen point of the first witness exchange."""

    def __init__(self, witness):
        self.witness, self.before_latest, self.before_accept, self.after_accept = witness, None, None, None

    def _run(self, name):
        callback = getattr(self, name)
        setattr(self, name, None)
        if callback is not None:
            callback()

    def latest(self, log_id):
        self._run("before_latest")
        return self.witness.latest(log_id)

    def accept(self, received, proof):
        self._run("before_accept")
        ack = self.witness.accept(received, proof)
        self._run("after_accept")
        return ack


@pytest.mark.parametrize("moment", ["before_latest", "before_accept", "after_accept"])
def test_two_racing_tenant_transfers_are_both_delivered_once(delivery, moment):
    owner, _, _, scan, fault, _ = delivery
    first, second = scan(), scan()
    race = fault.witness = Interleaved(fault.witness)
    other = []
    setattr(race, moment, lambda: other.append(owner.post(second + "/release")))
    sent = owner.post(first + "/release")
    assert [(r.status_code, r.content) for r in (sent, *other)] == [(200, CONTENT)] * 2
    assert [owner.post(path + "/release").status_code for path in (first, second)] == [409, 409]
    assert owner.get(first).json()["signed_release_start"]["tree_size"] == 2
    assert owner.get(second).json()["signed_release_start"]["tree_size"] == 3


def test_a_lost_witness_response_is_resolved_from_the_signed_status(delivery):
    owner, _, _, scan, fault, _ = delivery
    race = fault.witness = Interleaved(fault.witness)

    def lose():
        raise OSError("Synthetic lost response")

    race.after_accept = lose
    path = scan()
    sent = owner.post(path + "/release")
    assert sent.status_code == 200 and sent.content == CONTENT
    assert owner.post(path + "/release").status_code == 409


def _covered(tmp_path):
    custody, _ = signer(1)
    witness_signer, witness_private = signer(1)
    tree = MerkleLog()
    for item in (b"genesis", b"mine", b"theirs"):
        tree.append(leaf_hash(item))
    earlier = MerkleLog()
    for item in (b"genesis", b"mine"):
        earlier.append(leaf_hash(item))
    witness = CheckpointWitness(tmp_path / "w.db", "log", custody.public, (), witness_signer.active, witness_private.sign)
    later = head(custody, tree, "log")
    witness.initialize(later)
    trust = ReleaseTrust(witness, (witness_signer.active,))
    evidence = lambda: [later, tree.consistency_proof(2, 3), tree.inclusion_proof(1, 3)]  # noqa: E731
    return custody, trust, head(custody, earlier, "log"), evidence


def test_a_later_witnessed_head_needs_every_part_of_its_proof(tmp_path):
    custody, trust, mine, evidence = _covered(tmp_path)

    def attempt(parts, *, leaf=leaf_hash(b"mine"), committed=mine):
        trust.require_ack(committed, lambda *_: [], leaf=leaf, covering=lambda size: parts, public_key=custody.public_key)

    attempt(evidence())
    with pytest.raises(DomainError, match="WITNESS_CONFLICT"):
        trust.require_ack(mine, lambda *_: [])                                    # a caller without proofs still refuses

    forged = evidence()
    forged[0] = forged[0] | {"signature": "00" * 64}
    resigned = evidence()                                                         # valid signature, not the witnessed head
    fields = {key: value for key, value in resigned[0].items() if key != "signature"} | {"timestamp": "2026-12-15T00:00:00.000000Z"}
    resigned[0] = fields | {"signature": custody.sign(fields).hex()}
    stranger, _ = signer(1)
    foreign = evidence()
    fields = {key: value for key, value in foreign[0].items() if key != "signature"} | {"key_id": stranger.active_id}
    foreign[0] = fields | {"signature": stranger.sign(fields).hex()}
    inconsistent, excluded = evidence(), evidence()
    inconsistent[1] = [bytes(32)] * len(inconsistent[1])
    excluded[2] = [bytes(32)] * len(excluded[2])
    for parts in (None, forged, resigned, foreign, inconsistent, excluded, [evidence()[0], [], []]):
        with pytest.raises(DomainError):
            attempt(parts)
    with pytest.raises(DomainError, match="WITNESS_CONFLICT"):
        attempt(evidence(), leaf=leaf_hash(b"another attempt"))
    fork = MerkleLog()
    for item in (b"genesis", b"forked"):
        fork.append(leaf_hash(item))
    with pytest.raises(DomainError, match="WITNESS_CONFLICT"):
        attempt(evidence(), leaf=leaf_hash(b"forked"), committed=head(custody, fork, "log"))


def test_a_log_that_was_rolled_back_below_the_witness_is_refused(delivery, monkeypatch):
    owner, _, _, scan, fault, _ = delivery
    first, second = scan(), scan()
    race = fault.witness = Interleaved(fault.witness)
    race.before_latest = lambda: owner.post(second + "/release").raise_for_status()
    # The database no longer holds the head that the witness acknowledged.
    monkeypatch.setattr("app.tenant_release.TenantRelease._covering", lambda *_: None)
    denied = owner.post(first + "/release")
    assert denied.status_code == 503 and CONTENT not in denied.content
    assert owner.post(first + "/release").status_code == 409


@pytest.fixture
def gateway(system, login, tmp_path):
    custody, _ = signer(1)
    witness_signer, witness_private = signer(1)
    race = Interleaved(None)
    settings = replace(system[0], independent_release_required=True)
    app = create_app(settings, signing_provider=custody, release_trust=ReleaseTrust(race, (witness_signer.active,)))
    with TestClient(app, base_url=settings.origin, raise_server_exceptions=False) as client:
        client.headers["origin"] = settings.origin
        login(client)
        submit(client, b"Synthetic first event")
        with app.state.db.transaction() as session:
            anchor = app.state.gateway.audit.sign_head(session)
        race.witness = CheckpointWitness(tmp_path / "gateway.db", anchor["log_id"], custody.public, (),
                                         witness_signer.active, witness_private.sign)
        race.witness.initialize(anchor)
        yield app, client, race


@pytest.mark.parametrize("moment", ["before_latest", "before_accept", "after_accept"])
def test_two_racing_gateway_transfers_are_both_delivered_once(gateway, moment):
    _, client, race = gateway
    first, second = (submit(client, content).json()["id"] for content in (b"Synthetic one", b"Synthetic two"))
    other = []
    setattr(race, moment, lambda: other.append(release(client, second)))
    sent = release(client, first)
    assert (sent.status_code, sent.content) == (200, b"Synthetic one")
    assert [(r.status_code, r.content) for r in other] == [(200, b"Synthetic two")]
    assert [release(client, item).status_code for item in (first, second)] == [409, 409]


@pytest.mark.parametrize("change,status", [("session", 401), ("registry", 409)])
def test_gateway_rechecks_eligibility_after_the_witness_wait(gateway, change, status):
    app, client, race = gateway
    content = b"Synthetic delivery that becomes stale"
    identifier = submit(client, content).json()["id"]

    def revoke():
        if change == "registry":
            register(client)
        else:
            with app.state.db.transaction() as session:
                session.execute(update(SessionRecord).values(revoked_at=SessionRecord.created_at))

    race.after_accept = revoke
    denied = release(client, identifier)
    assert denied.status_code == status and content not in denied.content
    if change == "registry":
        assert client.get(f"/api/v1/transfers/{identifier}").json()["state"] == "DELIVERY_UNKNOWN"
        assert release(client, identifier).status_code == 409
