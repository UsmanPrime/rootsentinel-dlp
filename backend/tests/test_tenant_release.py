from concurrent.futures import ThreadPoolExecutor
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.checkpoint_trust import CheckpointWitness, ReleaseTrust
from app.crypto import fingerprint_bytes
from app.errors import DomainError
from app.tenant_api import PREFIX, SESSION
from app.tenant_registry import TenantRegistry
from app.tenant_release import TenantRelease

from .test_checkpoint_trust import signer
from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401


PROPOSALS = PREFIX + "/release-policy/proposals"
CONTENT = b"Synthetic public delivery payload"
PROTECTED = b"Synthetic protected content"


class FaultingWitness:
    def __init__(self, witness):
        self.witness = witness
        self.fail = False
        self.after_ack = None

    def latest(self, log_id):
        return self.witness.latest(log_id)

    def accept(self, head, proof):
        if self.fail:
            raise DomainError("WITNESS_UNAVAILABLE", 503)
        ack = self.witness.accept(head, proof)
        if self.after_ack:
            self.after_ack()
        return ack


def newest(client):
    """The number that the policy page shows, which every proposal and decision has to send."""
    return client.get(PREFIX + "/release-policy").json()["newest_action"]


def approve(author, reviewer, allow, revision):
    response = author.post(PROPOSALS, json={"allow": allow, "base_revision": revision, "seen_action": newest(author)})
    assert response.status_code == 201, response.text
    decision = PROPOSALS + "/" + response.json()["id"] + "/decision"
    assert author.post(decision, json={"approved": True, "seen_action": newest(author)}).status_code == 403
    response = reviewer.post(decision, json={"approved": True, "seen_action": newest(reviewer)})
    assert response.status_code == 200, response.text
    assert response.json()["revision"] == revision + 1


@pytest.fixture
def delivery(tenants, tmp_path):
    tenant, other, _, spool, jobs, login = tenants
    custody, _ = signer(1)
    witness_signer, witness_private = signer(1)
    paths, witnesses = {}, {}

    def factory(flow):
        log = flow.tenant
        if log not in witnesses:
            paths[log] = tmp_path / (log + ".db")
            witness = CheckpointWitness(paths[log], log, custody.public, (), witness_signer.active, witness_private.sign)
            fault = FaultingWitness(witness)
            witnesses[log] = fault
            service = TenantRelease(flow, custody, ReleaseTrust(fault, (witness_signer.active,)))
            fault.service = service
            witness.initialize(service.anchor())
            return service
        return TenantRelease(flow, custody, ReleaseTrust(witnesses[log], (witness_signer.active,)))

    owner = login(tenant, "admin", factory)
    reviewer = login(tenant, "reviewer", factory)
    stranger = login(other, "analyst", factory)
    assert upload(owner, "/assets?label=Synthetic", PROTECTED).status_code == 201
    assert upload(owner, "/transfers", CONTENT, str(uuid4())).status_code == 409
    approve(owner, reviewer, True, 0)

    def scan(content=CONTENT):
        response = upload(owner, "/transfers", content, str(uuid4()))
        assert response.status_code == 202, response.text
        job = response.json()
        assert not job["release_authorized"]
        wake, = spool.deliveries()
        spool.deliver(jobs, wake, None, scoped_scan=TenantRegistry(jobs).scan)
        return PREFIX + "/transfers/" + job["id"]

    return owner, reviewer, stranger, scan, witnesses[tenant], jobs


def test_tenant_release_witnessed_and_single_use(delivery):
    owner, reviewer, stranger, scan, witness, _ = delivery
    path = scan()
    assert not owner.get(path).json()["release_authorized"]
    assert stranger.post(path + "/release").status_code == 404
    assert reviewer.post(path + "/release").status_code == 404
    sent = owner.post(path + "/release")
    assert sent.status_code == 200 and sent.content == CONTENT
    started = owner.get(path).json()
    assert started["release_started"] and started["signed_release_start"]["tree_size"] == 2
    assert started["release_event"]["merkle_root"] == fingerprint_bytes(CONTENT).manifest.merkle_root
    assert witness.latest(started["signed_release_start"]["log_id"])["tree_size"] == 2
    assert owner.post(path + "/release").status_code == 409
    denied = scan(PROTECTED)
    assert owner.get(denied).json()["incident_id"]
    assert owner.post(denied + "/release").status_code == 409


def test_rotation_verifies_each_committed_head_not_only_the_witnessed_tail(delivery, monkeypatch):
    owner, _, _, scan, witness, _ = delivery
    older = scan()
    assert owner.post(older + "/release").status_code == 200
    assert owner.post(scan() + "/release").status_code == 200
    assert witness.service.verify_rotation()["state"] == "MATCHED"
    verify = witness.service._verified_attempt

    def verify_restored(attempt, tree):
        if attempt.job_id == older.rsplit("/", 1)[-1]:
            head = json.loads(attempt.signed_head)
            head["signature"] = "00" * 64
            attempt = SimpleNamespace(signed_head=json.dumps(head), event=attempt.event)
        return verify(attempt, tree)

    monkeypatch.setattr(witness.service, "_verified_attempt", verify_restored)
    with pytest.raises(DomainError, match="AUDIT_HEAD_INVALID"):
        witness.service.verify_rotation()


def test_tenant_release_failure_stays_consumed(delivery):
    owner, _, _, scan, witness, _ = delivery
    path = scan()
    witness.fail = True
    response = owner.post(path + "/release")
    assert response.status_code == 503 and CONTENT not in response.content
    witness.fail = False
    assert owner.post(path + "/release").status_code == 409
    assert owner.get(path).json()["release_started"]


def test_tenant_release_rechecks_policy_registry_and_session(delivery):
    owner, reviewer, _, scan, witness, _ = delivery
    stale = scan()
    assert upload(owner, "/assets?label=Other", b"Other protected test data").status_code == 201
    assert owner.post(stale + "/release").status_code == 409
    stale = scan()
    approve(owner, reviewer, False, 1)
    assert owner.post(stale + "/release").status_code == 409
    approve(owner, reviewer, True, 2)
    path = scan()
    member = owner.get(PREFIX + "/session").json()["user_id"]
    witness.after_ack = lambda: reviewer.patch(PREFIX + "/members/" + member,
                                              json={"role": "TENANT_ADMIN", "enabled": False}).raise_for_status()
    response = owner.post(path + "/release")
    assert response.status_code == 401 and CONTENT not in response.content
    assert SESSION in owner.cookies


def test_concurrent_single_use_tenant_release(delivery):
    owner, _, _, scan, _, _ = delivery
    path = scan()
    with ThreadPoolExecutor(2) as executor:
        sent = list(executor.map(lambda _: owner.post(path + "/release"), range(2)))
    assert sorted(response.status_code for response in sent) == [200, 409]
    assert sum(response.content == CONTENT for response in sent) == 1
