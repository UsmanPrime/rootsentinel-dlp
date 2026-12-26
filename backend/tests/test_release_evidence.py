"""The log keeps its MAC once it has one, and the status page shows only events that match their own signed head."""
import json

import pytest
from sqlalchemy import text

from app.errors import DomainError

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401
from .test_tenant_release import delivery  # noqa: F401


class Mac:
    """A synthetic MAC service."""
    def __init__(self, tenant):
        self.tenant = tenant

    def sign(self, payload):
        return {"key_id": "synthetic", "epoch": 1, "tag": "a" * 64}

    def verify(self, payload, evidence):
        if evidence != self.sign(payload):
            raise DomainError("AUDIT_MAC_INVALID", 503)


def test_a_later_event_without_a_mac_fails_the_verification_and_the_next_release(delivery, monkeypatch):
    owner, _, _, scan, witness, _ = delivery
    service = witness.service  # the service that answers the owner's requests

    def deliver(mac):
        path = scan()
        service.audit_mac = mac
        return owner.post(path + "/release")

    mac = Mac(service.tenant)
    assert deliver(None).status_code == 200  # a log may start before the MAC service is commissioned
    assert deliver(mac).status_code == 200
    assert service.verify_rotation()["state"] == "MATCHED"
    # Something that holds the signing key writes an event without a MAC. Its head and the witness agree with it.
    with monkeypatch.context() as forger:
        forger.setattr(type(service), "_verify_event_mac", lambda self, event: None)
        forger.setattr(type(service), "_mac_start", lambda self, s: None)  # it has no service that would refuse to go on without a MAC
        assert deliver(None).status_code == 200
    service.audit_mac = mac
    with pytest.raises(DomainError, match="AUDIT_MAC_MISSING"):
        service.verify_rotation()
    refused = deliver(mac)
    assert (refused.status_code, refused.json()["error"]["code"]) == (503, "AUDIT_MAC_MISSING")


def owner_only(db, statement, **values):
    """Only the owner of the database can do this, because the trigger has to go first."""
    postgres = db.engine.dialect.name == "postgresql"
    with db.transaction() as s:
        if postgres:
            s.execute(text("ALTER TABLE enterprise_release_attempts DISABLE TRIGGER USER"))
        else:
            for (name,) in s.execute(text("SELECT name FROM sqlite_master WHERE type = 'trigger' "
                                          "AND tbl_name = 'enterprise_release_attempts'")).all():
                s.execute(text(f"DROP TRIGGER {name}"))
        assert s.execute(text(statement), values).rowcount


def test_the_status_page_refuses_an_event_that_does_not_match_its_signed_head(delivery, system):
    owner, _, _, scan, _, _ = delivery
    paths = [scan(), scan()]
    for path in paths:
        assert owner.post(path + "/release").status_code == 200
    first, second = (path.rsplit("/", 1)[-1] for path in paths)
    event = owner.get(paths[0]).json()["release_event"]
    forged = json.dumps(event | {"actor": "00000000-0000-0000-0000-000000000000"}, sort_keys=True, separators=(",", ":"))
    owner_only(system[1], "UPDATE enterprise_release_attempts SET event = :event WHERE job_id = :job", event=forged, job=first)
    refused = owner.get(paths[0])
    assert (refused.status_code, refused.json()["error"]["code"]) == (503, "AUDIT_HEAD_INVALID")
    assert owner.get(paths[1]).json()["release_event"]["job_id"] == second


def test_the_status_page_refuses_the_event_of_another_transfer(delivery, system):
    owner, _, _, scan, _, _ = delivery
    paths = [scan(), scan()]
    for path in paths:
        assert owner.post(path + "/release").status_code == 200
    first, second = (path.rsplit("/", 1)[-1] for path in paths)
    owner_only(system[1], "DELETE FROM enterprise_release_attempts WHERE job_id = :old", old=first)
    owner_only(system[1], "UPDATE enterprise_release_attempts SET job_id = :new WHERE job_id = :old", new=first, old=second)
    assert owner.get(paths[0]).json()["error"]["code"] == "AUDIT_HEAD_INVALID"
