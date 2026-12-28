"""The first event that needs a MAC is stored, so removing MACs later never looks like a log that had none."""
import json

from alembic import command
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import tenant_release
from app.crypto.log_tail import LogTail
from app.crypto.transparency import leaf_hash
from app.db import now
from app.errors import DomainError
from app.tenant_api import PREFIX
from app.tenant_release import ReleaseAttempt

from .test_enterprise_identity import idp  # noqa: F401
from .test_release_evidence import Mac, owner_only
from .test_release_frontier import upgrade
from .test_release_race import unlimited
from .test_tenant_api import tenants  # noqa: F401
from .test_tenant_release import delivery  # noqa: F401

ABSENT = object()
GOOD = {"key_id": "synthetic", "epoch": 1, "tag": "a" * 64}
MALFORMED = {"absent": ABSENT, "null": None, "empty text": "", "text": "a" * 64, "empty": {}, "list": [], "number": 0, "true": True,
             "no tag": {"key_id": "synthetic", "epoch": 1}, "null tag": GOOD | {"tag": None}, "empty tag": GOOD | {"tag": ""},
             "short tag": GOOD | {"tag": "a" * 63}, "upper case tag": GOOD | {"tag": "A" * 64}, "epoch as text": GOOD | {"epoch": "1"},
             "true as epoch": GOOD | {"epoch": True}, "no key": {"epoch": 1, "tag": "a" * 64}, "empty key": GOOD | {"key_id": ""}}


@pytest.fixture
def log(delivery, monkeypatch):
    owner, _, _, scan, witness, _ = delivery
    service, encode = witness.service, tenant_release._json
    mac = Mac(service.tenant)

    def release(custody=mac, shape=GOOD):
        """With another ``shape``: something that can write rows and use the signer stores an event with that MAC."""
        def forged(value):
            if isinstance(value, dict) and "custody_mac" in value and shape is not GOOD:
                value = {key: entry for key, entry in value.items() if key != "custody_mac"}
                value |= {} if shape is ABSENT else {"custody_mac": shape}
            return encode(value)

        path = scan()
        service.audit_mac = custody
        with monkeypatch.context() as patch:
            patch.setattr(tenant_release, "_json", forged)
            answer = owner.post(path + "/release")
        return answer.status_code, None if answer.status_code == 200 else answer.json()["error"]["code"]

    return service, mac, release


def start(service):
    with service.jobs.database.transaction() as s:
        service.jobs._scope(s, service.tenant)
        return s.scalar(text("SELECT sequence FROM enterprise_release_mac_starts"))


def strip(service, db):
    """The owner of the database removes every MAC and signs all heads again. Only the witness still knows the old log."""
    with db.transaction() as s:
        rows = [(row.job_id, json.loads(row.event)) for row in s.scalars(select(ReleaseAttempt).order_by(ReleaseAttempt.sequence))]
    tree = service._tree()
    for job, event in rows:
        event.pop("custody_mac", None)
        canonical, frontier = tenant_release._json(event), tree.frontier()
        tree = LogTail(tree.size, frontier)
        tree.append(leaf_hash(canonical.encode("ascii")))
        owner_only(db, "UPDATE enterprise_release_attempts SET event = :event, signed_head = :head, frontier = :frontier WHERE job_id = :job",
                   event=canonical, head=tenant_release._json(service._head(tree, now())), frontier=frontier, job=job)


@pytest.mark.parametrize("shape", MALFORMED.values(), ids=MALFORMED)
def test_a_null_empty_or_malformed_mac_counts_as_missing(log, shape):
    service, mac, release = log
    assert release() == (200, None) and service.verify_rotation()["state"] == "MATCHED"
    assert release(shape=shape) == (200, None)  # this is the event of the writer
    with pytest.raises(DomainError, match="AUDIT_MAC_MISSING"):
        service.verify_rotation()
    assert release() == (503, "AUDIT_MAC_MISSING")


@pytest.mark.parametrize("shape", [ABSENT, None], ids=["absent", "null"])
def test_the_only_event_needs_its_mac(log, shape):
    service, _, release = log
    assert release(shape=shape) == (200, None)
    with pytest.raises(DomainError, match="AUDIT_MAC_MISSING"):
        service.verify_rotation()
    assert release() == (503, "AUDIT_MAC_MISSING")


def test_removing_every_mac_is_noticed(log, system):
    service, _, release = log
    assert [release() for _ in range(3)] == [(200, None)] * 3
    strip(service, system[1])
    with pytest.raises(DomainError, match="AUDIT_MAC_MISSING"):
        service.verify_rotation()
    assert release() == (503, "AUDIT_MAC_MISSING")


def test_a_log_may_start_before_the_mac_service_and_the_number_is_the_first_event_with_a_mac(log):
    service, _, release = log
    assert [release(None), release(None)] == [(200, None)] * 2 and start(service) is None
    assert [release(), release()] == [(200, None)] * 2 and start(service) == 4
    assert service.verify_rotation()["state"] == "MATCHED"


def test_a_middle_event_without_a_mac_is_found_by_the_complete_check(log, system):
    service, _, release = log
    assert [release(), release(shape=ABSENT)] == [(200, None)] * 2
    with pytest.raises(DomainError, match="AUDIT_MAC_MISSING"):
        service.verify_rotation()


@pytest.mark.parametrize("stripped", [False, True])
def test_a_log_in_use_with_macs_never_continues_without_the_service(log, system, stripped):
    service, _, release = log
    assert release() == (200, None)
    if stripped:
        strip(service, system[1])
    assert release(None) == (503, "AUDIT_MAC_UNAVAILABLE")
    with pytest.raises(DomainError, match="AUDIT_MAC"):
        service.verify_rotation()


def test_events_with_macs_and_no_stored_number_are_refused(log, system):
    service, _, release = log
    assert release() == (200, None)
    drop_start(system[1])
    with pytest.raises(DomainError, match="AUDIT_MAC_MISSING"):
        service.verify_rotation()
    assert release() == (503, "AUDIT_MAC_MISSING")


def drop_start(db):
    """Only the owner of the database can do this, because the trigger has to go first."""
    postgres = db.engine.dialect.name == "postgresql"
    with db.transaction() as s:
        s.execute(text("DROP TRIGGER enterprise_mac_start_immutable ON enterprise_release_mac_starts" if postgres
                       else "DROP TRIGGER enterprise_mac_start_no_delete"))
        assert s.execute(text("DELETE FROM enterprise_release_mac_starts")).rowcount == 1


def test_the_stored_number_cannot_be_changed_or_point_to_nothing(log, system, tenants):
    service, _, release = log
    assert release(None) == (200, None)
    insert = "INSERT INTO enterprise_release_mac_starts (tenant_id, sequence) VALUES (:t, :n)"
    with pytest.raises(DBAPIError), service.jobs.database.transaction() as s:
        service.jobs._scope(s, service.tenant)
        s.execute(text(insert), {"t": service.tenant, "n": 99})
    assert release() == (200, None) and start(service) == 3
    for statement in ("UPDATE enterprise_release_mac_starts SET sequence = 2", "DELETE FROM enterprise_release_mac_starts"):
        with pytest.raises(DBAPIError), system[1].transaction() as s:
            s.execute(text(statement))
        if system[1].engine.dialect.name == "postgresql":
            with pytest.raises(DBAPIError, match="permission denied"), service.jobs.database.transaction() as s:
                service.jobs._scope(s, service.tenant)
                s.execute(text(statement))
    if system[1].engine.dialect.name == "postgresql":
        with service.jobs.database.transaction() as s:
            service.jobs._scope(s, tenants[1])
            assert s.scalar(text("SELECT count(*) FROM enterprise_release_mac_starts")) == 0


def test_the_migration_finds_the_number_of_an_existing_log_and_keeps_it(log, system):
    service, _, release = log
    unlimited(service)
    assert [release(None), release(), release()] == [(200, None)] * 3
    with pytest.raises(RuntimeError, match="Preserve the number"):
        command.downgrade(system[3], "0031")
    drop_start(system[1])
    command.downgrade(system[3], "0031")
    if system[1].engine.dialect.name == "postgresql":  # until the operator applies the grants file, nothing is released
        command.upgrade(system[3], "head")
        assert release() == (503, "RELEASE_GRANTS_MISSING")
    upgrade(system, service.jobs)
    assert start(service) == 3 and service.verify_rotation()["state"] == "MATCHED"
    assert release() == (200, None)


@pytest.mark.parametrize("missing", ["SELECT", "INSERT"])
def test_a_missing_grant_is_named_and_the_dependency_check_shows_it(log, delivery, system, missing):
    """SQLite has no grants, so there the table itself is out of reach."""
    service, mac, _ = log
    owner, _, _, scan, _, jobs = delivery
    service.audit_mac = mac
    postgres = system[1].engine.dialect.name == "postgresql"
    if postgres:
        with jobs.database.transaction() as s:
            role = s.scalar(text("SELECT current_user"))
        take, give = (f"{verb} {missing} ON enterprise_release_mac_starts {way} {role}" for verb, way in (("REVOKE", "FROM"), ("GRANT", "TO")))
    elif missing == "INSERT":
        pytest.skip("needs PostgreSQL")
    else:
        take = "ALTER TABLE enterprise_release_mac_starts RENAME TO out_of_reach"
        give = "ALTER TABLE out_of_reach RENAME TO enterprise_release_mac_starts"

    def change(statement):
        with system[1].transaction() as s:
            s.execute(text(statement))

    path = scan()
    assert owner.get(PREFIX + "/operations/dependencies").json()["healthy"] is True
    change(take)
    answer = owner.post(path + "/release")
    assert (answer.status_code, answer.json()["error"]["code"]) == (503, "RELEASE_GRANTS_MISSING")
    report = owner.get(PREFIX + "/operations/dependencies").json()
    assert report["healthy"] is False and report["checks"]["witness"] == "RELEASE_GRANTS_MISSING"
    change(give)
    assert owner.get(PREFIX + "/operations/dependencies").json()["healthy"] is True
    assert owner.post(path + "/release").status_code == 200  # the refused attempt used nothing up


def test_another_database_error_is_not_called_a_missing_grant(log, monkeypatch):
    service, _, _ = log

    def broken(_):
        raise DBAPIError("SELECT", {}, Exception("server closed the connection"))

    with pytest.raises(DBAPIError), service.jobs.database.transaction() as s:
        monkeypatch.setattr(s, "scalar", broken)
        service._mac_start(s)
