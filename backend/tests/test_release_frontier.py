"""Tenant release cost no longer grows with the log, and stored frontiers are never trusted on their own."""
import json

from alembic import command
import pytest
from sqlalchemy import event, select, text

from app import tenant_release
from app.crypto.log_tail import LogTail
from app.crypto.transparency import MerkleLog, leaf_hash, verify_consistency, verify_inclusion
from app.errors import DomainError
from app.tenant_release import GENESIS, ReleaseAttempt

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import apply_grants, tenants  # noqa: F401
from .test_tenant_release import CONTENT, delivery  # noqa: F401


def test_a_log_restored_from_any_frontier_gives_the_same_roots_and_proofs():
    leaves = [leaf_hash(bytes([n])) for n in range(70)]
    full = MerkleLog()
    frontiers = [""]
    grown = LogTail()
    for item in leaves:
        full.append(item)
        grown.append(item)
        frontiers.append(grown.frontier())
    for base in range(len(leaves) + 1):
        tail = LogTail(base, frontiers[base])
        for item in leaves[base:]:
            tail.append(item)
        assert tail.frontier() == frontiers[-1]
        for size in range(max(base, 1), len(leaves) + 1):
            assert tail.root(size) == full.root(size)
            if base:
                proof = tail.consistency_proof(base, size)
                assert proof == full.consistency_proof(base, size)
                assert verify_consistency(base, size, full.root(base), full.root(size), proof)
            if size > base:
                path = tail.inclusion_proof(base, size)
                assert path == full.inclusion_proof(base, size)
                assert verify_inclusion(leaves[base], base, size, path, full.root(size))
    for size, frontier in ((3, frontiers[4]), (4, frontiers[4].upper()), (4, frontiers[4][:-1]), (-1, ""), (True, "00" * 32)):
        with pytest.raises(ValueError):
            LogTail(size, frontier)
    with pytest.raises(ValueError):
        LogTail(64, frontiers[64]).root(63)


def released(owner, scan, count):
    for _ in range(count):
        sent = owner.post(scan() + "/release")
        assert (sent.status_code, sent.content) == (200, CONTENT), sent.text


def attempts(system):
    with system[1].transaction() as s:
        return s.scalars(select(ReleaseAttempt).order_by(ReleaseAttempt.sequence)).all()


def expected_roots(system):
    """The algorithm before the frontier: rehash genesis and every event."""
    tree = MerkleLog()
    rows = attempts(system)
    tree.append(leaf_hash(GENESIS + rows[0].tenant_id.encode("ascii")))
    for row in rows:
        tree.append(leaf_hash(row.event.encode("ascii")))
        yield row, tree.root().hex()


def test_releases_continue_past_the_former_limit_with_unchanged_roots(system, delivery, monkeypatch):
    owner, _, _, scan, fault, _ = delivery
    monkeypatch.setattr(tenant_release, "EVENT_LIMIT", 1)               # one release may read one event only
    released(owner, scan, 4)
    for row, root in expected_roots(system):
        assert json.loads(row.signed_head)["root_hash"] == root
    assert fault.service.verify_rotation()["local_size"] == 5


@pytest.fixture
def on_insert():
    changes = []

    def apply(_mapper, _connection, target):
        for change in changes:
            change(target)

    event.listen(ReleaseAttempt, "before_insert", apply)
    yield changes
    event.remove(ReleaseAttempt, "before_insert", apply)


def test_rows_without_a_frontier_are_rehashed_once_within_the_limit(system, delivery, monkeypatch, on_insert):
    owner, _, _, scan, _, _ = delivery
    on_insert.append(lambda row: setattr(row, "frontier", None))        # rows written before migration 0029
    released(owner, scan, 2)
    on_insert.clear()
    monkeypatch.setattr(tenant_release, "EVENT_LIMIT", 1)
    path = scan()
    refused = owner.post(path + "/release")
    assert refused.status_code == 503 and refused.json()["error"]["code"] == "AUDIT_CAPACITY"
    monkeypatch.setattr(tenant_release, "EVENT_LIMIT", 2)
    assert owner.post(path + "/release").status_code == 200             # the refusal consumed nothing
    monkeypatch.setattr(tenant_release, "EVENT_LIMIT", 1)
    released(owner, scan, 1)
    for row, root in expected_roots(system):
        assert json.loads(row.signed_head)["root_hash"] == root


@pytest.mark.parametrize("bad", ["00" * 32, "zz", ""])
def test_a_wrong_stored_frontier_stops_the_next_release(system, delivery, bad):
    owner, _, _, scan, fault, _ = delivery
    released(owner, scan, 1)
    tamper(system, 2, "frontier = '" + bad + "'")
    path = scan()
    refused = owner.post(path + "/release")
    assert refused.status_code == 503 and refused.json()["error"]["code"] == "AUDIT_HEAD_INVALID"
    assert len(attempts(system)) == 1
    with pytest.raises(DomainError, match="AUDIT_HEAD_INVALID"):
        fault.service.verify_rotation()


def tamper(system, sequence, change="event = replace(event, 'tenant_id', 'tenant_ix')"):
    """What only a database owner can do: switch the append-only trigger off and change one stored row."""
    db = system[1]
    with db.transaction() as s:
        if db.engine.dialect.name == "sqlite":
            s.execute(text("DROP TRIGGER release_attempt_no_update"))
        else:
            s.execute(text("ALTER TABLE enterprise_release_attempts DISABLE TRIGGER release_attempt_immutable"))
        s.execute(text(f"UPDATE enterprise_release_attempts SET {change} WHERE sequence = :sequence"), {"sequence": sequence})


def test_the_last_event_is_checked_on_release_and_older_events_by_the_full_check(system, delivery):
    owner, _, _, scan, fault, _ = delivery
    released(owner, scan, 3)
    fault.service.verify_rotation()
    tamper(system, 2)
    released(owner, scan, 1)                                            # documented: found by the full check only
    with pytest.raises(DomainError, match="AUDIT_HEAD_INVALID"):
        fault.service.verify_rotation()


def test_a_changed_last_event_stops_the_next_release(system, delivery):
    owner, _, _, scan, _, _ = delivery
    released(owner, scan, 2)
    tamper(system, 3)
    assert owner.post(scan() + "/release").json()["error"]["code"] == "AUDIT_HEAD_INVALID"


def test_stored_frontiers_cannot_be_rewritten_by_the_application(system, delivery):
    owner, _, _, scan, _, jobs = delivery
    released(owner, scan, 1)
    row, = attempts(system)
    with pytest.raises(Exception):
        with jobs.database.transaction() as s:
            jobs._scope(s, row.tenant_id)
            s.execute(text("UPDATE enterprise_release_attempts SET frontier = NULL"))
    assert attempts(system)[0].frontier == row.frontier is not None


def clear_administrator_actions(db):
    """Only the owner of the database can do this: the trigger has to go first. The upgrade creates it again."""
    postgres = db.engine.dialect.name == "postgresql"
    with db.transaction() as s:
        s.execute(text("DROP TRIGGER enterprise_admin_action_immutable ON enterprise_admin_actions" if postgres
                       else "DROP TRIGGER enterprise_admin_action_no_delete"))
        assert s.execute(text("DELETE FROM enterprise_admin_actions")).rowcount


def upgrade(system, jobs):
    """The upgrade as the operations guide describes it: the migrations, then the grants file for the service role."""
    command.upgrade(system[3], "head")
    if system[1].engine.dialect.name == "postgresql":
        with jobs.database.transaction() as s:
            role = s.scalar(text("SELECT current_user"))
        with system[1].transaction() as s:
            apply_grants(system[1], s, role)


def test_downgrade_keeps_a_short_log_usable_and_refuses_a_long_one(system, delivery, on_insert):
    owner, _, _, scan, _, jobs = delivery
    released(owner, scan, 2)
    # The fixture protected a file, so there is a record of it. A downgrade that would lose it is refused first.
    with pytest.raises(RuntimeError, match="Preserve the administrator actions"):
        command.downgrade(system[3], "0030")
    clear_administrator_actions(system[1])
    command.downgrade(system[3], "0028")
    upgrade(system, jobs)
    assert [row.frontier for row in attempts(system)] == [None, None]
    released(owner, scan, 1)
    on_insert.append(lambda row: setattr(row, "sequence", 2002))
    owner.post(scan() + "/release")
    with pytest.raises(RuntimeError, match="0029 is required"):
        command.downgrade(system[3], "0028")
