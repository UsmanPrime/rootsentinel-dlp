"""Migration 0007: audit_events.actor_id is bound to the actor inside the HMAC'd payload."""
from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
from uuid import uuid4

from alembic import command
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DatabaseError

from app.audit import AuditService, EventPayload, KeyRing, verify_records
from app.crypto.transparency import MerkleLog, event_leaf, leaf_hash
from app.gateway_models import AuditEvent
from app.models import User
from app.transparency import SigningKeys

MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0007_audit_actor_binding.py"


def load_migration():
    spec = importlib.util.spec_from_file_location("migration_0007", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def service(settings):
    return AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root,
                        SigningKeys.load(settings.transparency_key_file))


@contextmanager
def triggers_off(db):
    """What a database administrator can do: switch the append-only trigger off for a moment."""
    with db.transaction() as s:
        if db.engine.dialect.name == "sqlite":
            definition = s.execute(text("SELECT sql FROM sqlite_master WHERE name = 'immutable_audit_events_update'")).scalar()
            s.execute(text("DROP TRIGGER immutable_audit_events_update"))
            try:
                yield s
            finally:
                s.execute(text(definition.replace("CREATE TRIGGER", "CREATE TRIGGER IF NOT EXISTS", 1)))
        else:
            s.execute(text("ALTER TABLE audit_events DISABLE TRIGGER immutable_audit_events"))
            yield s
            s.execute(text("ALTER TABLE audit_events ENABLE TRIGGER immutable_audit_events"))


def legacy_chain(system):
    """A chain as migration 0006 left it: valid MACs and a signed tree head, with the actor_id column NULL.

    Returns the audit service and the actors written: an administrator, a visitor, and no actor at all."""
    settings, db, actors, cfg = system
    command.downgrade(cfg, "0006")
    audit = service(settings)
    with db.transaction() as s:
        visitor = User(username="visitor-legacy", role="VISITOR", password_hash="!visitor-no-password")
        s.add(visitor)
        s.flush()
        visitor_id = visitor.id
    admin_id = actors["admin"].id
    with db.transaction() as s:
        audit.append(s, "VISITOR_ENTERED", visitor_id, visitor_id)
        audit.append(s, "POLICY_CHANGED", admin_id, str(uuid4()), policy_id=str(uuid4()))
        audit.append(s, "AUDIT_VERIFIED")                          # a system event: no actor
        audit.append(s, "POLICY_CHANGED", admin_id, str(uuid4()), policy_id=str(uuid4()))
    with db.transaction() as s:
        audit.sign_head(s)
    with triggers_off(db) as s:
        s.execute(text("UPDATE audit_events SET actor_id = NULL"))
    return audit, {"admin": admin_id, "visitor": visitor_id}


def tree_facts(db):
    """Root, every inclusion proof and the stored signed heads, computed only from stored bytes."""
    with db.transaction() as s:
        rows = s.execute(select(AuditEvent.canonical, AuditEvent.mac).order_by(AuditEvent.sequence)).all()
        heads = s.execute(text("SELECT tree_size, log_id, root_hash, timestamp, key_id, signature FROM transparency_heads ORDER BY tree_size")).all()
    tree = MerkleLog()
    for canonical, mac in rows:
        tree.append(leaf_hash(event_leaf(canonical, mac)))
    return {"rows": [tuple(r) for r in rows], "root": tree.root().hex(),
            "proofs": [[p.hex() for p in tree.inclusion_proof(i)] for i in range(tree.size)],
            "heads": [tuple(h) for h in heads]}


def columns(db):
    with db.transaction() as s:
        return s.execute(text("SELECT sequence, actor_id FROM audit_events ORDER BY sequence")).all()


def payload_actors(db):
    with db.transaction() as s:
        return [(seq, json.loads(c)["actor_id"]) for seq, c in s.execute(text("SELECT sequence, canonical FROM audit_events ORDER BY sequence"))]


def test_backfill_fills_only_null_rows_from_the_payload_and_changes_no_hash(system):
    settings, db, actors, cfg = system
    audit, who = legacy_chain(system)
    assert all(actor is None for _, actor in columns(db))
    before = tree_facts(db)
    assert before["heads"], "a signed tree head exists before the upgrade"
    command.upgrade(cfg, "0007")
    after = tree_facts(db)
    assert after == before                                          # rows, root, every inclusion proof, stored heads
    expected = [(1, who["visitor"]), (2, who["admin"]), (3, None), (4, who["admin"])]
    assert columns(db) == expected == payload_actors(db)
    with db.transaction() as s:
        assert service(settings).verify(s)["valid"] is True         # the HMAC chain still verifies, column included


def test_migration_parser_and_the_application_parser_agree_on_every_row(system):
    settings, db, actors, cfg = system
    legacy_chain(system)
    migration = load_migration()
    with db.transaction() as s:
        rows = s.execute(text("SELECT sequence, canonical FROM audit_events ORDER BY sequence")).all()
    assert len(rows) == 4
    for sequence, canonical in rows:
        assert migration.payload_actor(canonical) == EventPayload.model_validate_json(canonical).actor_id, sequence
    # and on what the application would refuse, the migration refuses too
    good = json.loads(rows[0][1])
    for bad in ({**good, "actor_id": good["actor_id"].upper()}, {**good, "actor_id": 7}, {k: v for k, v in good.items() if k != "actor_id"}):
        with pytest.raises(ValueError):
            migration.payload_actor(json.dumps(bad))
    with pytest.raises(ValueError):
        migration.payload_actor("[]")


@pytest.mark.parametrize("fault", ["different_actor", "payload_unreadable", "payload_uppercase", "payload_no_actor_key", "payload_actor_not_text"])
def test_an_unsound_row_aborts_the_upgrade_and_leaves_the_table_unchanged(system, fault):
    settings, db, actors, cfg = system
    audit, who = legacy_chain(system)
    with db.transaction() as s:
        canonical = s.execute(text("SELECT canonical FROM audit_events WHERE sequence = 2")).scalar()
    body = json.loads(canonical)
    broken = {"payload_unreadable": "not json at all",
              "payload_uppercase": json.dumps({**body, "actor_id": body["actor_id"].upper()}),
              "payload_no_actor_key": json.dumps({k: v for k, v in body.items() if k != "actor_id"}),
              "payload_actor_not_text": json.dumps({**body, "actor_id": 5})}.get(fault)
    with triggers_off(db) as s:
        if broken is not None:
            s.execute(text("UPDATE audit_events SET canonical = :c WHERE sequence = 2"), {"c": broken})
        else:
            s.execute(text("UPDATE audit_events SET actor_id = :a WHERE sequence = 2"), {"a": str(uuid4())})
    before_columns = columns(db)
    before_facts = tree_facts(db)
    with pytest.raises(RuntimeError, match=r"audit event 2:"):
        command.upgrade(cfg, "0007")
    assert columns(db) == before_columns                           # nothing was filled, nothing overwritten
    assert tree_facts(db) == before_facts
    with db.transaction() as s:
        assert s.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0006"
    # the append-only trigger of the failed run is intact
    with pytest.raises(DatabaseError), db.transaction() as s:
        s.execute(text("DELETE FROM audit_events"))


def raw_insert(s, sequence, canonical, actor):
    stream = s.execute(text("SELECT stream_id FROM audit_heads")).scalar()
    s.execute(text("INSERT INTO audit_events (id, stream_id, sequence, canonical, mac, actor_id) "
                   "VALUES (:id, :stream, :seq, :canonical, :mac, :actor)"),
              {"id": str(uuid4()), "stream": stream, "seq": sequence, "canonical": canonical, "mac": "0" * 64, "actor": actor})


def test_the_database_refuses_a_mismatched_actor_in_both_directions(system):
    settings, db, actors, cfg = system
    some, other = str(uuid4()), str(uuid4())
    with_actor = json.dumps({"actor_id": some})
    without_actor = json.dumps({"actor_id": None})
    for sequence, canonical, actor in [(901, with_actor, other),        # a different actor
                                       (902, with_actor, None),         # NULL while the payload names an actor
                                       (903, without_actor, some),      # an actor while the payload names none
                                       (904, with_actor, some.upper())]:  # case differs
        with pytest.raises(DatabaseError), db.transaction() as s:
            raw_insert(s, sequence, canonical, actor)
    with db.transaction() as s:                                         # the two matching shapes are accepted
        raw_insert(s, 905, with_actor, some)
        raw_insert(s, 906, without_actor, None)
        assert s.execute(text("SELECT COUNT(*) FROM audit_events WHERE sequence >= 900")).scalar() == 2
        s.rollback()
    # even with the append-only trigger off, the binding holds against an UPDATE
    with db.transaction() as s:
        raw_insert(s, 907, with_actor, some)
    with pytest.raises(DatabaseError), triggers_off(db) as s:
        s.execute(text("UPDATE audit_events SET actor_id = :a WHERE sequence = 907"), {"a": other})


def test_append_only_triggers_still_reject_update_and_delete_after_the_backfill(system):
    settings, db, actors, cfg = system
    legacy_chain(system)
    command.upgrade(cfg, "0007")
    for sql in ("UPDATE audit_events SET mac = 'x'", "UPDATE audit_events SET actor_id = NULL", "DELETE FROM audit_events"):
        with pytest.raises(DatabaseError), db.transaction() as s:
            s.execute(text(sql))
    with db.transaction() as s:
        if db.engine.dialect.name == "sqlite":
            names = {r[0] for r in s.execute(text("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_events'"))}
            assert {"immutable_audit_events_update", "immutable_audit_events_delete"} <= names
        else:
            states = dict(s.execute(text("SELECT tgname, tgenabled FROM pg_trigger WHERE tgrelid = 'audit_events'::regclass AND NOT tgisinternal")).all())
            assert states == {"immutable_audit_events": "O"}


def test_application_verification_fails_closed_on_a_column_that_differs(system):
    settings, db, actors, cfg = system
    audit = service(settings)
    with db.transaction() as s:
        row = audit.append(s, "POLICY_CHANGED", actors["admin"].id, str(uuid4()), policy_id=str(uuid4()))
        assert row.actor_id == json.loads(row.canonical)["actor_id"] == actors["admin"].id   # taken from the payload
        system_row = audit.append(s, "AUDIT_VERIFIED")
        assert system_row.actor_id is None
        rows = list(s.scalars(select(AuditEvent).order_by(AuditEvent.sequence)))
        head = (rows[-1].sequence, rows[-1].mac)
        stream = rows[0].stream_id
        assert verify_records(rows, audit.keys, stream, *head)["valid"]
        for index, wrong in ((0, None), (0, str(uuid4())), (1, str(uuid4()))):
            original = rows[index].actor_id
            rows[index].actor_id = wrong
            result = verify_records(rows, audit.keys, stream, *head)
            assert result["valid"] is False and result["first_invalid_sequence"] == rows[index].sequence, (index, wrong)
            rows[index].actor_id = original
        s.rollback()


def test_downgrade_keeps_the_values_and_the_upgrade_runs_again(system):
    settings, db, actors, cfg = system
    audit, who = legacy_chain(system)
    command.upgrade(cfg, "0007")
    filled = columns(db)
    command.downgrade(cfg, "0006")
    assert columns(db) == filled                                       # backfilled values stay
    with db.transaction() as s:                                        # the binding is gone
        raw_insert(s, 950, json.dumps({"actor_id": None}), str(uuid4()))
        s.rollback()
    command.upgrade(cfg, "0007")
    assert columns(db) == filled
    with pytest.raises(DatabaseError), db.transaction() as s:
        raw_insert(s, 951, json.dumps({"actor_id": None}), str(uuid4()))


def test_an_empty_database_upgrades_cleanly(system):
    settings, db, actors, cfg = system
    command.downgrade(cfg, "0006")
    assert columns(db) == []
    command.upgrade(cfg, "0007")
    assert columns(db) == []
    with pytest.raises(DatabaseError), db.transaction() as s:
        raw_insert(s, 1, json.dumps({"actor_id": str(uuid4())}), None)
