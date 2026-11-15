"""Bind audit_events.actor_id to the actor inside the HMAC'd payload

Revision ID: 0007
Revises: 0006

The canonical payload (covered by the HMAC chain and the transparency leaves) is the single source of truth for the
actor. The actor_id column is a filter copy of it and is in neither the MAC input nor a Merkle leaf, so filling it
changes no MAC, leaf, root or proof.

Upgrade, in one transaction:
  1. every row's payload is read with a parser that lives in this file (a migration never imports application code
     that will change later); a payload that cannot be read, or a row whose column already names a different actor,
     stops the upgrade with the event sequence number. Nothing is overwritten or guessed;
  2. only rows whose column is NULL are filled, and only from their payload. Payloads without an actor stay NULL.
     The append-only trigger is switched off for that one statement and back on before the commit. On PostgreSQL
     only the named trigger is disabled (never ALL); SQLite has no such switch, so the update trigger is dropped
     and recreated from its stored definition;
  3. the binding is added: a CHECK constraint on PostgreSQL, BEFORE INSERT and BEFORE UPDATE triggers on SQLite
     (SQLite cannot add a CHECK without rebuilding the table).

Downgrade removes the binding only. The filled values stay, since they are derivable from the payload.
"""
import json
import re

from alembic import op
import sqlalchemy as sa

revision = '0007'
down_revision = '0006'
branch_labels = None
depends_on = None

BINDING = "ck_audit_actor_bound"
TRIGGER = "immutable_audit_events"
UUID_TEXT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def payload_actor(canonical):
    """The actor of one stored payload: None, or a lowercase canonical UUID string. Anything else raises."""
    value = json.loads(canonical)
    if not isinstance(value, dict) or "actor_id" not in value:
        raise ValueError("the payload has no actor_id key")
    actor = value["actor_id"]
    if actor is not None and not (isinstance(actor, str) and UUID_TEXT.fullmatch(actor)):
        raise ValueError("actor_id is neither null nor a lowercase canonical UUID")
    return actor


def plan(rows):
    """(sequence, actor) for every row that needs its column filled. Raises on the first row that is not sound."""
    fills = []
    for sequence, column, canonical in rows:
        try:
            actor = payload_actor(canonical)
        except (TypeError, ValueError) as error:
            raise RuntimeError(f"audit event {sequence}: payload cannot be read ({error}); migration 0007 stopped") from None
        if column is not None and column != actor:
            raise RuntimeError(f"audit event {sequence}: actor_id column differs from the payload; migration 0007 stopped")
        if column is None and actor is not None:
            fills.append((sequence, actor))
    return fills


def upgrade():
    bind = op.get_bind()
    rows = bind.execute(sa.text("SELECT sequence, actor_id, canonical FROM audit_events ORDER BY sequence")).all()
    fills = plan(rows)
    if fills:
        fill = sa.text("UPDATE audit_events SET actor_id = :actor WHERE sequence = :sequence AND actor_id IS NULL")
        params = [{"sequence": sequence, "actor": actor} for sequence, actor in fills]
        if bind.dialect.name == "sqlite":
            definition = bind.exec_driver_sql(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'immutable_audit_events_update'").scalar()
            if not definition:
                raise RuntimeError("the append-only update trigger of audit_events was not found")
            bind.exec_driver_sql("DROP TRIGGER immutable_audit_events_update")
            try:
                bind.execute(fill, params)
            finally:
                # The driver may have run the DROP outside the transaction, so the trigger is put back whatever
                # happens (IF NOT EXISTS: when the DROP was rolled back with everything else it is still there).
                bind.exec_driver_sql(definition.replace("CREATE TRIGGER", "CREATE TRIGGER IF NOT EXISTS", 1))
        else:
            state = "SELECT tgenabled FROM pg_trigger WHERE tgrelid = 'audit_events'::regclass AND tgname = :name"
            if bind.execute(sa.text(state), {"name": TRIGGER}).scalar() != "O":
                raise RuntimeError("the append-only trigger of audit_events is missing or not enabled")
            op.execute(f"ALTER TABLE audit_events DISABLE TRIGGER {TRIGGER}")
            bind.execute(fill, params)
            op.execute(f"ALTER TABLE audit_events ENABLE TRIGGER {TRIGGER}")
            if bind.execute(sa.text(state), {"name": TRIGGER}).scalar() != "O":
                raise RuntimeError("the append-only trigger of audit_events was not re-enabled")
    if bind.dialect.name == "sqlite":
        # IS NOT is null-safe: a JSON null and a NULL column are equal, a NULL against an actor is not.
        for action in ("INSERT", "UPDATE"):
            op.execute(f"CREATE TRIGGER {BINDING}_{action.lower()} BEFORE {action} ON audit_events BEGIN "
                       "SELECT RAISE(ABORT, 'audit actor binding') WHERE NEW.actor_id IS NOT json_extract(NEW.canonical, '$.actor_id'); END")
    else:
        op.execute(f"ALTER TABLE audit_events ADD CONSTRAINT {BINDING} "
                   "CHECK (actor_id IS NOT DISTINCT FROM (canonical::jsonb ->> 'actor_id'))")


def downgrade():
    if op.get_bind().dialect.name == "sqlite":
        for action in ("insert", "update"):
            op.execute(f"DROP TRIGGER {BINDING}_{action}")
    else:
        op.execute(f"ALTER TABLE audit_events DROP CONSTRAINT {BINDING}")
