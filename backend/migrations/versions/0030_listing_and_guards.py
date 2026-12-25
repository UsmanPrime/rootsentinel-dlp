"""Newest-first listings, a count of uninspected pictures and the immutability guards that earlier migrations lacked.

Rows from before this migration keep an empty creation time and are listed last. Incidents take theirs from their first
event. Transfers may only be purged or expire earlier. Indicators cannot change at all.
"""
from alembic import op
import sqlalchemy as sa

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None

INDEXES = (
    ("ix_enterprise_job_newest", "enterprise_scan_jobs", ("tenant_id", "admitted_at", "id")),
    ("ix_enterprise_job_owner_newest", "enterprise_scan_jobs", ("tenant_id", "user_id", "admitted_at", "id")),
    ("ix_enterprise_asset_newest", "enterprise_assets", ("tenant_id", "created_at", "id")),
    ("ix_enterprise_member_newest", "enterprise_memberships", ("tenant_id", "created_at", "user_id")),
    ("ix_enterprise_incident_newest", "enterprise_incidents", ("tenant_id", "opened_at", "job_id")),
    ("ix_enterprise_incident_state_newest", "enterprise_incidents", ("tenant_id", "state", "opened_at", "job_id")),
    ("ix_enterprise_incident_assignee_newest", "enterprise_incidents", ("tenant_id", "assignee", "opened_at", "job_id")),
    ("ix_enterprise_incident_escalated_newest", "enterprise_incidents", ("tenant_id", "escalated", "opened_at", "job_id")),
    ("ix_enterprise_incident_event_time", "enterprise_incident_events", ("tenant_id", "occurred_at")),
)
COLUMNS = (("enterprise_scan_jobs", "uninspected_images", sa.Integer), ("enterprise_assets", "created_at", None),
           ("enterprise_memberships", "created_at", None), ("enterprise_incidents", "opened_at", None))
TRANSFER_IDENTITY = "tenant_id, job_id, session_digest, source_commitment, merkle_root, policy_revision"
HISTORY_IDENTITY = "tenant_id, asset_id, version_id, archive_id, anchor, sha256"
RETAINED = ("tenant_id", "id", "namespace", "size", "sha256", "created_at")


def upgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    if postgres:
        op.execute("SET LOCAL row_security = off")
    for table, name, kind in COLUMNS:
        op.add_column(table, sa.Column(name, kind() if kind else sa.DateTime(timezone=True)))
    op.execute("UPDATE enterprise_incidents SET opened_at = (SELECT e.occurred_at FROM enterprise_incident_events e "
               "WHERE e.tenant_id = enterprise_incidents.tenant_id AND e.job_id = enterprise_incidents.job_id AND e.sequence = 1)")
    for name, table, columns in INDEXES:
        op.create_index(name, table, list(columns))
    if postgres:
        op.execute("CREATE TRIGGER enterprise_indicator_immutable BEFORE UPDATE OR DELETE ON enterprise_tenant_indicators "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        op.execute(f"CREATE TRIGGER enterprise_transfer_identity BEFORE UPDATE OF {TRANSFER_IDENTITY} ON enterprise_transfers "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        op.execute("CREATE TRIGGER enterprise_transfer_lifetime BEFORE UPDATE ON enterprise_transfers FOR EACH ROW "
                   "WHEN (NEW.expires_at > OLD.expires_at OR (OLD.purged AND NOT NEW.purged)) "
                   "EXECUTE FUNCTION rs_immutable_history()")
        op.execute(f"CREATE TRIGGER enterprise_history_identity BEFORE UPDATE OF {HISTORY_IDENTITY} "
                   "ON enterprise_history_profiles FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        return
    for action in ("UPDATE", "DELETE"):
        op.execute(f"CREATE TRIGGER enterprise_indicator_no_{action.lower()} BEFORE {action} ON enterprise_tenant_indicators "
                   "BEGIN SELECT RAISE(ABORT, 'immutable tenant indicator'); END")
    op.execute(f"CREATE TRIGGER enterprise_transfer_identity BEFORE UPDATE OF {TRANSFER_IDENTITY} ON enterprise_transfers "
               "BEGIN SELECT RAISE(ABORT, 'immutable transfer identity'); END")
    op.execute("CREATE TRIGGER enterprise_transfer_lifetime BEFORE UPDATE ON enterprise_transfers "
               "WHEN NEW.expires_at > OLD.expires_at OR (OLD.purged AND NOT NEW.purged) "
               "BEGIN SELECT RAISE(ABORT, 'transfer lifetime cannot grow'); END")
    op.execute(f"CREATE TRIGGER enterprise_history_identity BEFORE UPDATE OF {HISTORY_IDENTITY} ON enterprise_history_profiles "
               "BEGIN SELECT RAISE(ABORT, 'immutable history profile'); END")
    changed = " OR ".join(f"OLD.{name} IS NOT NEW.{name}" for name in RETAINED)
    # PostgreSQL has the same rule since migration 0028.
    op.execute("CREATE TRIGGER enterprise_retained_guard BEFORE UPDATE ON enterprise_retained_objects "
               f"WHEN OLD.version IS NOT NULL OR NEW.version IS NULL OR {changed} "
               "BEGIN SELECT RAISE(ABORT, 'immutable retained object reference'); END")


def downgrade():
    bind = op.get_bind()
    postgres = bind.dialect.name == "postgresql"
    if postgres:
        op.execute("SET LOCAL row_security = off")
    # The other new columns only order lists. This one is evidence about a decision.
    if bind.execute(sa.text("SELECT 1 FROM enterprise_scan_jobs WHERE uninspected_images > 0 LIMIT 1")).first():
        raise RuntimeError("Migration 0030 is required for jobs that recorded uninspected pictures")
    triggers = [("enterprise_transfer_identity", "enterprise_transfers"), ("enterprise_transfer_lifetime", "enterprise_transfers"),
                ("enterprise_history_identity", "enterprise_history_profiles")]
    if postgres:
        triggers.append(("enterprise_indicator_immutable", "enterprise_tenant_indicators"))
    else:
        triggers += [("enterprise_indicator_no_update", ""), ("enterprise_indicator_no_delete", ""), ("enterprise_retained_guard", "")]
    for name, table in triggers:
        op.execute(f"DROP TRIGGER {name} ON {table}" if postgres else f"DROP TRIGGER {name}")
    for name, table, _ in reversed(INDEXES):
        op.drop_index(name, table_name=table)
    for table, name, _ in reversed(COLUMNS):
        op.drop_column(table, name)
