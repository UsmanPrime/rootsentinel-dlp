"""Add tenant-scoped incidents and immutable investigation events."""

from alembic import op
import sqlalchemy as sa


revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None
TABLES = ("enterprise_incidents", "enterprise_incident_events")


def upgrade():
    op.create_table(
        TABLES[0], sa.Column("tenant_id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), primary_key=True), sa.Column("state", sa.String(16), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False), sa.Column("assignee", sa.String(36)),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_job_findings.tenant_id", "enterprise_job_findings.job_id")),
        sa.ForeignKeyConstraint(("tenant_id", "assignee"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        sa.CheckConstraint("revision > 0 AND state IN ('OPEN','INVESTIGATING','RESOLVED')", name="ck_enterprise_incident_state"),
    )
    op.create_table(
        TABLES[1], sa.Column("tenant_id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), primary_key=True), sa.Column("sequence", sa.Integer(), primary_key=True),
        sa.Column("actor", sa.String(36)), sa.Column("state", sa.String(16), nullable=False),
        sa.Column("assignee", sa.String(36)), sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_incidents.tenant_id", "enterprise_incidents.job_id")),
    )
    if op.get_bind().dialect.name == "postgresql":
        for table in TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            scope = "tenant_id = current_setting('rootsentinel.tenant_id', true)"
            op.execute(f"CREATE POLICY tenant_scope ON {table} USING ({scope}) WITH CHECK ({scope})")
        op.execute("CREATE TRIGGER enterprise_incident_event_immutable BEFORE UPDATE OR DELETE ON enterprise_incident_events "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
    else:
        for action in ("UPDATE", "DELETE"):
            op.execute(f"CREATE TRIGGER enterprise_incident_event_{action.lower()} BEFORE {action} ON enterprise_incident_events "
                       "BEGIN SELECT RAISE(ABORT, 'immutable incident event'); END")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_incidents LIMIT 1")).first():
        raise RuntimeError("Migration 0014 is required to retain tenant incident history")
    for table in reversed(TABLES):
        op.drop_table(table)
