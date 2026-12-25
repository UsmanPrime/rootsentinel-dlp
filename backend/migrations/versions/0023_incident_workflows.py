"""Tenant-owned investigation filters and append-only escalation records."""
from alembic import op
import sqlalchemy as sa

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("enterprise_incidents", "enterprise_incident_events"):
        op.add_column(table, sa.Column("escalated", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("enterprise_incident_events", sa.Column("action", sa.String(20), nullable=False, server_default="UPDATE"))
    op.create_index("ix_incidents_escalated", "enterprise_incidents", ["tenant_id", "escalated", "job_id"])
    op.create_table("enterprise_incident_filters",
                    sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("user_id", sa.String(36), primary_key=True),
                    sa.Column("name", sa.String(60), primary_key=True),
                    sa.Column("state", sa.String(16)),
                    sa.Column("mine", sa.Boolean(), nullable=False),
                    sa.Column("escalated", sa.Boolean(), nullable=False),
                    sa.ForeignKeyConstraint(("tenant_id", "user_id"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")))
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_incident_filters ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_incident_filters FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_incident_filters "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    for query in ("SELECT 1 FROM enterprise_incident_filters LIMIT 1",
                  "SELECT 1 FROM enterprise_incident_events WHERE escalated LIMIT 1"):
        if op.get_bind().execute(sa.text(query)).first():
            raise RuntimeError("Preserve investigation history before rollback")
    op.drop_table("enterprise_incident_filters")
    op.drop_index("ix_incidents_escalated", table_name="enterprise_incidents")
    op.drop_column("enterprise_incident_events", "action")
    for table in ("enterprise_incidents", "enterprise_incident_events"):
        op.drop_column(table, "escalated")
