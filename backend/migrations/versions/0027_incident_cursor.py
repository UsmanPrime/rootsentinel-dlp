"""Provide a durable tenant incident feed cursor without polling for idle work."""
from alembic import op
import sqlalchemy as sa

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    op.add_column("enterprise_organizations", sa.Column("incident_cursor", sa.BigInteger(), nullable=False, server_default="0"))
    op.add_column("enterprise_incident_events", sa.Column("feed_cursor", sa.BigInteger()))
    # Prior event rows are immutable. Keep their original bytes and start cursor delivery at the migration boundary.
    op.create_index("ix_enterprise_incident_feed_cursor", "enterprise_incident_events", ["tenant_id", "feed_cursor"], unique=True)


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if op.get_bind().execute(sa.text("SELECT 1 FROM enterprise_incident_events WHERE feed_cursor IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("Preserve durable feed cursors before rollback")
    op.drop_index("ix_enterprise_incident_feed_cursor", table_name="enterprise_incident_events")
    op.drop_column("enterprise_incident_events", "feed_cursor")
    op.drop_column("enterprise_organizations", "incident_cursor")
