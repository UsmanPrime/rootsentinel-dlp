"""Add immutable delivery delegation and observed synthetic publication receipts."""

from alembic import op
import sqlalchemy as sa


revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None
TABLES = ("enterprise_connector_grants", "enterprise_connector_receipts")


def upgrade():
    op.create_table(
        TABLES[0], sa.Column("tenant_id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), primary_key=True), sa.Column("connector_id", sa.String(36), nullable=False),
        sa.Column("credential_digest", sa.String(64), nullable=False), sa.Column("grant_digest", sa.String(64), nullable=False),
        sa.Column("route_digest", sa.String(64), nullable=False), sa.Column("destination", sa.String(120), nullable=False),
        sa.Column("operation", sa.String(20), nullable=False), sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_transfers.tenant_id", "enterprise_transfers.job_id")),
        sa.ForeignKeyConstraint(("tenant_id", "connector_id"),
                                ("enterprise_managed_connectors.tenant_id", "enterprise_managed_connectors.id")),
    )
    op.create_table(
        TABLES[1], sa.Column("tenant_id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), primary_key=True), sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_connector_grants.tenant_id", "enterprise_connector_grants.job_id")),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_release_attempts.tenant_id", "enterprise_release_attempts.job_id")),
    )
    for table in TABLES:
        if op.get_bind().dialect.name == "postgresql":
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            scope = "tenant_id = current_setting('rootsentinel.tenant_id', true)"
            op.execute(f"CREATE POLICY tenant_scope ON {table} USING ({scope}) WITH CHECK ({scope})")
            op.execute(f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE ON {table} "
                       "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        else:
            for action in ("UPDATE", "DELETE"):
                op.execute(f"CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON {table} "
                           "BEGIN SELECT RAISE(ABORT, 'immutable connector evidence'); END")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_connector_grants LIMIT 1")).first():
        raise RuntimeError("Preserve connector delivery history when rolling back")
    for table in reversed(TABLES):
        op.drop_table(table)
