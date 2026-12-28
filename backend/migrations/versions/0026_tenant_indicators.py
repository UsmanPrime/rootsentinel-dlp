"""Add scoped source and canary indicator rows. Migration 0030 makes them immutable."""
from alembic import op
import sqlalchemy as sa

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("enterprise_tenant_indicators",
                    sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("asset_id", sa.String(36), primary_key=True),
                    sa.Column("kind", sa.String(12), primary_key=True),
                    sa.Column("digest", sa.String(64), primary_key=True),
                    sa.ForeignKeyConstraint(("tenant_id", "asset_id"), ("enterprise_assets.tenant_id", "enterprise_assets.id")))
    op.create_index("ix_enterprise_indicator_lookup", "enterprise_tenant_indicators", ["tenant_id", "kind", "digest"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_tenant_indicators ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_tenant_indicators FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_tenant_indicators "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if op.get_bind().execute(sa.text("SELECT 1 FROM enterprise_tenant_indicators LIMIT 1")).first():
        raise RuntimeError("Preserve registered tenant indicators before rollback")
    op.drop_table("enterprise_tenant_indicators")
