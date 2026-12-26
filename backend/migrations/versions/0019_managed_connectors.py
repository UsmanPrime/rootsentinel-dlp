"""Separate tenant connector credentials from interactive sessions."""

from alembic import op
import sqlalchemy as sa


revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "enterprise_managed_connectors",
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("created_by", sa.String(36), nullable=False),
        sa.Column("label", sa.String(120), nullable=False), sa.Column("kind", sa.String(20), nullable=False),
        sa.Column("enrollment_digest", sa.String(64)), sa.Column("enrollment_until", sa.DateTime(timezone=True)),
        sa.Column("credential_digest", sa.String(64)), sa.Column("credential_until", sa.DateTime(timezone=True)),
        sa.Column("last_seen", sa.DateTime(timezone=True)), sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(("tenant_id", "created_by"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_managed_connectors ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_managed_connectors FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_managed_connectors "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_managed_connectors LIMIT 1")).first():
        raise RuntimeError("Keep connector revocation history when rolling back")
    op.drop_table("enterprise_managed_connectors")
