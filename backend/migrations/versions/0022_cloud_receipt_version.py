"""Persist the exact version confirmed by the private publication provider."""

from alembic import op
import sqlalchemy as sa


revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("enterprise_connector_receipts", sa.Column("provider_version", sa.String(32)))


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_connector_receipts WHERE provider_version IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("Preserve confirmed provider versions when rolling back")
    op.drop_column("enterprise_connector_receipts", "provider_version")
