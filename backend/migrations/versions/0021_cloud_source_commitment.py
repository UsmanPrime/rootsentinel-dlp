"""Tie cloud-staged transfers to the version and namespace that supplied their bytes."""

from alembic import op
import sqlalchemy as sa


revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("enterprise_transfers", sa.Column("source_commitment", sa.String(64)))


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_transfers WHERE source_commitment IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("Preserve cloud transfer provenance when rolling back")
    op.drop_column("enterprise_transfers", "source_commitment")
