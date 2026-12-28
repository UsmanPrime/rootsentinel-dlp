"""Keep the Merkle frontier with each release attempt so that a release does not rehash the whole log.

The column joins an existing table on purpose. Row-level security, the immutable-row triggers, the runtime SELECT and
INSERT grants and the runtime role check of enterprise_release_attempts already cover it.
"""
from alembic import op
import sqlalchemy as sa

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("enterprise_release_attempts", sa.Column("frontier", sa.Text()))


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    # The earlier release code rehashes at most 2000 attempts and refuses every release above that.
    if bind.execute(sa.text("SELECT 1 FROM enterprise_release_attempts WHERE sequence > 2001 LIMIT 1")).first():
        raise RuntimeError("Migration 0029 is required for tenant logs with more than 2000 release attempts")
    op.drop_column("enterprise_release_attempts", "frontier")
