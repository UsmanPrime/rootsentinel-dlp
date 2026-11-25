"""Immutable winnowing fingerprints and optional policy threshold."""
from alembic import op
import sqlalchemy as sa

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

TABLES = ("asset_winnowing_profiles", "asset_winnowing_digests")


def upgrade():
    op.add_column("policy_versions", sa.Column("winnowing_threshold", sa.Integer(), nullable=True))
    op.create_table(
        TABLES[0],
        sa.Column("version_id", sa.String(36), sa.ForeignKey("asset_versions.id"), primary_key=True),
        sa.Column("digest_count", sa.Integer(), nullable=False),
        sa.CheckConstraint("digest_count BETWEEN 0 AND 32768", name="ck_winnowing_count"),
    )
    op.create_table(
        TABLES[1],
        sa.Column("version_id", sa.String(36), sa.ForeignKey("asset_winnowing_profiles.version_id"), primary_key=True),
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.CheckConstraint("length(digest) = 64", name="ck_winnowing_digest"),
    )
    op.create_index("ix_winnowing_match", TABLES[1], ["digest", "version_id"])
    for table in TABLES:
        if op.get_bind().dialect.name == "sqlite":
            for action in ("UPDATE", "DELETE"):
                op.execute(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} "
                           "BEGIN SELECT RAISE(ABORT, 'immutable history'); END")
        else:
            op.execute(f"CREATE TRIGGER immutable_{table} BEFORE UPDATE OR DELETE ON {table} "
                       "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")


def downgrade():
    if op.get_bind().execute(sa.text("SELECT 1 FROM policy_versions WHERE rule_set = 'rs-policy-v5' LIMIT 1")).first():
        raise RuntimeError("Migration 0009 is required to retain winnowing policy history")
    op.drop_table(TABLES[1])
    op.drop_table(TABLES[0])
    op.drop_column("policy_versions", "winnowing_threshold")
