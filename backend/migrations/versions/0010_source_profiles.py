"""Add opt-in, immutable source fingerprint history."""

from alembic import op
import sqlalchemy as sa


revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "asset_source_profiles",
        sa.Column("version_id", sa.String(36), sa.ForeignKey("asset_versions.id"), primary_key=True),
        sa.Column("profile_id", sa.String(64), primary_key=True),
    )
    op.create_table(
        "asset_source_digests",
        sa.Column("version_id", sa.String(36), primary_key=True),
        sa.Column("profile_id", sa.String(64), primary_key=True),
        sa.Column("kind", sa.String(12), primary_key=True),
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.ForeignKeyConstraint(("version_id", "profile_id"), ("asset_source_profiles.version_id", "asset_source_profiles.profile_id")),
        sa.CheckConstraint("kind IN ('token','structure') AND length(digest) = 64", name="ck_source_digest"),
    )
    op.create_index("ix_source_digest_lookup", "asset_source_digests", ["profile_id", "kind", "digest", "version_id"])
    for table in ("asset_source_profiles", "asset_source_digests"):
        if op.get_bind().dialect.name == "sqlite":
            for action in ("UPDATE", "DELETE"):
                op.execute(f"CREATE TRIGGER immutable_{table}_{action.lower()} BEFORE {action} ON {table} "
                           "BEGIN SELECT RAISE(ABORT, 'immutable history'); END")
        else:
            op.execute(f"CREATE TRIGGER immutable_{table} BEFORE UPDATE OR DELETE ON {table} "
                       "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")


def downgrade():
    bind = op.get_bind()
    if bind.execute(sa.text("SELECT 1 FROM asset_source_profiles LIMIT 1")).first() or bind.execute(
            sa.text("SELECT 1 FROM policy_versions WHERE rule_set IN ('rs-policy-v7', 'rs-policy-v8') LIMIT 1")).first():
        raise RuntimeError("Migration 0010 is required to retain source fingerprint and policy history")
    op.drop_table("asset_source_digests")
    op.drop_table("asset_source_profiles")
