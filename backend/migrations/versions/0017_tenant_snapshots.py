"""Add optional shared immutable snapshots without altering existing storage."""

from alembic import op
import sqlalchemy as sa


revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None
TABLE = "enterprise_snapshot_objects"


def upgrade():
    op.add_column("enterprise_scan_jobs", sa.Column("snapshot_backend", sa.String(16), nullable=False, server_default="local"))
    op.create_table(
        TABLE, sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
        sa.Column("version", sa.String(36), primary_key=True), sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False), sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("size BETWEEN 0 AND 2097152 AND length(payload) = size AND length(sha256) = 64",
                           name="ck_enterprise_object_commitment"),
    )
    op.create_index("ix_enterprise_snapshot_age", TABLE, ["tenant_id", "created_at"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_snapshot_objects ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_snapshot_objects FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_snapshot_objects "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")
        op.execute("CREATE TRIGGER snapshot_object_immutable BEFORE UPDATE ON enterprise_snapshot_objects "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
    else:
        op.execute("CREATE TRIGGER snapshot_object_immutable BEFORE UPDATE ON enterprise_snapshot_objects "
                   "BEGIN SELECT RAISE(ABORT, 'immutable snapshot version'); END")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_snapshot_objects UNION ALL SELECT 1 FROM enterprise_scan_jobs "
                            "WHERE snapshot_backend <> 'local' AND state IN ('PENDING','LEASED') LIMIT 1")).first():
        raise RuntimeError("Drain shared snapshots before downgrading")
    op.drop_table(TABLE)
    op.drop_column("enterprise_scan_jobs", "snapshot_backend")
