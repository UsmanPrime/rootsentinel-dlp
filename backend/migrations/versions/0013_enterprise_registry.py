"""A separate tenant exact registry and immutable job findings."""

from alembic import op
import sqlalchemy as sa


revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("enterprise_organizations", "enterprise_scan_jobs"):
        op.add_column(table, sa.Column("registry_revision", sa.Integer(), nullable=False, server_default="0"))
    op.add_column("enterprise_memberships", sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.create_table(
        "enterprise_assets", sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("label", sa.String(120), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False), sa.Column("merkle_root", sa.String(64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False), sa.Column("retired", sa.Boolean(), nullable=False),
    )
    op.create_index("ix_enterprise_asset_exact", "enterprise_assets", ["tenant_id", "sha256", "size", "retired"])
    op.create_table(
        "enterprise_job_findings", sa.Column("tenant_id", sa.String(36), primary_key=True),
        sa.Column("job_id", sa.String(36), primary_key=True), sa.Column("asset_id", sa.String(36), nullable=False),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_scan_jobs.tenant_id", "enterprise_scan_jobs.id")),
        sa.ForeignKeyConstraint(("tenant_id", "asset_id"), ("enterprise_assets.tenant_id", "enterprise_assets.id")),
    )
    if op.get_bind().dialect.name == "postgresql":
        for table in ("enterprise_assets", "enterprise_job_findings"):
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            scope = "tenant_id = current_setting('rootsentinel.tenant_id', true)"
            op.execute(f"CREATE POLICY tenant_scope ON {table} USING ({scope}) WITH CHECK ({scope})")
        op.execute("CREATE TRIGGER enterprise_finding_immutable BEFORE UPDATE OR DELETE ON enterprise_job_findings "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        op.execute("CREATE TRIGGER enterprise_asset_commitment BEFORE UPDATE OF tenant_id, id, sha256, merkle_root, size "
                   "ON enterprise_assets FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
    else:
        for action in ("UPDATE", "DELETE"):
            op.execute(f"CREATE TRIGGER enterprise_finding_{action.lower()} BEFORE {action} ON enterprise_job_findings "
                       "BEGIN SELECT RAISE(ABORT, 'immutable job finding'); END")
        op.execute("CREATE TRIGGER enterprise_asset_commitment BEFORE UPDATE OF tenant_id, id, sha256, merkle_root, size "
                   "ON enterprise_assets BEGIN SELECT RAISE(ABORT, 'immutable asset commitment'); END")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if any(bind.execute(sa.text(query)).first() for query in (
        "SELECT 1 FROM enterprise_assets LIMIT 1", "SELECT 1 FROM enterprise_job_findings LIMIT 1",
        "SELECT 1 FROM enterprise_organizations WHERE registry_revision > 0 LIMIT 1",
        "SELECT 1 FROM enterprise_memberships WHERE NOT enabled LIMIT 1",
    )):
        raise RuntimeError("Migration 0013 is required to retain tenant registry and authorization state")
    op.drop_table("enterprise_job_findings")
    op.drop_table("enterprise_assets")
    op.drop_column("enterprise_memberships", "enabled")
    op.drop_column("enterprise_scan_jobs", "registry_revision")
    op.drop_column("enterprise_organizations", "registry_revision")
