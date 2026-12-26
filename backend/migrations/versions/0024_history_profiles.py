"""Keep selected historical profile anchors and finding provenance tenant scoped."""
from alembic import op
import sqlalchemy as sa

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("enterprise_job_findings", sa.Column("legacy_version", sa.String(36)))
    op.create_table("enterprise_history_profiles",
                    sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("asset_id", sa.String(36), primary_key=True),
                    sa.Column("version_id", sa.String(36), nullable=False),
                    sa.Column("archive_id", sa.String(36), nullable=False),
                    sa.Column("anchor", sa.String(64), nullable=False),
                    sa.Column("sha256", sa.String(64), nullable=False),
                    sa.Column("enabled", sa.Boolean(), nullable=False),
                    sa.ForeignKeyConstraint(("tenant_id", "asset_id"), ("enterprise_assets.tenant_id", "enterprise_assets.id")))
    op.create_index("ix_enterprise_history_anchor", "enterprise_history_profiles", ["tenant_id", "anchor"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_history_profiles ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_history_profiles FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_history_profiles "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    for query in ("SELECT 1 FROM enterprise_history_profiles LIMIT 1",
                  "SELECT 1 FROM enterprise_job_findings WHERE legacy_version IS NOT NULL LIMIT 1"):
        if op.get_bind().execute(sa.text(query)).first():
            raise RuntimeError("Preserve selected profile and finding provenance before rollback")
    op.drop_table("enterprise_history_profiles")
    op.drop_column("enterprise_job_findings", "legacy_version")
