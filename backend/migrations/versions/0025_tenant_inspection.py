"""Pin the tenant inspection contract at admission and retain derived finding identity."""
from alembic import op
import sqlalchemy as sa

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade():
    for table in ("enterprise_organizations", "enterprise_scan_jobs"):
        op.add_column(table, sa.Column("inspection_profile", sa.String(40), nullable=False,
                                       server_default="rs-enterprise-exact-v1"))
    op.add_column("enterprise_scan_jobs", sa.Column("inspection_format", sa.String(8)))
    op.add_column("enterprise_scan_jobs", sa.Column("inspection_completed", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column("enterprise_job_findings", sa.Column("view_id", sa.String(64)))
    op.add_column("enterprise_job_findings", sa.Column("view_lineage", sa.JSON()))


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    for table in ("enterprise_organizations", "enterprise_scan_jobs"):
        if op.get_bind().execute(sa.text(
            f"SELECT 1 FROM {table} WHERE inspection_profile <> 'rs-enterprise-exact-v1' LIMIT 1",
        )).first():
            raise RuntimeError("Preserve tenant inspection policy and evidence before rollback")
    op.drop_column("enterprise_job_findings", "view_id")
    op.drop_column("enterprise_job_findings", "view_lineage")
    op.drop_column("enterprise_scan_jobs", "inspection_format")
    op.drop_column("enterprise_scan_jobs", "inspection_completed")
    for table in ("enterprise_scan_jobs", "enterprise_organizations"):
        op.drop_column(table, "inspection_profile")
