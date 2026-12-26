"""Isolated organizations, memberships and durable scan jobs. Legacy tables and audit rows stay intact."""

from alembic import op
import sqlalchemy as sa


revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None

TABLES = {"enterprise_organizations": "id", "enterprise_memberships": "tenant_id", "enterprise_scan_jobs": "tenant_id"}
IMMUTABLE = "tenant_id, id, user_id, submission_key, snapshot_id, snapshot_size, snapshot_hash"


def upgrade():
    op.create_table("enterprise_organizations", sa.Column("id", sa.String(36), primary_key=True),
                    sa.Column("name", sa.String(120), nullable=False))
    op.create_table("enterprise_memberships",
                    sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
                    sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), primary_key=True),
                    sa.Column("role", sa.String(16), nullable=False),
                    sa.CheckConstraint("role IN ('TENANT_ADMIN','ANALYST','OPERATOR')", name="ck_enterprise_membership_role"))
    op.create_table("enterprise_scan_jobs",
                    sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("id", sa.String(36), primary_key=True),
                    sa.Column("user_id", sa.String(36), nullable=False),
                    sa.Column("submission_key", sa.String(36), nullable=False),
                    sa.Column("snapshot_id", sa.String(36), nullable=False, unique=True),
                    sa.Column("snapshot_size", sa.Integer(), nullable=False),
                    sa.Column("snapshot_hash", sa.String(64), nullable=False),
                    sa.Column("state", sa.String(12), nullable=False),
                    sa.Column("fence", sa.Integer(), nullable=False),
                    sa.Column("attempts", sa.Integer(), nullable=False),
                    sa.Column("lease_until", sa.DateTime(timezone=True)),
                    sa.Column("decision", sa.String(16)),
                    sa.ForeignKeyConstraint(("tenant_id", "user_id"),
                                            ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
                    sa.UniqueConstraint("tenant_id", "user_id", "submission_key", name="uq_enterprise_job_submission"),
                    sa.CheckConstraint("snapshot_size BETWEEN 0 AND 2097152 AND length(snapshot_hash) = 64", name="ck_enterprise_snapshot"),
                    sa.CheckConstraint("fence >= 0 AND attempts BETWEEN 0 AND 3", name="ck_enterprise_job_attempts"),
                    sa.CheckConstraint("state IN ('PENDING','LEASED','SUCCEEDED','FAILED','CANCELLED')", name="ck_enterprise_job_state"),
                    sa.CheckConstraint("(state = 'LEASED') = (lease_until IS NOT NULL)", name="ck_enterprise_job_lease"),
                    sa.CheckConstraint("(state = 'SUCCEEDED') = (decision IS NOT NULL) AND "
                                       "(decision IS NULL OR decision IN ('ALLOW','BLOCK','INDETERMINATE'))", name="ck_enterprise_job_decision"))
    op.create_index("ix_enterprise_job_admission", "enterprise_scan_jobs", ["tenant_id", "state"])
    op.create_table("enterprise_rate_buckets", sa.Column("key", sa.String(64), primary_key=True),
                    sa.Column("window", sa.Integer(), nullable=False), sa.Column("hits", sa.Integer(), nullable=False),
                    sa.CheckConstraint('"window" >= 0 AND hits >= 0', name="ck_enterprise_rate_bucket"))
    op.create_index("ix_enterprise_rate_window", "enterprise_rate_buckets", ["window"])
    if op.get_bind().dialect.name == "postgresql":
        for table, column in TABLES.items():
            scope = f"{column} = current_setting('rootsentinel.tenant_id', true)"
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"CREATE POLICY tenant_scope ON {table} USING ({scope}) WITH CHECK ({scope})")
        op.execute(f"CREATE TRIGGER enterprise_job_identity BEFORE UPDATE OF {IMMUTABLE} ON enterprise_scan_jobs "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
    else:
        op.execute(f"CREATE TRIGGER enterprise_job_identity BEFORE UPDATE OF {IMMUTABLE} ON enterprise_scan_jobs "
                   "BEGIN SELECT RAISE(ABORT, 'immutable job identity'); END")


def downgrade():
    # Include rows hidden by RLS in this operator-only guard, or fail if the operator lacks that authority.
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if any(bind.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first() for table in TABLES):
        raise RuntimeError("Migration 0011 is required to retain enterprise job history")
    op.drop_table("enterprise_rate_buckets")
    for table in reversed(TABLES):
        op.drop_table(table)
