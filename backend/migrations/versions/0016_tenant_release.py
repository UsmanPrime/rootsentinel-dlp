"""Scoped transfer commitments, release policies and immutable release-start evidence."""

from alembic import op
import sqlalchemy as sa


revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None
POLICY = "enterprise_release_policies"
TRANSFER = "enterprise_transfers"
ATTEMPT = "enterprise_release_attempts"


def upgrade():
    op.create_table(
        POLICY, sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True), sa.Column("requested_by", sa.String(36), nullable=False),
        sa.Column("decided_by", sa.String(36)), sa.Column("base_revision", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer()), sa.Column("allow", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(12), nullable=False), sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "revision"),
        sa.ForeignKeyConstraint(("tenant_id", "requested_by"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        sa.ForeignKeyConstraint(("tenant_id", "decided_by"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
        sa.CheckConstraint("base_revision >= 0 AND (decided_by IS NULL OR decided_by <> requested_by) AND "
                           "((status = 'PENDING' AND decided_by IS NULL AND revision IS NULL) OR "
                           "(status = 'REJECTED' AND decided_by IS NOT NULL AND revision IS NULL) OR "
                           "(status = 'APPROVED' AND decided_by IS NOT NULL AND revision = base_revision + 1 AND revision IS NOT NULL))",
                           name="ck_enterprise_release_policy"),
    )
    op.create_table(
        TRANSFER, sa.Column("tenant_id", sa.String(36), primary_key=True), sa.Column("job_id", sa.String(36), primary_key=True),
        sa.Column("session_digest", sa.String(64), nullable=False), sa.Column("merkle_root", sa.String(64), nullable=False),
        sa.Column("policy_revision", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("purged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_scan_jobs.tenant_id", "enterprise_scan_jobs.id")),
    )
    op.create_index("ix_enterprise_transfer_expiry", TRANSFER, ["tenant_id", "purged", "expires_at"])
    op.create_table(
        ATTEMPT, sa.Column("tenant_id", sa.String(36), primary_key=True), sa.Column("job_id", sa.String(36), primary_key=True),
        sa.Column("sequence", sa.Integer(), nullable=False), sa.Column("event", sa.Text(), nullable=False),
        sa.Column("signed_head", sa.Text(), nullable=False), sa.UniqueConstraint("tenant_id", "sequence"),
        sa.ForeignKeyConstraint(("tenant_id", "job_id"), ("enterprise_transfers.tenant_id", "enterprise_transfers.job_id")),
        sa.CheckConstraint("sequence >= 2", name="ck_enterprise_release_sequence"),
    )
    if op.get_bind().dialect.name == "postgresql":
        for table in (POLICY, TRANSFER, ATTEMPT):
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            scope = "tenant_id = current_setting('rootsentinel.tenant_id', true)"
            op.execute(f"CREATE POLICY tenant_scope ON {table} USING ({scope}) WITH CHECK ({scope})")
        op.execute("CREATE TRIGGER release_attempt_immutable BEFORE UPDATE OR DELETE ON enterprise_release_attempts "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        op.execute("CREATE TRIGGER release_policy_closed BEFORE UPDATE ON enterprise_release_policies FOR EACH ROW "
                   "WHEN (OLD.status <> 'PENDING') EXECUTE FUNCTION rs_immutable_history()")
        op.execute("CREATE TRIGGER release_policy_no_delete BEFORE DELETE ON enterprise_release_policies "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
    else:
        op.execute("CREATE TRIGGER release_attempt_no_update BEFORE UPDATE ON enterprise_release_attempts "
                   "BEGIN SELECT RAISE(ABORT, 'immutable release attempt'); END")
        op.execute("CREATE TRIGGER release_attempt_no_delete BEFORE DELETE ON enterprise_release_attempts "
                   "BEGIN SELECT RAISE(ABORT, 'immutable release attempt'); END")
        op.execute("CREATE TRIGGER release_policy_closed BEFORE UPDATE ON enterprise_release_policies "
                   "WHEN OLD.status <> 'PENDING' BEGIN SELECT RAISE(ABORT, 'closed policy proposal'); END")
        op.execute("CREATE TRIGGER release_policy_no_delete BEFORE DELETE ON enterprise_release_policies "
                   "BEGIN SELECT RAISE(ABORT, 'immutable release policy'); END")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    rows = bind.execute(sa.text(
        "SELECT 1 FROM enterprise_release_policies UNION ALL SELECT 1 FROM enterprise_transfers LIMIT 1"
    )).first()
    if rows:
        raise RuntimeError("Migration 0016 is required to retain tenant release history")
    for table in (ATTEMPT, TRANSFER, POLICY):
        op.drop_table(table)
