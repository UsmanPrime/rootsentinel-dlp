"""The number of the first release event that needs a MAC. A log that already has events with a MAC gets its number here."""
from alembic import op
import sqlalchemy as sa

revision = "0032"
down_revision = "0031"
branch_labels = None
depends_on = None

TABLE = "enterprise_release_mac_starts"


def upgrade():
    postgres = op.get_bind().dialect.name == "postgresql"
    op.create_table(TABLE,
                    sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("sequence", sa.Integer, nullable=False),
                    sa.ForeignKeyConstraint(("tenant_id", "sequence"),
                                            ("enterprise_release_attempts.tenant_id", "enterprise_release_attempts.sequence")))
    if postgres:
        op.execute("SET LOCAL row_security = off")
    op.execute("INSERT INTO enterprise_release_mac_starts (tenant_id, sequence) "
               "SELECT tenant_id, min(sequence) FROM enterprise_release_attempts "
               "WHERE event LIKE '%\"custody_mac\":{%' GROUP BY tenant_id")
    if postgres:
        op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_scope ON {TABLE} "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")
        op.execute(f"CREATE TRIGGER enterprise_mac_start_immutable BEFORE UPDATE OR DELETE ON {TABLE} "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        return
    for action in ("UPDATE", "DELETE"):
        op.execute(f"CREATE TRIGGER enterprise_mac_start_no_{action.lower()} BEFORE {action} ON {TABLE} "
                   "BEGIN SELECT RAISE(ABORT, 'immutable start of the release MAC'); END")


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if op.get_bind().execute(sa.text(f"SELECT 1 FROM {TABLE} LIMIT 1")).first():
        raise RuntimeError("Preserve the number of the first event with a MAC before rollback")
    op.drop_table(TABLE)
