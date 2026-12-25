"""An append-only record of administrator changes to members, protected files and inspection profiles."""
from alembic import op
import sqlalchemy as sa

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None

TABLE = "enterprise_admin_actions"


def upgrade():
    op.create_table(TABLE,
                    sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("id", sa.String(36), primary_key=True),
                    sa.Column("sequence", sa.Integer, nullable=False),
                    sa.Column("actor", sa.String(36), nullable=False),
                    sa.Column("action", sa.String(32), nullable=False),
                    sa.Column("target", sa.String(36), nullable=False),
                    sa.Column("revision", sa.Integer),
                    sa.Column("detail", sa.Text, nullable=False),
                    sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
                    sa.ForeignKeyConstraint(("tenant_id", "actor"),
                                            ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id")),
                    sa.UniqueConstraint("tenant_id", "sequence", name="uq_enterprise_admin_action_sequence"))
    if op.get_bind().dialect.name == "postgresql":
        op.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY tenant_scope ON {TABLE} "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")
        op.execute(f"CREATE TRIGGER enterprise_admin_action_immutable BEFORE UPDATE OR DELETE ON {TABLE} "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
        return
    for action in ("UPDATE", "DELETE"):
        op.execute(f"CREATE TRIGGER enterprise_admin_action_no_{action.lower()} BEFORE {action} ON {TABLE} "
                   "BEGIN SELECT RAISE(ABORT, 'immutable administrator action'); END")


def downgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if op.get_bind().execute(sa.text(f"SELECT 1 FROM {TABLE} LIMIT 1")).first():
        raise RuntimeError("Preserve the administrator actions before rollback")
    op.drop_table(TABLE)
