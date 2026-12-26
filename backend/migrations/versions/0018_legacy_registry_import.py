"""Record immutable provenance for an optional live-commitment import."""

from alembic import op
import sqlalchemy as sa


revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "enterprise_legacy_registry_imports",
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
        sa.Column("legacy_revision", sa.Integer(), nullable=False), sa.Column("inventory_sha256", sa.String(64), nullable=False),
        sa.Column("inventory", sa.Text(), nullable=False),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_legacy_registry_imports ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_legacy_registry_imports FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_legacy_registry_imports "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")
        op.execute("CREATE TRIGGER legacy_registry_import_immutable BEFORE UPDATE OR DELETE ON enterprise_legacy_registry_imports "
                   "FOR EACH ROW EXECUTE FUNCTION rs_immutable_history()")
    else:
        op.execute("CREATE TRIGGER legacy_registry_import_no_update BEFORE UPDATE ON enterprise_legacy_registry_imports "
                   "BEGIN SELECT RAISE(ABORT, 'immutable legacy registry import'); END")
        op.execute("CREATE TRIGGER legacy_registry_import_no_delete BEFORE DELETE ON enterprise_legacy_registry_imports "
                   "BEGIN SELECT RAISE(ABORT, 'immutable legacy registry import'); END")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if bind.execute(sa.text("SELECT 1 FROM enterprise_legacy_registry_imports LIMIT 1")).first():
        raise RuntimeError("Preserve import provenance using the reviewed backup and restore procedure")
    op.drop_table("enterprise_legacy_registry_imports")
