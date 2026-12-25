"""Restrict enterprise runtime identity reads to the selected tenant."""

from alembic import op


revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
            CREATE VIEW enterprise_member_directory WITH (security_barrier=true) AS
            SELECT m.tenant_id, m.user_id, m.role, m.enabled AS membership_enabled,
                   u.username, u.enabled AS account_enabled
            FROM enterprise_memberships m JOIN users u ON u.id = m.user_id
            WHERE u.role <> 'VISITOR' AND m.tenant_id = current_setting('rootsentinel.tenant_id', true)
        """)
    else:
        op.execute("""
            CREATE VIEW enterprise_member_directory AS
            SELECT m.tenant_id, m.user_id, m.role, m.enabled AS membership_enabled,
                   u.username, u.enabled AS account_enabled
            FROM enterprise_memberships m JOIN users u ON u.id = m.user_id
            WHERE u.role <> 'VISITOR'
        """)


def downgrade():
    op.execute("DROP VIEW enterprise_member_directory")
