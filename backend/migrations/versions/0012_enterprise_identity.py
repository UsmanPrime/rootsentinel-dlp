"""Tenant-federated principals, single-use OIDC attempts and separate opaque application sessions."""

from alembic import op
import sqlalchemy as sa


revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None

TABLES = ("enterprise_federated_identities", "enterprise_oidc_attempts", "enterprise_sessions")


def _membership():
    return sa.ForeignKeyConstraint(("tenant_id", "user_id"), ("enterprise_memberships.tenant_id", "enterprise_memberships.user_id"))


def upgrade():
    op.create_table(TABLES[0], sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("issuer", sa.String(512), primary_key=True), sa.Column("subject", sa.String(255), primary_key=True),
                    sa.Column("user_id", sa.String(36), nullable=False), _membership())
    op.create_table(TABLES[1], sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("state_digest", sa.String(64), primary_key=True),
                    sa.Column("configuration_digest", sa.String(64), nullable=False),
                    sa.Column("nonce_digest", sa.String(64), nullable=False), sa.Column("verifier_digest", sa.String(64), nullable=False),
                    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_enterprise_oidc_expiry", TABLES[1], ["tenant_id", "expires_at"])
    op.create_table(TABLES[2], sa.Column("tenant_id", sa.String(36), primary_key=True),
                    sa.Column("token_digest", sa.String(64), primary_key=True), sa.Column("user_id", sa.String(36), nullable=False),
                    sa.Column("csrf_digest", sa.String(64), nullable=False), sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
                    _membership())
    op.create_index("ix_enterprise_session_expiry", TABLES[2], ["tenant_id", "expires_at"])
    if op.get_bind().dialect.name == "postgresql":
        for table in TABLES:
            scope = "tenant_id = current_setting('rootsentinel.tenant_id', true)"
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"CREATE POLICY tenant_scope ON {table} USING ({scope}) WITH CHECK ({scope})")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    if any(bind.execute(sa.text(f"SELECT 1 FROM {table} LIMIT 1")).first() for table in TABLES):
        raise RuntimeError("Migration 0012 is required to retain enterprise identity history and active sessions")
    for table in reversed(TABLES):
        op.drop_table(table)
