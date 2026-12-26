"""Track private object snapshot reservations and pinned provider versions."""
from alembic import op
import sqlalchemy as sa

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("enterprise_scan_jobs", sa.Column("admitted_at", sa.DateTime(timezone=True)))
    op.create_table(
        "enterprise_retained_objects",
        sa.Column("tenant_id", sa.String(36), sa.ForeignKey("enterprise_organizations.id"), primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("namespace", sa.String(96), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("version", sa.String(32)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("size BETWEEN 0 AND 2097152 AND length(sha256) = 64", name="ck_enterprise_retained_commitment"),
    )
    op.create_index("ix_enterprise_retained_age", "enterprise_retained_objects", ["tenant_id", "created_at"])
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE enterprise_retained_objects ENABLE ROW LEVEL SECURITY")
        op.execute("ALTER TABLE enterprise_retained_objects FORCE ROW LEVEL SECURITY")
        op.execute("CREATE POLICY tenant_scope ON enterprise_retained_objects "
                   "USING (tenant_id = current_setting('rootsentinel.tenant_id', true)) "
                   "WITH CHECK (tenant_id = current_setting('rootsentinel.tenant_id', true))")
        op.execute("""
            CREATE FUNCTION rs_guard_retained_object() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.version IS NOT NULL OR NEW.version IS NULL
                   OR (OLD.tenant_id, OLD.id, OLD.namespace, OLD.size, OLD.sha256, OLD.created_at)
                      IS DISTINCT FROM (NEW.tenant_id, NEW.id, NEW.namespace, NEW.size, NEW.sha256, NEW.created_at)
                THEN RAISE EXCEPTION 'immutable retained object reference';
                END IF;
                RETURN NEW;
            END;
            $$;
        """)
        op.execute("CREATE TRIGGER rs_guard_retained_object BEFORE UPDATE ON enterprise_retained_objects "
                   "FOR EACH ROW EXECUTE FUNCTION rs_guard_retained_object()")


def downgrade():
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("SET LOCAL row_security = off")
    for check in ("SELECT 1 FROM enterprise_retained_objects LIMIT 1",
                  "SELECT 1 FROM enterprise_scan_jobs WHERE snapshot_backend = 'azure' AND state IN ('PENDING','LEASED') LIMIT 1"):
        if bind.execute(sa.text(check)).first():
            raise RuntimeError("Drain retained objects before rolling back")
    op.drop_table("enterprise_retained_objects")
    op.drop_column("enterprise_scan_jobs", "admitted_at")
    if bind.dialect.name == "postgresql":
        op.execute("DROP FUNCTION rs_guard_retained_object()")
