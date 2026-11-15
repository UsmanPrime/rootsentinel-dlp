"""Canary tokens: the canary_tokens table (hash only) and its revoke-only guard

Revision ID: 0008
Revises: 0007

Detection by rule set rs-policy-v3 needs no other schema change: the evidence of a match is stored in the existing
scan_evaluations.profiles column, and policy_versions already carries rule_set and cdc_threshold. No plaintext token
column exists. A row can only be inserted, and revoked once: the guard allows an UPDATE only when revoked_at goes from
NULL to a value and every other column is unchanged, and refuses every DELETE.
"""
from alembic import op
import sqlalchemy as sa

revision = '0008'
down_revision = '0007'
branch_labels = None
depends_on = None

UNCHANGED = ("NEW.id = OLD.id AND NEW.label = OLD.label AND NEW.token_hash = OLD.token_hash AND "
             "NEW.synthetic = OLD.synthetic AND NEW.created_by = OLD.created_by AND NEW.created_at = OLD.created_at")


def upgrade():
    op.create_table('canary_tokens',
    sa.Column('id', sa.String(length=36), nullable=False),
    sa.Column('label', sa.String(length=64), nullable=False),
    sa.Column('token_hash', sa.String(length=64), nullable=False),
    sa.Column('synthetic', sa.Boolean(), server_default=sa.false(), nullable=False),
    sa.Column('created_by', sa.String(length=36), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=True),
    sa.CheckConstraint('length(token_hash) = 64', name='ck_canary_hash_length'),
    sa.ForeignKeyConstraint(['created_by'], ['users.id'], ),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('token_hash')
    )
    if op.get_bind().dialect.name == "sqlite":
        op.execute("CREATE TRIGGER canary_tokens_no_delete BEFORE DELETE ON canary_tokens "
                   "BEGIN SELECT RAISE(ABORT, 'canary tokens are never deleted'); END")
        # IS is the null-safe comparison, so a changed column is caught whether or not it is NULL.
        op.execute("CREATE TRIGGER canary_tokens_revoke_only BEFORE UPDATE ON canary_tokens "
                   "WHEN NOT (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND "
                   + UNCHANGED.replace(" = ", " IS ") + ") "
                   "BEGIN SELECT RAISE(ABORT, 'a canary token can only be revoked, once'); END")
    else:
        op.execute("CREATE FUNCTION canary_tokens_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
                   "IF TG_OP = 'UPDATE' AND OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND "
                   + UNCHANGED.replace(" = ", " IS NOT DISTINCT FROM ") + " THEN RETURN NEW; END IF; "
                   "RAISE EXCEPTION 'canary tokens are append-only; a token can only be revoked, once'; END; $$")
        op.execute("CREATE TRIGGER canary_tokens_guard BEFORE UPDATE OR DELETE ON canary_tokens "
                   "FOR EACH ROW EXECUTE FUNCTION canary_tokens_guard()")


def downgrade():
    """For disposable test databases: dropping the table drops its registered hashes."""
    if op.get_bind().dialect.name == "sqlite":
        op.execute("DROP TRIGGER canary_tokens_revoke_only")
        op.execute("DROP TRIGGER canary_tokens_no_delete")
    else:
        op.execute("DROP TRIGGER canary_tokens_guard ON canary_tokens")
        op.execute("DROP FUNCTION canary_tokens_guard()")
    op.drop_table('canary_tokens')
