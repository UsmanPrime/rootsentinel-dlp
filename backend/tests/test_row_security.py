"""The service refuses a database in which row security is off or not forced on any table that holds tenant rows."""
import pytest
from sqlalchemy import text

from app import enterprise_jobs
from app.errors import DomainError

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401


@pytest.fixture
def isolated(system, tenants):
    if system[1].engine.dialect.name != "postgresql":
        pytest.skip("Row security needs PostgreSQL")
    return system[1], tenants[0], tenants[4]


def test_every_table_with_tenant_rows_is_checked(isolated):
    """A new tenant table fails here until it is listed."""
    db, _, _ = isolated
    with db.transaction() as s:
        found = set(s.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' "
            "WHERE c.relkind IN ('r', 'p') AND c.relnamespace = to_regnamespace(current_schema())")).scalars())
    assert found | {"enterprise_organizations"} == set(enterprise_jobs.TENANT_TABLES)


def scoped(jobs, tenant):
    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)


@pytest.mark.parametrize("table", ["enterprise_organizations", "enterprise_assets", "enterprise_admin_actions",
                                   "enterprise_release_attempts"])
@pytest.mark.parametrize("off,on", [("DISABLE", "ENABLE"), ("NO FORCE", "FORCE")])
def test_a_table_without_forced_row_security_stops_the_service(isolated, table, off, on):
    db, tenant, jobs = isolated

    def scope():
        scoped(jobs, tenant)

    scope()
    with db.transaction() as s:
        s.execute(text(f"ALTER TABLE {table} {off} ROW LEVEL SECURITY"))
    try:
        with pytest.raises(DomainError, match="TENANT_ISOLATION_UNSAFE"):
            scope()
    finally:
        with db.transaction() as s:
            s.execute(text(f"ALTER TABLE {table} {on} ROW LEVEL SECURITY"))
    scope()


OWN = "tenant_id = current_setting('rootsentinel.tenant_id', true)"
EXTRA = {
    "open policy": "CREATE POLICY extra ON {table} USING (true)",
    "open policy for reading": "CREATE POLICY extra ON {table} FOR SELECT USING (true)",
    "policy for one role": "CREATE POLICY extra ON {table} TO CURRENT_USER USING (true)",
    "second policy with the same rule": "CREATE POLICY extra ON {table} USING (" + OWN + ") WITH CHECK (" + OWN + ")",
    "restrictive policy": "CREATE POLICY extra ON {table} AS RESTRICTIVE USING (true)",
    "changed rule": "ALTER POLICY tenant_scope ON {table} USING (true)",
    "changed check": "ALTER POLICY tenant_scope ON {table} WITH CHECK (true)",
    "rule with an exception": "ALTER POLICY tenant_scope ON {table} USING (" + OWN + " OR sequence > 0)",
    "other role": "ALTER POLICY tenant_scope ON {table} TO CURRENT_USER",
    "other name": "ALTER POLICY tenant_scope ON {table} RENAME TO other",
    "no policy": "DROP POLICY tenant_scope ON {table}",
}


@pytest.mark.parametrize("statement", EXTRA.values(), ids=EXTRA)
def test_an_unexpected_policy_stops_the_service(isolated, statement):
    db, tenant, jobs = isolated
    table = "enterprise_admin_actions"
    scoped(jobs, tenant)
    with db.transaction() as s:
        s.execute(text(statement.format(table=table)))
    try:
        with pytest.raises(DomainError, match="TENANT_ISOLATION_UNSAFE"):
            scoped(jobs, tenant)
    finally:
        with db.transaction() as s:
            for name in ("extra", "other", "tenant_scope"):
                s.execute(text(f"DROP POLICY IF EXISTS {name} ON {table}"))
            s.execute(text(f"CREATE POLICY tenant_scope ON {table} USING ({OWN}) WITH CHECK ({OWN})"))
    scoped(jobs, tenant)


@pytest.mark.parametrize("table", enterprise_jobs.TENANT_TABLES)
def test_an_open_policy_on_any_tenant_table_is_noticed(isolated, table):
    db, tenant, jobs = isolated
    with db.transaction() as s:
        s.execute(text(f"CREATE POLICY extra ON {table} USING (true)"))
    try:
        with pytest.raises(DomainError, match="TENANT_ISOLATION_UNSAFE"):
            scoped(jobs, tenant)
    finally:
        with db.transaction() as s:
            s.execute(text(f"DROP POLICY extra ON {table}"))
    scoped(jobs, tenant)
