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


@pytest.mark.parametrize("table", ["enterprise_organizations", "enterprise_assets", "enterprise_admin_actions",
                                   "enterprise_release_attempts"])
@pytest.mark.parametrize("off,on", [("DISABLE", "ENABLE"), ("NO FORCE", "FORCE")])
def test_a_table_without_forced_row_security_stops_the_service(isolated, table, off, on):
    db, tenant, jobs = isolated

    def scope():
        with jobs.database.transaction() as s:
            jobs._scope(s, tenant)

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
