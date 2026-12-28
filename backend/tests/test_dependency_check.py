"""The dependency check runs only when an administrator asks. Idle services and health routes make no database call."""
from sqlalchemy import event

from app import dependency_check
from app.errors import DomainError
from app.tenant_api import PREFIX

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401
from .test_tenant_release import delivery  # noqa: F401

URL = PREFIX + "/operations/dependencies"


def test_it_reports_each_dependency_and_hides_details(delivery, monkeypatch):
    owner, _, _, scan, witness, jobs = delivery
    scan()
    assert owner.get(URL).json() == {"healthy": True, "checks": {"database": "OK", "wakes": "OK", "witness": "MATCHED",
                                                                "parser": "NOT_CONFIGURED"}}
    monkeypatch.setattr(witness, "latest", lambda _: (_ for _ in ()).throw(DomainError("WITNESS_UNAVAILABLE", 503)))

    class Redis:
        def ping(self):
            raise ConnectionError("Synthetic secret host")

    monkeypatch.setattr(jobs.publisher, "client", Redis(), raising=False)
    report = owner.get(URL)
    assert report.status_code == 200 and "secret" not in report.text
    assert report.json()["healthy"] is False
    assert report.json()["checks"]["witness"] == "WITNESS_UNAVAILABLE" and report.json()["checks"]["wakes"] not in ("OK", None)


def test_only_one_check_runs_and_health_routes_never_check(delivery):
    owner, _, _, _, _, jobs = delivery
    with dependency_check._ONE:
        assert owner.get(URL).json()["error"]["code"] == "DEPENDENCY_CHECK_BUSY"
    statements = []
    event.listen(jobs.database.engine, "before_cursor_execute", lambda *args: statements.append(args[2]))
    for path in ("/health/live", "/health/ready"):
        assert owner.get(path).status_code == 200
    assert statements == []
