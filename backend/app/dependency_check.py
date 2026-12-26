"""Ask each dependency once, for an operator. Nothing calls this on a timer, and the health routes never do."""

from threading import Lock

from sqlalchemy import select

from .errors import DomainError
from .private_files import private_directory
from .provider_calls import LOCKED_SECONDS, bounded

_ONE = Lock()


def _database(jobs, tenant):
    from .enterprise_jobs import Organization

    with jobs.database.transaction() as s:
        jobs._scope(s, tenant)
        return "OK" if s.scalar(select(Organization.id).where(Organization.id == tenant)) == tenant else "FAILED"


def _wakes(jobs):
    client = getattr(jobs.publisher, "client", None)
    if client is None:
        private_directory(jobs.publisher.root)
        return "OK"
    return "OK" if bounded(LOCKED_SECONDS, "WAKE_UNAVAILABLE", client.ping) else "FAILED"


def _witness(release):
    return bounded(LOCKED_SECONDS, "WITNESS_UNAVAILABLE", release.dependency_state)


def check_dependencies(jobs, tenant, *, release=None, parser=False):
    """Fixed words only. The parser has no probe, because a probe would start a container."""
    if not _ONE.acquire(blocking=False):
        raise DomainError("DEPENDENCY_CHECK_BUSY", 503)
    try:
        checks = {"database": lambda: _database(jobs, tenant), "wakes": lambda: _wakes(jobs)}
        if release is not None:
            checks["witness"] = lambda: _witness(release)
        result = {}
        for name, check in checks.items():
            try:
                result[name] = check()
            except Exception as error:
                result[name] = error.code if isinstance(error, DomainError) else "FAILED"
        result["parser"] = "CONFIGURED_NOT_PROBED" if parser else "NOT_CONFIGURED"
        healthy = result["database"] == result["wakes"] == "OK" and result.get("witness", "MATCHED") == "MATCHED"
        return {"healthy": healthy, "checks": result}
    finally:
        _ONE.release()
