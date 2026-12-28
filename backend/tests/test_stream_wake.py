from datetime import timedelta
import json
import os
from pathlib import Path
from uuid import uuid4

import pytest

from app.enterprise_jobs import JobState, Wake
from app.enterprise_jobs import JobService, Lease, ScanJob
from app.errors import DomainError
from app.private_files import read_private
from app.stream_wake import CONFIRM_MILLISECONDS, GROUP, PUBLISH_WAKE_SECONDS, StreamWake
from app.tenant_registry import TenantRegistry
from app.tenant_snapshots import TenantSnapshots

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants  # noqa: F401


class Commands:
    def __init__(self, state):
        self.state = state
        self.calls = []
        self.autoclaim = ("0-0", [], [])
        self.new = []

    def pipeline(self, transaction):
        self.calls.append(("transaction", transaction))
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def execute(self):
        return self.state

    def eval(self, *_):
        self.calls.append(("publish",))

    def execute_command(self, *args):
        self.calls.append(args)

    def xautoclaim(self, *_, **kwargs):
        assert kwargs["count"] == 16
        return self.autoclaim

    def xreadgroup(self, *_, **kwargs):
        assert kwargs == {"count": 16, "block": 2000}
        return self.new

    def xack(self, *args):
        self.calls.append(("ack", *args))

    def xdel(self, *args):
        self.calls.append(("delete", *args))


def test_durable_publish_requires_local_fsync_and_configured_replica():
    tenant, job = str(uuid4()), str(uuid4())
    client = Commands(("12-0", (1, 1)))
    stream = StreamWake(client, tenant, "worker", 1)
    stream.publish(Wake(tenant, job))
    assert client.calls == [("transaction", False), ("publish",),
                            *(("WAITAOF", 1, 1, wait) for wait in CONFIRM_MILLISECONDS)]
    assert sum(CONFIRM_MILLISECONDS) == 3000 < PUBLISH_WAKE_SECONDS * 1000
    client.state = ("12-1", (1, 0))
    with pytest.raises(DomainError, match="DURABLE_WAKE_UNAVAILABLE"):
        stream.publish(Wake(tenant, job))


def test_consumer_keeps_uncommitted_work_and_acks_only_terminal_results(monkeypatch):
    client = Commands(())
    tenant, job = str(uuid4()), str(uuid4())
    stream = StreamWake(client, tenant, "worker", 1)
    packet = ("12-0", {"version": "1", "job": job})
    visited = []

    def execute(_, wake, *, scoped_scan):
        visited.append(wake)
        return JobState(wake, "LEASED" if len(visited) == 1 else "SUCCEEDED", None)

    monkeypatch.setattr("app.stream_wake.execute_wake", execute)
    stream.drain(None, None)
    assert not visited and not client.calls
    client.new = [(stream.stream, [packet])]
    stream.drain(None, None)
    assert not client.calls
    client.autoclaim = ("0-0", [packet], [])
    stream.drain(None, None)
    assert visited == [Wake(tenant, job)] * 2
    assert client.calls == [("transaction", True), ("ack", stream.stream, GROUP, "12-0"), ("delete", stream.stream, "12-0")]


def test_deleted_pending_wake_is_an_explicit_integrity_error():
    client = Commands(())
    client.autoclaim = ("0-0", [], ["12-0"])
    with pytest.raises(DomainError, match="DURABLE_WAKE_HISTORY_LOST"):
        StreamWake(client, str(uuid4()), "worker", 1).drain(None, None)


def test_live_stream_recovers_early_wake_crash_expired_lease_and_duplicate(tenants):
    path = os.environ.get("ROOTSENTINEL_TEST_REDIS_CONFIG")
    tenant, _, _, _, runtime, login = tenants
    if not path or runtime.database.engine.dialect.name != "postgresql":
        pytest.skip("Use disposable PostgreSQL and an approved TLS Redis primary with a persisted replica")
    config = json.loads(read_private(Path(path), 8192))
    assert config.pop("disposable") is True
    read = lambda filename: read_private(Path(filename), 4096).decode().strip()
    first = StreamWake.connect(config | {"consumer": "qualification-first"}, tenant, read)
    second = StreamWake.connect(config | {"consumer": "qualification-second"}, tenant, read)
    snapshots = TenantSnapshots(runtime.database, tenant)
    jobs = JobService(runtime.database, snapshots, first, snapshot_backend="postgresql")
    actor = login(tenant, "admin").get("/api/v1/enterprise/session").json()["user_id"]
    try:
        first.initialize()
        # Publication may outlive a rolled-back admission. It must have no payload or terminal side effect.
        first.publish(Wake(tenant, str(uuid4())))
        second.drain(jobs, TenantRegistry(jobs).scan)
        assert first.client.xlen(first.stream) == 0
        result = jobs.admit(tenant, actor, uuid4(), b"Synthetic crash recovery input")
        delivered, = first.client.xreadgroup(GROUP, first.consumer, {first.stream: ">"}, count=1)[0][1]
        lease = jobs.claim(result.wake)
        assert isinstance(lease, Lease)
        with runtime.database.transaction() as session:
            jobs._scope(session, tenant)
            session.get(ScanJob, (tenant, result.wake.job_id)).lease_until = jobs._time(session) - timedelta(seconds=1)
        first.client.xclaim(first.stream, GROUP, first.consumer, 0, [delivered[0]], idle=60000)
        second.drain(jobs, TenantRegistry(jobs).scan)
        with pytest.raises(DomainError, match="JOB_LEASE_LOST"):
            jobs.finish(lease, "ALLOW")
        final = jobs.status(result.wake, actor)
        assert final.state == "SUCCEEDED" and final.decision == "INDETERMINATE"
        first.publish(result.wake)
        second.drain(jobs, TenantRegistry(jobs).scan)
        assert jobs.status(result.wake, actor) == final and first.client.xlen(first.stream) == 0
    finally:
        first.client.delete(first.stream)
        first.close()
        second.close()
