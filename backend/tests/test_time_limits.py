"""Each inner time limit ends before the one around it, and no provider holds the tenant lock for long."""
from threading import Event
from time import monotonic, sleep

import pytest
from fastapi.testclient import TestClient

from app import (checkpoint_http, document_supervisor, document_transport, document_worker, enterprise_inspect, enterprise_jobs,
                 job_wake_spool, provider_calls, registry, scan_process)
from app.document_transport import RemoteDocumentExtractor, create_document_app
from app.enterprise_inspect import InspectionClock
from app.errors import DomainError, Indeterminate
from app.object_snapshots import ObjectSnapshots
from app.provider_calls import bounded

from .test_document_transport import IMAGE, TOKEN
from .test_enterprise_identity import idp  # noqa: F401
from .test_snapshot_connections import shared  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, delivery  # noqa: F401


def test_every_inner_limit_is_shorter_than_the_outer_one():
    chain = [document_worker.OCR_SECONDS, document_supervisor.WALL_SECONDS, document_supervisor.TOTAL_SECONDS,
             document_transport.CLIENT_SECONDS, enterprise_inspect.DOCUMENT_WALL_SECONDS, registry.LOCK_WAIT_MS / 1000,
             scan_process.SCAN_SECONDS, enterprise_jobs.LEASE_LIMIT_SECONDS]
    assert chain == sorted(set(chain))
    assert document_transport.CLIENT_SECONDS - document_transport.NETWORK_SECONDS >= document_supervisor.TOTAL_SECONDS
    assert job_wake_spool.RENEW_SECONDS < enterprise_jobs.LEASE_SECONDS
    assert max(provider_calls.LOCKED_SECONDS, provider_calls.LOCKED_CONTENT_SECONDS) <= checkpoint_http.DEADLINE
    assert enterprise_inspect.WALL_SECONDS <= enterprise_inspect.LOCKED_DOCUMENT_SECONDS < enterprise_inspect.DOCUMENT_WALL_SECONDS


def test_a_shorter_outer_limit_reaches_the_supervisor():
    seen = []

    class Supervisor:
        image = IMAGE

        def within(self, seconds):
            seen.append(seconds)
            return self

        def extract(self, _kind, _raw):
            return b"text"

    service = TestClient(create_document_app(Supervisor(), TOKEN))
    for budget, expected in (("2500", 2.5), ("99999", document_supervisor.TOTAL_SECONDS), ("-1", document_supervisor.TOTAL_SECONDS)):
        reply = service.post("/v1/extract/pdf", content=b"x", headers={"Authorization": "Bearer " + TOKEN, "X-Parser-Budget-Ms": budget})
        assert reply.status_code == 200 and expected - 1 < seen[-1] <= expected
    remote = RemoteDocumentExtractor("https://parser.example.test", IMAGE, TOKEN)
    assert remote.within(3).seconds == 3 and remote.within(60).seconds == remote.seconds
    with pytest.raises(Indeterminate, match="DOCUMENT_TIMEOUT"):
        remote.within(1).extract("pdf", b"x")


def test_parser_time_does_not_use_up_the_time_for_matching_but_has_its_own_limit(monkeypatch):
    monkeypatch.setattr(enterprise_inspect, "WALL_SECONDS", 0.2)
    given = []

    class Slow:
        def within(self, seconds):
            given.append(seconds)
            return self

        def extract(self, _kind, _data):
            sleep(0.3)
            return b"text"

    clock = InspectionClock(Slow(), 1.5)
    clock.extractor.extract("pdf", b"x")
    clock.check()
    assert 0 < given[0] <= 0.5
    sleep(0.25)
    with pytest.raises(Indeterminate, match="INSPECTION_EXHAUSTED"):
        clock.check()
    clock = InspectionClock(Slow(), 0.5)
    clock.extractor.extract("pdf", b"x")
    with pytest.raises(Indeterminate, match="INSPECTION_EXHAUSTED"):
        clock.extractor.extract("pdf", b"x") and clock.extractor.extract("pdf", b"x")
    assert InspectionClock().extractor is None


def test_a_bounded_call_returns_raises_or_gives_up():
    hold = Event()
    assert bounded(5, "LATE", lambda value: value + 1, 1) == 2
    with pytest.raises(DomainError, match="OWN"):
        bounded(5, "LATE", lambda: (_ for _ in ()).throw(DomainError("OWN", 409)))
    started = monotonic()
    for _ in range(16):
        with pytest.raises(DomainError, match="LATE"):
            bounded(0.01, "LATE", hold.wait, 30)
    with pytest.raises(DomainError, match="LATE"):  # refused at once: too many calls are still stuck
        bounded(30, "LATE", lambda: None)
    assert monotonic() - started < 5
    hold.set()
    sleep(0.2)
    assert bounded(5, "LATE", lambda: 1) == 1


def test_a_provider_that_hangs_during_a_release_frees_the_tenant_and_consumes_nothing(shared, monkeypatch):
    from app import object_snapshots

    owner, scan, jobs, provider, _, _ = shared
    if not isinstance(jobs.snapshots, ObjectSnapshots):
        pytest.skip("Only object storage calls a provider")
    path = scan()
    hold, read = Event(), provider.read
    monkeypatch.setattr(object_snapshots, "LOCKED_CONTENT_SECONDS", 0.3)
    monkeypatch.setattr(provider, "read", lambda *args: hold.wait(20) and read(*args))
    started = monotonic()
    refused = owner.post(path + "/release")
    assert refused.status_code == 503 and monotonic() - started < 10
    hold.set()
    monkeypatch.setattr(provider, "read", read)
    sent = owner.post(path + "/release")
    assert (sent.status_code, sent.content) == (200, CONTENT)


def test_production_signer_and_mac_use_the_short_limit(monkeypatch):
    from app import enterprise_runtime

    monkeypatch.setattr(enterprise_runtime, "_text", lambda _path: "A" * 43)
    transport = enterprise_runtime._transport({"origin": "https://signer.example.test", "credential_file": "x"},
                                              provider_calls.LOCKED_SECONDS)
    assert transport.seconds == provider_calls.LOCKED_SECONDS
    calls = []
    monkeypatch.setattr(enterprise_runtime, "_transport", lambda _config, seconds=5: calls.append(seconds) or transport)
    key = {"epoch": 1, "public_key": "ab" * 32}
    enterprise_runtime._release_trust({"signer": {"active_key": key}, "witness": {"keys": [key]}})
    assert calls == [provider_calls.LOCKED_SECONDS, 5]
