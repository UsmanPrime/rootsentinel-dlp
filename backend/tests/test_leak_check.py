"""The leak check in conftest.py must see what it is meant to catch (docs/testing.md, leak check)."""
import threading

from fastapi.testclient import TestClient

from app.api import create_app, running_lifespans

from . import leakcheck


def test_a_clean_state_reports_nothing():
    assert leakcheck.leaks(leakcheck.watched_threads(), grace=0) == []


def test_an_open_test_client_is_reported_until_it_is_closed(system):
    baseline = leakcheck.watched_threads()
    client = TestClient(create_app(system[0]), base_url=system[0].origin)
    client.__enter__()
    try:
        found = leakcheck.leaks(baseline, grace=0.05)
        assert running_lifespans() == 1
        assert any("lifespan" in item for item in found) and any(leakcheck.PORTAL_PREFIX in item for item in found), found
    finally:
        client.__exit__(None, None, None)
    assert leakcheck.leaks(baseline) == [] and running_lifespans() == 0


def test_a_live_non_daemon_thread_is_reported_and_a_finished_one_is_not():
    baseline = leakcheck.watched_threads()
    release = threading.Event()
    worker = threading.Thread(target=release.wait, name="leak-probe")
    worker.start()
    try:
        assert leakcheck.leaks(baseline, grace=0.05) == ["threads still alive: leak-probe"]
    finally:
        release.set()
        worker.join()
    assert leakcheck.leaks(baseline, grace=0) == []


def test_a_daemon_thread_that_is_not_a_portal_is_ignored():
    baseline = leakcheck.watched_threads()
    release = threading.Event()
    worker = threading.Thread(target=release.wait, name="background-daemon", daemon=True)
    worker.start()
    try:
        assert leakcheck.leaks(baseline, grace=0) == []
    finally:
        release.set()
        worker.join()


def test_a_lifespan_that_fails_at_startup_is_not_counted_as_running(system, monkeypatch):
    app = create_app(system[0])
    monkeypatch.setattr(app.state.gateway.audit, "startup", lambda s: (_ for _ in ()).throw(RuntimeError("startup failed")))
    try:
        with TestClient(app, base_url=system[0].origin):
            pass
    except RuntimeError:
        pass
    assert running_lifespans() == 0
