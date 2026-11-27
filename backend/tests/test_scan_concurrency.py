"""Scans must not block other requests (chunk T3.1), measured against a real uvicorn process on a free loopback port.

The server is tests/concurrency_server.py: the production application on throwaway SQLite data, with test-only decode
hooks for CPU load and for holding both intake slots until explicitly released. One uvicorn worker, as the hosted
entrypoint runs it.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import httpx
import pytest

BACKEND = Path(__file__).resolve().parents[1]
HOLD = 2.0
BODY = b"HOLD" + b" synthetic concurrency bytes\n" * 8
OCTET = {"Content-Type": "application/octet-stream"}


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Server:
    """The base URL and the throwaway administrator login. The repr shows neither the login nor the password, so a failing
    assertion cannot print them."""
    def __init__(self, base, credential, state):
        self.base, self.credential, self.state = base, credential, state
        self.session, self.lock = None, threading.Lock()

    def __repr__(self):
        return f"Server({self.base})"


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    root = tmp_path_factory.mktemp("concurrency")
    state = root / "state"
    port = free_port()
    env = {**os.environ, "ROOTSENTINEL_CONC_DIR": str(state), "ROOTSENTINEL_CONC_PORT": str(port),
           "ROOTSENTINEL_CONC_HOLD": str(HOLD), "PYTHONPATH": str(BACKEND)}
    log = (root / "server.log").open("wb")
    process = subprocess.Popen([sys.executable, "-B", "-m", "tests.concurrency_server"], cwd=BACKEND, env=env,
                               stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 90
        while True:
            assert process.poll() is None, (root / "server.log").read_text(errors="replace")[-2000:]
            try:
                if httpx.get(base + "/health", timeout=2).status_code == 200:
                    break
            except httpx.TransportError:
                pass
            assert time.monotonic() < deadline, "the server did not start"
            time.sleep(0.2)
        credential = json.loads((state / "credential.json").read_text(encoding="utf-8"))
        yield Server(base, credential, state)
    finally:
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
        log.close()


def signed_in(server):
    """A new client with the module's one sign-in (the login limiter allows few sign-ins per minute)."""
    with server.lock:
        if server.session is None:
            first = httpx.Client(base_url=server.base, headers={"Origin": server.base}, timeout=60)
            result = first.post("/api/v1/auth/login", json=server.credential)
            assert result.status_code == 200
            server.session = (first.cookies.get("rs_session"), result.json()["csrf_token"])
            first.close()
    cookie, csrf = server.session
    return httpx.Client(base_url=server.base, headers={"Origin": server.base, "X-CSRF-Token": csrf},
                        cookies={"rs_session": cookie}, timeout=60)


def timed(client, method, path, **kwargs):
    started = time.perf_counter()
    response = client.request(method, path, **kwargs)
    return response, time.perf_counter() - started


def in_thread(results, name, function):
    def run():
        results[name] = function()
    thread = threading.Thread(target=run, name=name)
    thread.start()
    return thread


def scan(server, body=BODY):
    with signed_in(server) as client:
        return timed(client, "POST", "/api/v1/scans", content=body, headers=OCTET)


def test_health_answers_fast_while_a_scan_holds_the_cpu(server):
    signed_in(server).close()                                  # the one sign-in (Argon2) is not part of the measurement
    with httpx.Client(base_url=server.base, timeout=10) as idle:
        idle_latency = min(timed(idle, "GET", "/health")[1] for _ in range(5))
    results = {}
    holder = in_thread(results, "scan", lambda: scan(server))
    time.sleep(0.4)                                            # the scan is in its busy step now
    latencies = []
    with httpx.Client(base_url=server.base, timeout=10) as health:
        while holder.is_alive() and len(latencies) < 40:
            answer, elapsed = timed(health, "GET", "/health")
            assert answer.status_code == 200
            latencies.append(elapsed)
            time.sleep(0.05)
    holder.join()
    response, scan_time = results["scan"]
    assert response.status_code == 201 and scan_time >= HOLD            # the scan really was held
    print(f"health latency idle {idle_latency * 1000:.1f} ms; during a 2 s CPU-bound scan: "
          f"median {sorted(latencies)[len(latencies) // 2] * 1000:.0f} ms, max {max(latencies) * 1000:.0f} ms over {len(latencies)} requests")
    assert len(latencies) >= 8 and max(latencies) < 0.3, sorted(latencies)[-5:]


def test_two_concurrent_scans_both_succeed(server):
    results = {}
    started = time.perf_counter()
    threads = [in_thread(results, f"scan{i}", lambda: scan(server)) for i in range(2)]
    for thread in threads:
        thread.join()
    wall = time.perf_counter() - started
    assert [results[f"scan{i}"][0].status_code for i in range(2)] == [201, 201]
    assert all(results[f"scan{i}"][1] >= HOLD for i in range(2))
    assert wall < 4 * HOLD + 10


def test_a_third_concurrent_upload_is_refused_at_once_and_leaves_nothing(server):
    admin = signed_in(server)
    with closing(admin):
        before = len(admin.get("/api/v1/scans?limit=100").json()["items"])
        events_before = admin.get("/api/v1/audit/events?limit=100").json()
        snapshots = server.state / "runtime" / "snapshots"
        files_before = set(snapshots.iterdir())
        ready = [server.state / f"capacity-{index}.ready" for index in range(2)]
        release = server.state / "capacity.release"
        results = {}
        threads = [in_thread(results, f"scan{i}", lambda i=i: scan(server, f"CAPACITY-HOLD-{i}".encode()))
                   for i in range(2)]
        try:
            deadline = time.monotonic() + 20
            while not all(marker.exists() for marker in ready):
                assert time.monotonic() < deadline, "both scans did not reach decode with their slots held"
                time.sleep(0.01)
            third = timed(admin, "POST", "/api/v1/scans", content=b"third upload", headers=OCTET)
            transfer = timed(admin, "POST", "/api/v1/transfers", content=b"third upload",
                             headers={**OCTET, "Idempotency-Key": "00000000-0000-4000-8000-000000000001"})
            assert all(marker.exists() for marker in ready), "both slots must stay held until the probes return"
        finally:
            release.touch()
            for thread in threads:
                thread.join()
        assert [results[f"scan{i}"][0].status_code for i in range(2)] == [201, 201]
        assert not any(marker.exists() for marker in ready)
        for refused, took in (third, transfer):
            assert refused.status_code == 503 and refused.headers["retry-after"] == "5", refused.text
            assert refused.json()["error"]["code"] == "SCAN_CAPACITY" and took < 5.0     # a loaded runner shares its CPU with the held scans
        after = len(admin.get("/api/v1/scans?limit=100").json()["items"])
        assert after == before + 2                                                 # only the two held scans ran
        assert admin.get("/api/v1/audit/events?limit=100").json() == events_before   # a refusal wrote no audit event
        assert admin.get("/api/v1/transfers").json()["items"] == []
        assert set(snapshots.iterdir()) == files_before
        assert scan(server, b"after the burst")[0].status_code == 201                # and the slots are free again
