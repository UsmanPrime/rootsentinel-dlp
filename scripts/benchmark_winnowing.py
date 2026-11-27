"""Bounded loopback HTTP measurements for a disposable hosted-image fixture."""
import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import json
from math import ceil
import os
from pathlib import Path
from random import Random
from secrets import token_urlsafe
from tempfile import TemporaryDirectory
from threading import Barrier, Thread
import time

from alembic import command
from alembic.config import Config
from sqlalchemy import event
import uvicorn

from app import api
from app.auth import HASHER, Principal
from app.config import StoragePaths
from app.db import Database
from app.models import User
from app.policy import RULE_SET_V4, RULE_SET_V5, active_policy, new_policy
from app.registry import lock_state, register
from app.settings import Settings

MIB = 1 << 20
ORIGIN = "http://127.0.0.1:10000"
CGROUP = Path("/sys/fs/cgroup")


def p95(values):
    return round(sorted(values)[ceil(0.95 * len(values)) - 1], 3)


def corpus(protected):
    rng = Random(872030)
    for size in (MIB, 2 * MIB):
        excerpt = protected[111:2520]
        yield size, "ordinary", b"*" + excerpt + rng.randbytes(size - len(excerpt) - 1)
        encoded_size = ((size - 2) // 4) * 4
        inner_size = encoded_size * 3 // 4 - 1
        encoded = b64encode(excerpt + rng.randbytes(inner_size - len(excerpt)))
        yield size, "decoded", (b"*" + encoded).ljust(size, b"*")


class Counters:
    def __init__(self, engine):
        self.statements = self.candidates = 0
        self.locks = []
        event.listen(engine, "after_cursor_execute", self.executed)
        event.listen(engine, "commit", self.finish)
        event.listen(engine, "rollback", self.finish)

    def executed(self, conn, _cursor, statement, _parameters, _context, _many):
        self.statements += 1
        if "FROM asset_winnowing_digests" in statement:
            self.candidates += 1
        if statement.startswith("UPDATE registry_state"):
            conn.info.setdefault("registry_acquired", time.perf_counter())

    def finish(self, conn):
        started = conn.info.pop("registry_acquired", None)
        if started is not None:
            self.locks.append(time.perf_counter() - started)


def request(method, path, body=None, headers=None, *, timeout=60):
    connection = HTTPConnection("127.0.0.1", 10000, timeout=timeout)
    try:
        connection.request(method, path, body, headers or {})
        with connection.getresponse() as response:
            return response.status, response.headers, json.load(response)
    finally:
        connection.close()


def login(username, password):
    status, headers, data = request("POST", "/api/v1/auth/login", json.dumps({
        "username": username, "password": password,
    }).encode(), {"Origin": ORIGIN, "Content-Type": "application/json"}, timeout=20)
    assert status == 200
    cookie = SimpleCookie(headers["Set-Cookie"])
    return cookie["rs_session"].OutputString(attrs=[]), data["csrf_token"]


def health():
    start = time.perf_counter()
    assert request("GET", "/health", timeout=5)[0] == 200
    return time.perf_counter() - start


def scan(auth, payload):
    cookie, csrf = auth
    start = time.perf_counter()
    status, headers, data = request("POST", "/api/v1/scans", payload, {
        "Content-Type": "application/octet-stream", "Origin": ORIGIN, "X-CSRF-Token": csrf, "Cookie": cookie,
    })
    outcome = data["decision"]["outcome"] if status == 201 else data["error"]["code"]
    return status, headers.get("Retry-After"), time.perf_counter() - start, outcome


def select_policy(db, actor, rule_set):
    with db.transaction() as s:
        state = lock_state(s)
        policy = active_policy(s, state)
        new_policy(s, state, policy, actor.id, threshold=1024, block_enabled=True, rule_set=rule_set)


def measure(db, actor, counters, auth, cases, samples, report):
    for rule_set in (RULE_SET_V4, RULE_SET_V5):
        select_policy(db, actor, rule_set)
        assert scan(auth[0], cases[0][2])[0] == 201
        for size, kind, payload in cases:
            candidate_start, lock_start = counters.candidates, len(counters.locks)
            results = [scan(auth[0], payload) for _ in range(samples)]
            report["cases"].append({
                "rule_set": rule_set, "bytes": size, "input": kind,
                "statuses": [item[0] for item in results], "outcomes": [item[3] for item in results],
                "seconds": [round(item[2], 3) for item in results], "p95_seconds": p95([item[2] for item in results]),
                "lock_p95_seconds": p95(counters.locks[lock_start:]),
                "candidate_queries": counters.candidates - candidate_start,
            })
    payload = cases[-1][2]
    barrier = Barrier(3, timeout=5)

    def concurrent_scan(index):
        barrier.wait()
        return scan(auth[index], payload)

    health_under_load = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = [pool.submit(concurrent_scan, index) for index in range(2)]
        barrier.wait()
        time.sleep(0.65)
        report["third_request"] = scan(auth[2], payload)
        while not (first.done() and second.done()):
            health_under_load.append(health())
            time.sleep(0.5)
        report["concurrent_scans"] = [first.result(), second.result()]
    report["health_under_load"] = {
        "samples": len(health_under_load), "p95_seconds": p95(health_under_load) if health_under_load else None,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--samples", type=int, default=5, choices=range(2, 11))
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    database_url = os.environ["ROOTSENTINEL_BENCH_DATABASE"]
    with TemporaryDirectory(prefix="rs-winnowing-bench-") as temporary:
        root = Path(temporary)
        settings = Settings(StoragePaths(root / "runtime", root / "artifacts"), database_url, "local",
                            origin=ORIGIN, secure_cookies=False, max_upload_bytes=2 * MIB)
        cfg = Config("alembic.ini")
        cfg.attributes["settings"] = settings
        command.upgrade(cfg, "head")
        fixture_db = Database(database_url)
        password = token_urlsafe(32)
        protected = Random(868131).randbytes(24000)
        with fixture_db.transaction() as s:
            user = User(username="local-benchmark", role="ADMIN", password_hash=HASHER.hash(password))
            s.add(user)
            s.flush()
            actor = Principal(user.id, user.username, user.role, "benchmark")
            register(s, actor, "Synthetic benchmark fixture", protected)
        api.MAINTENANCE_SECONDS = 1
        api.MEMORY_LOG_MINUTES = 10000
        app = api.create_app(settings)
        counters = Counters(app.state.db.engine)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=10000, access_log=False, log_level="warning"))
        worker = Thread(target=server.run)
        worker.start()
        report = {"cases": [], "samples_per_case_per_policy": options.samples,
                  "cpu_max": (CGROUP / "cpu.max").read_text().strip(),
                  "memory_max_bytes": int((CGROUP / "memory.max").read_text())}
        try:
            deadline = time.monotonic() + 20
            while not server.started and worker.is_alive() and time.monotonic() < deadline:
                time.sleep(0.1)
            assert server.started
            idle_before = counters.statements
            for _ in range(4):
                health()
                time.sleep(1)
            report["idle_sql_statements"] = counters.statements - idle_before
            auth = [login(actor.username, password) for _ in range(3)]
            measure(fixture_db, actor, counters, auth, list(corpus(protected)), options.samples, report)
        finally:
            server.should_exit = True
            worker.join(timeout=10)
            fixture_db.engine.dispose()
            report["peak_memory_bytes"] = int((CGROUP / "memory.peak").read_text())
            options.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
