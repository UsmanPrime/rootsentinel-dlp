"""Compare CDC implementations through the real gateway on disposable Linux fixtures."""

import argparse
from dataclasses import replace
from gzip import compress
from pathlib import Path
from random import Random
import resource
from statistics import median
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import process_time, perf_counter

import benchmark_winnowing as harness

from app import source_registry
from app.crypto import cdc_native
from app.policy import RULE_SET_V7, RULE_SET_V8
from app.registry import register


SOURCE = b"""def evaluate_synthetic(samples, threshold):
    accepted = []
    total = 0
    for value in samples:
        if value > threshold:
            total += (value * 17) ^ 13
            accepted.append(total // 9)
        elif value % 7 == 3:
            accepted.append(value + 81)
    if total > 14 and accepted:
        return {"result": accepted, "checksum": total % 251}
    return {"result": [], "checksum": -1}
"""


def workloads(protected):
    randomizer = Random(731)
    yield 1048576, "raw", randomizer.randbytes(1048576)
    archive = compress(protected[:24000], mtime=0)
    yield len(archive), "gzip-exact", archive
    python = SOURCE.replace(b"samples", b"measurements").replace(b"total", b"accumulator")
    yield len(python), "renamed-python", python


def measure(db, actor, counters, auth, cases, samples, report):
    rng = Random(717)
    with db.transaction() as session:
        source = register(session, actor, "Synthetic benchmark Python", SOURCE)
        source_registry.backfill(session, actor, source.asset_id, source.number, SOURCE)
        for index in range(report["registry_assets"] - 2):
            register(session, actor, f"Synthetic registry {index}", rng.randbytes(8192))
    after_setup = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for policy in (RULE_SET_V7, RULE_SET_V8):
        harness.select_policy(db, actor, policy)
        if harness.scan(auth[0], cases[0][2])[0] != 201:
            raise RuntimeError("Gateway benchmark warmup failed")
        for size, kind, payload in cases:
            for concurrency in (1, 2):
                statement_start = counters.statements
                cpu = process_time()
                wall = perf_counter()
                runs = []
                with ThreadPoolExecutor(concurrency) as pool:
                    for _ in range(samples):
                        start = Barrier(concurrency, timeout=5)

                        def scan(index):
                            start.wait()
                            return harness.scan(auth[index], payload)

                        runs.extend(pool.map(scan, range(concurrency)))
                seconds = [item[2] for item in runs]
                rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                report["cases"].append(dict(rule_set=policy, input=kind, bytes=size, concurrency=concurrency,
                                            samples=len(runs), statuses=[item[0] for item in runs],
                                            outcomes=[item[3] for item in runs], p50_seconds=median(seconds),
                                            p95_seconds=harness.p95(seconds), cpu_seconds=process_time() - cpu,
                                            wall_seconds=perf_counter() - wall,
                                            database_statements=counters.statements - statement_start,
                                            process_high_water_delta_bytes=max(0, rss - after_setup) * 1024))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cdc", choices=("python", "native"), required=True)
    parser.add_argument("--samples", type=int, choices=range(2, 5), default=3)
    parser.add_argument("--registry-assets", type=int, choices=range(2, 201), default=32)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Use an isolated Linux fixture with cgroup limits")
    if args.output.exists():
        parser.error("Use a fresh output file")
    cdc_native.validate_backend(args.cdc)
    create = harness.api.create_app
    harness.api.create_app = lambda settings: create(replace(settings, enterprise_detection_enabled=True), cdc_backend=args.cdc)
    harness.corpus = workloads

    def run_measure(db, actor, counters, auth, cases, samples, report):
        report.update(cdc=args.cdc, registry_assets=args.registry_assets)
        measure(db, actor, counters, auth, cases, samples, report)

    harness.measure = run_measure
    sys.argv = [sys.argv[0], "--samples", str(args.samples), "--output", str(args.output)]
    harness.main()


if __name__ == "__main__":
    main()
