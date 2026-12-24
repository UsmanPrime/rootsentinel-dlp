"""Measure reference and explicitly requested native CDC on reproducible synthetic bytes."""

import argparse
import json
from pathlib import Path
import random
import statistics
import sys
import time
import tracemalloc

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app.crypto.cdc_native import cut_points


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true")
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=3)
    args = parser.parse_args()
    payloads = {"random": random.Random(731).randbytes(1048576), "repeated": b"A" * 1048576}
    backends = ("python", "native") if args.native else ("python",)
    result = []
    for name, data in payloads.items():
        expected = cut_points(data)
        for backend in backends:
            spans, cpu = [], []
            for _ in range(args.rounds):
                start, cpu_start = time.perf_counter(), time.process_time()
                cuts = cut_points(data, backend=backend)
                spans.append(time.perf_counter() - start)
                cpu.append(time.process_time() - cpu_start)
                if cuts != expected:
                    raise SystemExit("CDC boundaries differ from the reference")
            tracemalloc.start()
            try:
                cut_points(data, backend=backend)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            median = statistics.median(spans)
            result.append({"input": name, "bytes": len(data), "backend": backend, "rounds": args.rounds,
                           "wall_median_s": median, "cpu_median_s": statistics.median(cpu),
                           "mib_per_second": len(data) / (1048576 * median), "python_peak_bytes": peak})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
