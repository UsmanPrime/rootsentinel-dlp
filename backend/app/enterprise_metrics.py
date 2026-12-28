"""Bounded per-process metrics and structured events with fixed vocabularies."""

import json
import logging
from threading import Lock
from time import monotonic


_LOG = logging.getLogger("rootsentinel.enterprise")
_NAMES = frozenset({"requests", "scan", "worker_retry", "processing", "queue_wait", "admission", "rate_limit",
                    "parser", "parser_timeout", "parser_exhausted", "scan_timeout", "snapshot", "witness", "connector", "audit"})
_RESULTS = frozenset({"ok", "refused", "error", "allow", "block", "indeterminate", "retry"})
_BOUNDS = (5, 20, 100, 500, 1000, 5000, 30000, 60000)


class EnterpriseMetrics:
    def __init__(self):
        self._lock = Lock()
        self._values = {}

    def record(self, name, result, started=None, *, duration_ms=None):
        if name not in _NAMES or result not in _RESULTS:
            return
        elapsed = duration_ms if duration_ms is not None else (
            max(0, int((monotonic() - started) * 1000)) if started is not None else 0
        )
        with self._lock:
            entry = self._values.setdefault((name, result), [0, 0, [0] * (len(_BOUNDS) + 1)])
            entry[0] += 1
            entry[1] += elapsed
            entry[2][sum(elapsed > bound for bound in _BOUNDS)] += 1
        if name in {"scan", "processing", "queue_wait", "witness", "connector", "worker_retry"} or result == "error":
            _LOG.info("%s", json.dumps({"event": name, "result": result, "duration_ms": elapsed},
                                        separators=(",", ":")))

    def snapshot(self):
        with self._lock:
            rows = [{"operation": name, "result": outcome, "count": value[0], "duration_sum_ms": value[1],
                     "duration_buckets": list(value[2])} for (name, outcome), value in sorted(self._values.items())]
        return {"scope": "process", "bucket_upper_bounds_ms": list(_BOUNDS), "measurements": rows}

    def refusal(self, code):
        for prefix, name in (("AUDIT", "audit"), ("WITNESS", "witness"), ("DOCUMENT", "parser"),
                             ("SNAPSHOT", "snapshot"), ("CLOUD_SNAPSHOT", "snapshot"), ("SMTP", "connector"),
                             ("CONNECTOR", "connector"), ("RATE", "rate_limit"), ("ENTERPRISE_RATE", "rate_limit"),
                             ("SCAN_CAPACITY", "admission"),
                             ("JOB_ADMISSION", "admission")):
            if code.startswith(prefix):
                self.record(name, "refused")
                break
