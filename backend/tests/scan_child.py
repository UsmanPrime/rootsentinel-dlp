"""Child processes for test_scan_process: one real scan, and children that misbehave."""
import sys

from app.db import now
from app.scan_process import main

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "real":
        raise SystemExit(main(sqlite_test_clock=now))
    if mode == "deaf":  # never reads its input, so the content does not fit in the pipe
        while True:
            pass
    sys.stdin.buffer.read()
    if mode == "hang":
        while True:
            pass
    allow = b'{"result":{"decision":"ALLOW"},"metrics":[]}'
    sys.stdout.buffer.write({"answer-then-hang": allow, "crash": allow, "partial": allow[:-9], "silent": b"",
                             "extra": b'{"result":{"decision":"ALLOW","commit":true},"metrics":[]}'}[mode])
    sys.stdout.buffer.flush()
    while mode == "answer-then-hang":
        pass
    raise SystemExit(1 if mode == "crash" else 0)
