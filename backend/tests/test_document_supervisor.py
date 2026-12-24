from io import BytesIO
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
from uuid import uuid4

import pytest

from app import document_supervisor
from app.document_supervisor import DocumentSupervisor, _read, container_args
from app.errors import Indeterminate


def test_parser_command_is_pinned_and_has_independent_resource_controls():
    image = "example.invalid/rootsentinel-parser@sha256:" + "a" * 64
    args = container_args(image, "rs-doc-" + "1" * 32, "pdf")
    for argument, value in (("--network", "none"), ("--ipc", "none"), ("--cap-drop", "ALL"),
                            ("--pids-limit", "16"), ("--memory", "256m"), ("--memory-swap", "256m")):
        assert args[args.index(argument) + 1] == value
    assert "--read-only" in args and "--volume" not in args and "--privileged" not in args
    with pytest.raises(ValueError):
        container_args("example.invalid/rootsentinel-parser:latest", "rs-doc-" + "1" * 32, "pdf")
    with pytest.raises(ValueError):
        container_args(image, "rs-doc-" + "1" * 32, "--privileged")


def test_output_reader_stops_after_the_first_excess_byte():
    output, overflow = bytearray(), Event()
    assert not _read(BytesIO(b"B" * 1024), output, 16, overflow)
    assert overflow.is_set() and len(output) == 17


def test_timeout_removes_named_container_and_terminates_attach(monkeypatch):
    class Attach:
        stdin, stdout, stderr = BytesIO(), BytesIO(b"unreleased"), BytesIO()
        killed = False

        def wait(self, timeout):
            if not self.killed:
                raise subprocess.TimeoutExpired("synthetic attach", timeout)
            return -9

        def poll(self):
            return -9 if self.killed else None

        def kill(self):
            self.killed = True

    child = Attach()
    commands = []
    monkeypatch.setattr(document_supervisor.subprocess, "Popen", lambda *_a, **_kw: child)
    supervisor = object.__new__(DocumentSupervisor)
    supervisor.command = ("synthetic-docker",)
    supervisor.image = "example.invalid/rootsentinel-parser@sha256:" + "a" * 64
    monkeypatch.setattr(supervisor, "_control", lambda args: commands.append(args) or 0)
    with pytest.raises(Indeterminate, match="DOCUMENT_EXHAUSTED"):
        supervisor.extract("pdf", b"Synthetic fixture")
    assert commands[1] == ("rm", "--force", commands[0][commands[0].index("--name") + 1])
    assert child.killed


def test_live_linux_parser_container_enforces_isolation():
    image = os.environ.get("ROOTSENTINEL_LIVE_DOCUMENT_IMAGE")
    if sys.platform != "linux" or not image:
        pytest.skip("Opt-in Linux parser isolation qualification requires an approved pinned image")
    supervisor = DocumentSupervisor(Path(os.environ.get("ROOTSENTINEL_LIVE_DOCKER", "/usr/bin/docker")), image)
    name = "rs-doc-" + uuid4().hex
    probe = """
import os
from pathlib import Path
assert os.getuid() == 65532
assert set(os.listdir('/sys/class/net')) == {'lo'}
status = Path('/proc/self/status').read_text()
assert int(next(line.split()[1] for line in status.splitlines() if line.startswith('CapEff:')), 16) == 0
assert next(line.split()[1] for line in status.splitlines() if line.startswith('NoNewPrivs:')) == '1'
assert int(Path('/sys/fs/cgroup/memory.max').read_text()) <= 256 * 1024 * 1024
assert int(Path('/sys/fs/cgroup/pids.max').read_text()) <= 16
quota, period = map(int, Path('/sys/fs/cgroup/cpu.max').read_text().split())
assert quota * 2 <= period
assert os.statvfs('/').f_flag & os.ST_RDONLY
scratch = Path(os.environ['TMPDIR'])
assert scratch.stat().st_mode & 0o777 == 0o700
(scratch / 'synthetic-probe').write_text('synthetic')
"""
    create = container_args(image, name, "pdf")[:-4] + ("-I", "-B", "-c", probe)
    try:
        assert supervisor._control(create) == 0
        assert supervisor._control(("start", "--attach", name)) == 0
    finally:
        assert supervisor._control(("rm", "--force", name)) == 0
