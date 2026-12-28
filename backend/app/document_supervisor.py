"""Linux OCI parser supervisor, separate from the gateway and disabled there pending qualification."""

from copy import copy
from pathlib import Path
import re
import subprocess
import sys
from threading import Event, Thread
from time import monotonic, time
from uuid import uuid4

from .document_worker import MAX_INPUT, MAX_TEXT
from .errors import Indeterminate


IMAGE = re.compile(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}")
NAME = re.compile(r"rs-doc-[0-9a-f]{32}")
MODES = ("pdf", "docx", "ocr-png")
WALL_SECONDS = 6  # the container
TOTAL_SECONDS = 8.0  # create, run and remove
REMOVE_SECONDS = 1.0  # kept back from the run for the removal
CONTROL_SECONDS = 3
LABEL = "rootsentinel.document.expires"
LIFETIME_SECONDS = 60  # far above TOTAL_SECONDS, so another supervisor of this host never loses a container in use
SCRATCH = "/run/rootsentinel-scratch"
_WORKER_ERRORS = frozenset({b"DOCUMENT_MALFORMED", b"DOCUMENT_UNSUPPORTED", b"DOCUMENT_ENCRYPTED",
                            b"DOCUMENT_EXHAUSTED", b"DOCUMENT_UNAVAILABLE", b"DOCUMENT_INCOMPLETE"})


def container_args(image: str, name: str, kind: str) -> tuple[str, ...]:
    if not IMAGE.fullmatch(image) or not NAME.fullmatch(name) or kind not in MODES:
        raise ValueError("Parser image must be pinned and parser mode must be allowlisted")
    return ("create", "--name", name, "--label", f"{LABEL}={int(time()) + LIFETIME_SECONDS}", "--pull", "never", "--interactive", "--network", "none", "--ipc", "none",
            "--read-only", "--tmpfs", f"{SCRATCH}:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid=65532,gid=65532",
            "--user", "65532:65532", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--memory", "256m", "--memory-swap", "256m", "--cpus", "0.5",
            "--pids-limit", "16", "--ulimit", "fsize=8388608:8388608", "--log-driver", "none", "--init",
            "--env", f"TMPDIR={SCRATCH}", "--env", "OMP_THREAD_LIMIT=1", "--entrypoint", "/usr/local/bin/python",
            image, "-B", "-m", "app.document_worker", kind)


def _read(pipe, output: bytearray, maximum: int, overflow: Event):
    with pipe:
        while len(output) <= maximum:
            part = pipe.read(min(8192, maximum + 1 - len(output)))
            if not part:
                return True
            output.extend(part)
            if len(output) > maximum:
                overflow.set()
                return False


def _write(pipe, data: bytes):
    try:
        with pipe:
            if pipe.write(data) != len(data):
                return False
    except (OSError, ValueError):
        return False
    return True


class DocumentSupervisor:
    """Run in a separate trusted Linux supervisor with an approved local Docker daemon and image."""

    seconds = TOTAL_SECONDS

    def __init__(self, docker: Path, image: str):
        if sys.platform != "linux" or not docker.is_absolute() or not IMAGE.fullmatch(image):
            raise Indeterminate("DOCUMENT_UNAVAILABLE")
        self.command = (str(docker), "--host", "unix:///var/run/docker.sock")
        self.image = image
        self._remove_expired()

    def _remove_expired(self):
        """Remove containers that a failed removal or a stopped supervisor left behind. A failure here changes nothing:
        the next start tries again, and an extraction still needs its own container."""
        try:
            listed = subprocess.run((*self.command, "ps", "--all", "--filter", f"label={LABEL}", "--format",
                                     f'{{{{.Names}}}} {{{{.Label "{LABEL}"}}}}'), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=CONTROL_SECONDS, check=False).stdout
            for line in listed.decode("ascii", "replace").splitlines()[:16]:
                name, _, expires = line.strip().partition(" ")
                if NAME.fullmatch(name) and re.fullmatch(r"[0-9]{1,12}", expires) and int(expires) < time():
                    self._control(("rm", "--force", name))
        except (OSError, subprocess.TimeoutExpired):
            return

    def within(self, seconds):
        """This supervisor with less time for one extraction."""
        limited = copy(self)
        limited.seconds = min(self.seconds, seconds)
        return limited

    def _control(self, args):
        return subprocess.run((*self.command, *args), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=CONTROL_SECONDS, check=False).returncode

    def extract(self, kind: str, data: bytes) -> bytes:
        if kind not in MODES:
            raise Indeterminate("DOCUMENT_UNSUPPORTED")
        if type(data) is not bytes or len(data) > MAX_INPUT:
            raise Indeterminate("DOCUMENT_EXHAUSTED")
        limit = monotonic() + self.seconds - REMOVE_SECONDS
        name = "rs-doc-" + uuid4().hex
        process = None
        threads = []
        created = False
        ready, overflow = Event(), Event()
        output, errors = bytearray(), bytearray()
        complete = {}
        pending = None
        try:
            if self._control(container_args(self.image, name, kind)) != 0:
                raise Indeterminate("DOCUMENT_UNAVAILABLE")
            created = True
            process = subprocess.Popen((*self.command, "start", "--attach", "--interactive", name),
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            def run_pipe(key, operation, *args):
                try:
                    complete[key] = operation(*args)
                except (OSError, ValueError):
                    complete[key] = False
                finally:
                    if key == "output":
                        ready.set()

            threads = [Thread(target=run_pipe, args=("output", _read, process.stdout, output, MAX_TEXT, overflow), daemon=True),
                       Thread(target=run_pipe, args=("error", _read, process.stderr, errors, 256, overflow), daemon=True),
                       Thread(target=run_pipe, args=("input", _write, process.stdin, data), daemon=True)]
            for thread in threads:
                thread.start()
            deadline = min(monotonic() + WALL_SECONDS, limit)
            if not ready.wait(max(0, deadline - monotonic())) or overflow.is_set():
                raise Indeterminate("DOCUMENT_EXHAUSTED")
            code = process.wait(timeout=max(0, deadline - monotonic()))
            threads[1].join(timeout=max(0, deadline - monotonic()))
            if threads[1].is_alive() or overflow.is_set():
                raise Indeterminate("DOCUMENT_EXHAUSTED")
            if code:
                reported = bytes(errors).strip()
                raise Indeterminate(reported.decode("ascii") if reported in _WORKER_ERRORS else "DOCUMENT_INCOMPLETE")
            threads[2].join(timeout=max(0, deadline - monotonic()))
            if not all(complete.get(key) for key in ("input", "output", "error")):
                raise Indeterminate("DOCUMENT_INCOMPLETE")
            if not output.decode("utf-8").strip():
                raise Indeterminate("DOCUMENT_INCOMPLETE")
        except subprocess.TimeoutExpired:
            pending = Indeterminate("DOCUMENT_EXHAUSTED")
        except (OSError, UnicodeError):
            pending = Indeterminate("DOCUMENT_UNAVAILABLE")
        except Indeterminate as error:
            pending = error
        finally:
            # Kill the container, not just the local attach process. A daemon/create timeout may leave a named container.
            try:
                removed = self._control(("rm", "--force", name)) == 0
            except (OSError, subprocess.TimeoutExpired):
                removed = False
            if process is not None:
                try:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=CONTROL_SECONDS)
                except (OSError, subprocess.TimeoutExpired):
                    pending = Indeterminate("DOCUMENT_UNAVAILABLE")
            for thread in threads:
                if thread.ident is not None:
                    thread.join(timeout=CONTROL_SECONDS)
                    if thread.is_alive():
                        pending = Indeterminate("DOCUMENT_UNAVAILABLE")
            if not removed and (created or pending is None or pending.code == "DOCUMENT_EXHAUSTED"):
                pending = Indeterminate("DOCUMENT_UNAVAILABLE")
        if pending is not None:
            raise pending from None
        return bytes(output)
