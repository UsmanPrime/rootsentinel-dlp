"""Opt-in qualification of the parser image through the real supervisor, a TLS gateway and the tenant inspection.

Needs Linux, a Docker client with the local daemon and ROOTSENTINEL_LIVE_DOCUMENT_IMAGE naming the image by digest.
"""
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
import os
from pathlib import Path
from random import Random
import socket
import ssl
import struct
import subprocess
import sys
from threading import Thread
from time import monotonic, sleep
from uuid import uuid4
import zlib

import pytest

from app.document_supervisor import TOTAL_SECONDS, DocumentSupervisor, container_args
from app.document_transport import CLIENT_SECONDS, RemoteDocumentExtractor, create_document_app
from app.enterprise_jobs import Organization, TenantAsset
from app.errors import Indeterminate
from app.tenant_inspection import inspect_tenant

from .test_document_files import read

IMAGE = os.environ.get("ROOTSENTINEL_LIVE_DOCUMENT_IMAGE")
DOCKER = Path(os.environ.get("ROOTSENTINEL_LIVE_DOCKER", "/usr/bin/docker"))
TOKEN = "T" * 43
pytestmark = pytest.mark.skipif(sys.platform != "linux" or not IMAGE, reason="Opt-in Linux parser qualification")


def docker(*args):
    return subprocess.run([str(DOCKER), *args], capture_output=True, text=True, timeout=30, check=False)


@pytest.fixture(autouse=True)
def nothing_left_behind():
    yield
    assert docker("ps", "--all", "--quiet", "--filter", "name=rs-doc-").stdout == ""


@pytest.fixture(scope="module")
def gateway(tmp_path_factory):
    """The supervisor service over TLS, as the gateway calls it."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    from cryptography.x509.oid import NameOID
    import uvicorn

    key, now = Ed25519PrivateKey.generate(), datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic loopback test")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                   .not_valid_after(now + timedelta(hours=1))
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False).sign(key, None))
    folder = tmp_path_factory.mktemp("tls")
    (folder / "cert.pem").write_bytes(certificate.public_bytes(Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        server = uvicorn.Server(uvicorn.Config(create_document_app(DocumentSupervisor(DOCKER, IMAGE), TOKEN), lifespan="off",
                                               ssl_certfile=str(folder / "cert.pem"), ssl_keyfile=str(folder / "key.pem"),
                                               access_log=False, log_config=None))
        thread = Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        try:
            limit = monotonic() + 10
            while not server.started and monotonic() < limit:
                sleep(0.02)
            assert server.started
            tls = ssl.create_default_context(cafile=str(folder / "cert.pem"))
            yield RemoteDocumentExtractor(f"https://127.0.0.1:{listener.getsockname()[1]}", IMAGE, TOKEN, tls=tls)
        finally:
            server.should_exit = True
            thread.join(10)


@pytest.fixture
def decide(system, gateway):
    db, tenant = system[1], str(uuid4())

    def protect(raw):
        with db.transaction() as s:
            s.add(TenantAsset(tenant_id=tenant, id=str(uuid4()), label="Synthetic", size=len(raw), sha256=sha256(raw).hexdigest(),
                              merkle_root="0" * 64))

    def run(kind, data, extractor=gateway):
        with db.transaction() as s:
            return inspect_tenant(s, tenant, data, document_extractor=extractor, format_hint=kind).decision

    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))
    protect(b"Unrelated protected synthetic content")
    run.protect = protect
    return run


REAL = {"docx": "docx-js.docx", "pdf": "edge.pdf", "png": "scanned.png"}


@pytest.mark.parametrize("kind", REAL)
def test_a_real_file_is_read_in_the_container_and_a_protected_text_is_blocked(decide, gateway, kind):
    data, started = read(REAL[kind]), monotonic()
    text = gateway.extract("ocr-png" if kind == "png" else kind, data).split(b"\0")[0]
    assert monotonic() - started < CLIENT_SECONDS
    assert (b"Synthetic scanned notice" if kind == "png" else b"Synthetic quarterly report") in text
    assert decide(kind, data) == "ALLOW"
    decide.protect(text)
    assert decide(kind, data) == "BLOCK"


def noise(side=2000):
    """A valid picture without any words. It is as large as a picture may be."""
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    rows = b"".join(b"\0" + Random(row % 97).randbytes(side // 8) for row in range(side))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 1, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


BAD = {"cut docx": ("docx", lambda: read("docx-js.docx")[:-400]), "no docx": ("docx", lambda: b"PK\x03\x04" + b"x" * 400),
       "cut pdf": ("pdf", lambda: read("edge.pdf")[:20000]), "no pdf": ("pdf", lambda: b"%PDF-1.7\n" + b"x" * 400),
       "cut png": ("png", lambda: read("scanned.png")[:900]), "empty picture": ("png", lambda: noise(64))}


@pytest.mark.parametrize("name", BAD)
def test_a_damaged_file_is_held(decide, name):
    kind, data = BAD[name]
    assert decide(kind, data()) == "INDETERMINATE"


def test_a_worker_that_never_ends_is_killed_at_the_deadline_and_the_file_is_held(decide, monkeypatch):
    def endless(image, name, kind):
        return (*container_args(image, name, kind)[:-4], "-I", "-B", "-c", "while True: pass")

    monkeypatch.setattr("app.document_supervisor.container_args", endless)
    supervisor, started = DocumentSupervisor(DOCKER, IMAGE), monotonic()
    with pytest.raises(Indeterminate, match="DOCUMENT_EXHAUSTED"):
        supervisor.extract("docx", read("docx-js.docx"))
    assert 4 < monotonic() - started < TOTAL_SECONDS + 1
    assert decide("docx", read("docx-js.docx"), supervisor) == "INDETERMINATE"


def test_a_picture_that_needs_too_much_is_held(decide):
    """Whether time or memory ends first depends on the machine."""
    started = monotonic()
    assert decide("png", noise()) == "INDETERMINATE"
    assert monotonic() - started < CLIENT_SECONDS + 1


def test_every_service_failure_holds_the_file(decide, gateway):
    data = read("docx-js.docx")
    missing = IMAGE[:-64] + "0" * 64
    for supervisor in (DocumentSupervisor(DOCKER, missing), DocumentSupervisor(Path("/nonexistent/docker"), IMAGE),
                       DocumentSupervisor(DOCKER, IMAGE).within(1.0)):
        assert decide("docx", data, supervisor) == "INDETERMINATE"
    for origin, image, token, tls in ((gateway.origin, IMAGE, "U" * 43, gateway.tls), (gateway.origin, missing, TOKEN, gateway.tls),
                                      (gateway.origin, IMAGE, TOKEN, True), ("https://127.0.0.1:9", IMAGE, TOKEN, gateway.tls)):
        assert decide("docx", data, RemoteDocumentExtractor(origin, image, token, tls=tls)) == "INDETERMINATE"
    assert decide("docx", data) == "ALLOW"  # the service is still working


PROBES = {
    "network": ("import socket\ntry: socket.create_connection(('1.1.1.1', 53), 2)\nexcept OSError: print('refused')", 0, "refused"),
    "names": ("import socket\ntry: socket.getaddrinfo('example.test', 80)\nexcept OSError: print('refused')", 0, "refused"),
    "files": ("import errno, os\nseen = []\nfor path in ('/x', '/tmp/x', '/opt/rootsentinel/backend/app/x', '/dev/shm/x'):\n"
              "    try: open(path, 'w').close(); seen.append(path)\n    except OSError: pass\nprint(seen)", 0, "[]"),
    "scratch": ("import os\ntry:\n    with open(os.environ['TMPDIR'] + '/x', 'wb') as f:\n        for _ in range(64): f.write(bytes(1 << 20))\n"
                "except OSError as error: print(error.errno in (27, 28))", 0, "True"),
    "scratch programs": ("import os, subprocess\np = os.environ['TMPDIR'] + '/x'\nopen(p, 'w').write('#!/bin/sh\\necho ran')\nos.chmod(p, 0o700)\n"
                         "try: subprocess.run([p])\nexcept PermissionError: print('refused')", 0, "refused"),
    "memory": ("x = []\nwhile True: x.append(bytearray(b'1') * (8 << 20))", 137, ""),
    "processes": ("import os, time\nn = 0\ntry:\n    while n < 100:\n        if os.fork() == 0: time.sleep(5); os._exit(0)\n        n += 1\n"
                  "except OSError: pass\nprint(n < 16)", 0, "True"),
    "cpu": ("import time\nwall, cpu = time.monotonic(), time.process_time()\nwhile time.monotonic() - wall < 2: pass\n"
            "print(time.process_time() - cpu < 1.3)", 0, "True"),
}


@pytest.mark.parametrize("name", PROBES)
def test_the_container_limits_hold_against_code_running_inside(name):
    """The same container options as a real extraction, with a hostile program in place of the worker."""
    code, status, printed = PROBES[name]
    container = "rs-doc-" + uuid4().hex
    try:
        assert docker(*container_args(IMAGE, container, "pdf")[:-4], "-I", "-B", "-c", code).returncode == 0
        done = docker("start", "--attach", container)
        assert (done.returncode, done.stdout.strip()) == (status, printed), done.stderr
    finally:
        docker("rm", "--force", container)
