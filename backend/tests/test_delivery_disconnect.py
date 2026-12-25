"""Delivery records with a real server. The choice of the CDC implementation must not change them."""
from dataclasses import replace
from importlib.util import find_spec
from random import Random
import socket
import struct
import sys
from threading import Thread
from time import monotonic, sleep
from uuid import uuid4

import httpx
import pytest
import uvicorn

from app.api import create_app


@pytest.mark.parametrize("backend", ["python", pytest.param("native", marks=pytest.mark.skipif(
    find_spec("_rootsentinel_cdc") is None, reason="The native extension is not built"))])
def test_a_client_that_leaves_during_delivery_leaves_the_same_record(system, credentials, backend):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    settings = replace(system[0], origin=f"http://127.0.0.1:{port}", max_upload_bytes=2 * 1024 * 1024)
    server = uvicorn.Server(uvicorn.Config(create_app(settings, cdc_backend=backend), log_level="error"))
    thread = Thread(target=server.run, kwargs={"sockets": [listener]})
    thread.start()
    try:
        started = monotonic()
        while not server.started and monotonic() - started < 30:
            sleep(0.05)
        with httpx.Client(base_url=settings.origin, headers={"origin": settings.origin}, timeout=60, trust_env=False) as client:
            login = client.post("/api/v1/auth/login", json={"username": "admin", "password": credentials[0]})
            client.headers["x-csrf-token"] = login.json()["csrf_token"]
            data = Random(3).randbytes(2 * 1024 * 1024)

            def submitted():
                return client.post("/api/v1/transfers?filename=a.bin", content=data, headers={
                    "content-type": "application/octet-stream", "idempotency-key": str(uuid4())}).json()["id"]

            def state(identifier):
                for _ in range(100):
                    found = client.get(f"/api/v1/transfers/{identifier}").json()["state"]
                    if found != "RELEASE_STARTED":
                        return found
                    sleep(0.05)
                return found

            whole = submitted()
            assert client.post(f"/api/v1/transfers/{whole}/release").content == data
            assert state(whole) == "STREAM_FINISHED"

            left = submitted()
            with socket.socket() as raw:
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
                raw.connect(("127.0.0.1", port))
                cookies = "; ".join(f"{name}={value}" for name, value in client.cookies.items())
                raw.sendall((f"POST /api/v1/transfers/{left}/release HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                             f"Origin: {settings.origin}\r\nCookie: {cookies}\r\n"
                             f"X-CSRF-Token: {client.headers['x-csrf-token']}\r\nContent-Length: 0\r\n\r\n").encode())
                assert raw.recv(1024).startswith(b"HTTP/1.1 200")
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0))
            assert state(left) == "STREAM_FINISHED"
            assert client.post(f"/api/v1/transfers/{left}/release").status_code == 409
    finally:
        server.should_exit = True
        thread.join(30)
