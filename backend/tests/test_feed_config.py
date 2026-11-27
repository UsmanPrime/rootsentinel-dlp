"""The live feed's configuration: uvicorn WebSocket options from one place, the CSP connect-src, the scope types."""
import ast
from dataclasses import replace
from pathlib import Path
import re
import shlex

import pytest
from uvicorn.main import main as uvicorn_cli

import app.api as api
import app.feed as feed

REPOSITORY = Path(__file__).resolve().parents[2]
SERVERS = ("browser_server.py", "concurrency_server.py", "agent_server.py")


def entrypoint_ws_options():
    text = (REPOSITORY / "docker" / "entrypoint.sh").read_text(encoding="utf-8").replace("\r\n", "\n").replace("\\\n", " ")
    flags = re.findall(r'^WS_FLAGS="([^"]*)"$', text, re.MULTILINE)
    assert len(flags) == 1
    starts = re.findall(r"python -m uvicorn[^\n]*", text)
    assert len(starts) == 2 and all(start.rstrip().endswith("$WS_FLAGS") for start in starts)
    context = uvicorn_cli.make_context("uvicorn", ["app.api:create_app", *shlex.split(flags[0])])
    return {"ws": context.params["ws"], "ws_max_size": context.params["ws_max_size"],
            "ws_ping_interval": context.params["ws_ping_interval"], "ws_ping_timeout": context.params["ws_ping_timeout"],
            "ws_per_message_deflate": context.params["ws_per_message_deflate"]}


def test_the_container_starts_uvicorn_with_the_feed_options():
    assert entrypoint_ws_options() == feed.UVICORN_WS


@pytest.mark.parametrize("server", SERVERS)
def test_every_test_server_passes_the_same_options(server):
    tree = ast.parse((Path(__file__).parent / server).read_text(encoding="utf-8"))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "run"
             and getattr(node.func.value, "id", "") == "uvicorn"]
    assert len(calls) == 1
    assert any(keyword.arg is None and getattr(keyword.value, "id", "") == "UVICORN_WS" for keyword in calls[0].keywords)
    assert not any(keyword.arg and keyword.arg.startswith("ws") for keyword in calls[0].keywords)


def test_the_options_are_the_documented_limits():
    assert feed.UVICORN_WS == {"ws": "wsproto", "ws_max_size": 1024, "ws_ping_interval": 25.0, "ws_ping_timeout": 20.0,
                               "ws_per_message_deflate": False}
    assert feed.INBOUND_MAX_BYTES < feed.UVICORN_WS["ws_max_size"]


# ---------------------------------------------------------------------------------------------------- CSP
@pytest.mark.parametrize("origin,expected", [
    ("http://127.0.0.1:5173", "ws://127.0.0.1:5173"),
    ("http://localhost:8000", "ws://localhost:8000"),
    ("https://rootsentinel.example", "wss://rootsentinel.example"),
    ("https://rootsentinel.example:8443", "wss://rootsentinel.example:8443"),
])
def test_the_websocket_origin_is_derived_exactly(origin, expected):
    assert api.websocket_origin(origin) == expected


def test_the_csp_header_names_the_exact_websocket_origin_and_nothing_wider(client):
    csp = client.get("/health").headers["content-security-policy"]
    connect = [d.strip() for d in csp.split(";") if d.strip().startswith("connect-src")]
    assert connect == ["connect-src 'self' ws://127.0.0.1:5173"]
    assert "wss:" not in csp.replace("wss://", "") and " ws: " not in csp and "unsafe-inline" not in csp
    assert csp == api.CSP.replace("connect-src 'self';", "connect-src 'self' ws://127.0.0.1:5173;")


def test_the_hosted_csp_uses_wss(system):
    hosted = replace(system[0], origin="https://rs-feed.example", secure_cookies=True)
    assert "connect-src 'self' wss://rs-feed.example;" in api.csp_for(hosted)


# ---------------------------------------------------------------------------------------------------- scope types
def test_other_scope_types_are_not_served(system):
    import asyncio
    guard = api.RequestGuard(lambda *a: (_ for _ in ()).throw(AssertionError("must not be reached")), system[0])
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {}
    asyncio.run(guard({"type": "webtransport", "path": "/api/v1/feed", "headers": []}, receive, send))
    assert sent == []


def test_lifespan_scopes_pass_through(system):
    import asyncio
    reached = []

    async def app(scope, receive, send):
        reached.append(scope["type"])
    asyncio.run(api.RequestGuard(app, system[0])({"type": "lifespan"}, None, None))
    assert reached == ["lifespan"]
