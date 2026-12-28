"""Smaller limits of the additional detection: deep source, ordinary words, parser containers, audit reasons and downgrade."""
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace

from alembic import command
import pytest
from sqlalchemy import select

from app import document_supervisor, enterprise_inspect, source_fingerprints
from app.document_supervisor import DocumentSupervisor, container_args
from app.errors import Indeterminate
from app.gateway_models import AuditEvent

from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_gateway import submit
from .test_profiles import add
from .test_source_fingerprints import ORIGINAL, RENAMED, index

IMAGE = "example.invalid/rootsentinel-parser@sha256:" + "a" * 64


def test_source_that_is_nested_too_deeply_is_held(enterprise_client):  # noqa: F811
    for data in (b"x=" + b"-" * 60_000 + b"1", b"x=" + b"(" * 60_000):
        with pytest.raises(Indeterminate, match="SOURCE_INSPECTION_(EXHAUSTED|MALFORMED)"):
            source_fingerprints.fingerprint(data)
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    response = submit(enterprise_client, b"x=" + b"-" * 60_000 + b"1", filename="deep.py")
    assert response.is_success and response.json()["state"] == "ERROR"


ORDINARY = (b"We came\nfrom there import duty applies to goods.\n", b"class notes: bring a pen\nand paper\n", b"class Monday (room 4)\n",
            b"def initely (a word that is split)\nnothing more\n", b"from here import tax is due\r\nwith thanks\r\n")
SOURCE = (ORIGINAL, RENAMED, ORIGINAL.replace(b"\n", b"\r\n"), b"def f(x): return x\n", b"class A:\n    pass\n", b"async def go(x):\n    await x\n",
          b"from os import path\nimport sys\n", b"from os import path\nprint = 1\n", b"def many(\n    one,\n    two,\n):\n    return one\n",
          b"import os\nclass Later(Base):\n    value = 1\n", b"def broken(:\n    x = 1\n")


def test_one_line_that_resembles_source_is_not_enough(enterprise_client):  # noqa: F811
    assert not any(source_fingerprints.looks_like_python(data) for data in ORDINARY)
    assert all(source_fingerprints.looks_like_python(data) for data in SOURCE)
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    for data in ORDINARY:
        assert submit(enterprise_client, data).json()["state"] == "ALLOWED"
        assert submit(enterprise_client, data, filename="note.py").json()["state"] == "ERROR"


def test_a_single_renamed_function_is_still_compared(system, enterprise_client):  # noqa: F811
    item = add(system, "Program", ORIGINAL)
    assert index(enterprise_client, item, ORIGINAL).json()["added"]
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    assert submit(enterprise_client, RENAMED).json()["reason"] == "SOURCE_FINGERPRINT_MATCH"


def test_the_search_for_source_takes_one_pass():
    for data in (b"if " + b":#" * 200_000, b"def " * 100_000, b" " * 400_000, b"x." * 200_000, b"\n ".join([b"a:"] * 100_000)):
        source_fingerprints.looks_like_python(b"class A:\n" + data)


def test_many_brackets_do_not_slow_the_search_for_source():
    data = b"class A:\n" + (b")" * 480 + b" word\n") * 2100
    started = time.perf_counter()
    assert not source_fingerprints.looks_like_python(data)
    assert time.perf_counter() - started < 0.5
    assert source_fingerprints.looks_like_python(b"def f(a, b=(1, 2)): return a\n" + b")" * 480)


def test_a_parser_image_name_cannot_start_like_an_option():
    for name in ("--privileged@sha256:" + "a" * 64, "-v@sha256:" + "a" * 64, "/a@sha256:" + "a" * 64):
        with pytest.raises(ValueError):
            container_args(name, "rs-doc-" + "1" * 32, "pdf")
    assert container_args(IMAGE, "rs-doc-" + "1" * 32, "pdf")


def test_containers_that_were_left_behind_are_removed_at_start(monkeypatch, tmp_path):
    names = {state: "rs-doc-" + digit * 32 for state, digit in (("old", "1"), ("live", "2"), ("odd", "3"))}
    calls = []

    def run(arguments, **_):
        calls.append(arguments[3:])
        listed = f"{names['old']} 1000\n{names['live']} 1200\nother-name 1000\n{names['odd']} words\n--all 1000\n"
        return subprocess.CompletedProcess(arguments, 0, stdout=listed.encode())

    monkeypatch.setattr(document_supervisor, "sys", SimpleNamespace(platform="linux"))
    monkeypatch.setattr(document_supervisor.subprocess, "run", run)
    monkeypatch.setattr(document_supervisor, "time", lambda: 1100)
    supervisor = DocumentSupervisor(Path(tmp_path / "docker"), IMAGE)
    assert calls[0][0] == "ps" and f"label={document_supervisor.LABEL}" in calls[0]
    assert calls[1:] == [("rm", "--force", names["old"])]
    supervisor.within(1.0)
    assert len(calls) == 2
    created = container_args(IMAGE, names["old"], "pdf")
    assert created[created.index("--label") + 1] == f"{document_supervisor.LABEL}={1100 + document_supervisor.LIFETIME_SECONDS}"

    def broken(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("docker", 3)

    monkeypatch.setattr(document_supervisor.subprocess, "run", broken)
    assert DocumentSupervisor(Path(tmp_path / "docker"), IMAGE)


def test_the_audit_event_of_a_held_document_names_the_reason(system, enterprise_client, monkeypatch):  # noqa: F811
    def refuse(*_args):
        raise Indeterminate("DOCUMENT_MALFORMED")

    assert policy(enterprise_client).status_code == 201
    monkeypatch.setattr(enterprise_inspect, "_document_mode", refuse)
    item = submit(enterprise_client, b"Synthetic words").json()
    assert (item["state"], item["reason"]) == ("ERROR", "DOCUMENT_MALFORMED")
    with system[1].transaction() as s:
        events = [str(event.canonical) for event in s.scalars(select(AuditEvent)) if "TRANSFER_ERROR" in str(event.canonical)]
    assert len(events) == 1 and '"DOCUMENT_MALFORMED"' in events[0]


@pytest.mark.parametrize("rule_set", ["rs-policy-v7", "rs-policy-v8"])
def test_the_database_cannot_go_back_while_a_newer_rule_set_is_recorded(system, enterprise_client, rule_set):  # noqa: F811
    assert policy(enterprise_client, rule_set).status_code == 201
    with pytest.raises(RuntimeError, match="0010"):
        command.downgrade(system[3], "0009")
