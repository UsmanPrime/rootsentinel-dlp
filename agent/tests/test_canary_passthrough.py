"""A canary BLOCK from the real gateway passes through the agent unchanged: the agent decides nothing.

Own module-scoped backend, because the rule set is gateway-wide state and the other agent tests rely on rs-policy-v1.
The agent only forwards bytes and acts on the gateway's states: a BLOCKED transfer is quarantined, never delivered.
"""
import json
import re

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")
pytest.importorskip("alembic")

import source_corpus  # noqa: E402
from backend_fixture import RealBackend  # noqa: E402
from support import listing, put  # noqa: E402
from test_gateway_integration import Employee  # noqa: E402

BENIGN = source_corpus.corpus()["benign/utils/string_helpers.py"]
TOKEN_FORMAT = re.compile(rb"RSC1-[A-Z2-7]{26}")


@pytest.fixture(scope="module")
def backend(tmp_path_factory):
    server = RealBackend(tmp_path_factory.mktemp("gateway-canary")).start()
    admin = server.client(server.admin)
    active = admin.get_json("/api/v1/policies/active")
    admin.post_json("/api/v1/policies", {"threshold": active["threshold"], "block_enabled": True, "expected_version": active["id"],
                                         "rule_set": "rs-policy-v3"}, expected=201)
    server.canary = admin.post_json("/api/v1/canaries", {"label": "agent-decoy"}, expected=201)
    yield server
    server.stop()


@pytest.fixture
def emp(backend, tmp_path):
    return Employee(backend, tmp_path)


def test_a_file_with_a_registered_token_is_quarantined_and_never_delivered(emp, backend):
    decoy = backend.canary["decoy"].encode("ascii")
    token = backend.canary["token"].encode("ascii")
    put(emp.dirs, "quarterly-notes.txt", decoy)
    assert emp.run() == 0
    assert listing(emp.dirs["outbound"]) == [] and listing(emp.dirs["staging"]) == []
    names = listing(emp.dirs["quarantine"])
    report_name = next(n for n in names if n.endswith(".report.json"))
    report = json.loads((emp.dirs["quarantine"] / report_name).read_text())
    assert report["decision_outcome"] == "BLOCK" and report["decision_reason"] == "CANARY_TOKEN_MATCHED"
    assert [t["state"] for t in emp.transfers()] == ["BLOCKED"]
    # The report and the agent's journal name no token; only the held copy of the user's own file has the bytes.
    assert token not in (emp.dirs["quarantine"] / report_name).read_bytes()
    for path in emp.dirs["state"].rglob("*"):
        assert path.is_dir() or token not in path.read_bytes()
    # The gateway recorded a HIGH incident and the chain verifies.
    analyst = backend.client(backend.analyst)
    incidents = analyst.get_json("/api/v1/incidents?severity=HIGH&status=OPEN&limit=100")["items"]
    assert report["incident_id"] in {i["id"] for i in incidents}
    assert analyst.post_json("/api/v1/audit/verify")["valid"] is True


def test_an_ordinary_file_is_still_delivered_and_a_lookalike_token_is_not_a_canary(emp):
    lookalike = BENIGN + b"\nreference RSC1-AAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    assert TOKEN_FORMAT.search(lookalike)
    put(emp.dirs, "helpers.py", lookalike)
    assert emp.run() == 0
    assert listing(emp.dirs["outbound"]) == ["helpers.py"]
    assert (emp.dirs["outbound"] / "helpers.py").read_bytes() == lookalike
    assert [t["state"] for t in emp.transfers()] == ["STREAM_FINISHED"]
