import ast
from pathlib import Path
from runpy import run_path

from defusedxml.common import EntitiesForbidden
import pytest

ROOT = Path(__file__).resolve().parents[2]
CHECK = run_path(str(ROOT / "scripts" / "required_tests.py"))
NATIVE = "test_native_backend_is_used_by_gateway_scanning"
OPTIONAL = "optional-dependencies"


def report(path, *cases):
    body = "".join(f'<testcase classname="tests.{module}" name="{name}">{inner}</testcase>' for module, name, inner in cases)
    path.write_text(f"<testsuites><testsuite>{body}</testsuite></testsuites>", encoding="utf-8")
    return path


def full(gate):
    for entry in CHECK["REQUIRED"][gate]:
        module, test, token = CHECK["_ENTRY"].fullmatch(entry).groups()
        yield module, test + (f"[sqlite-{token}]" if token else ""), ""


@pytest.mark.parametrize("gate", CHECK["REQUIRED"])
def test_a_skipped_failed_or_missing_required_test_fails_its_gate(tmp_path, gate):
    cases = list(full(gate))
    assert CHECK["problems"](gate, report(tmp_path / "ok.xml", *cases)) == []
    for outcome in ("skipped", "failure", "error"):
        broken = [(*cases[0][:2], f"<{outcome}/>"), *cases[1:]]
        assert len(CHECK["problems"](gate, report(tmp_path / "bad.xml", *broken))) == 1
    assert len(CHECK["problems"](gate, report(tmp_path / "none.xml"))) == len(cases)


def test_one_skipped_case_of_a_selected_parameter_is_not_hidden_by_another(tmp_path):
    cases = [*full(OPTIONAL), ("test_cdc_native", NATIVE + "[postgresql-compiled-extension]", "<skipped/>"),
             ("test_cdc_native", NATIVE + "[sqlite-adapter-contract]", "")]
    assert CHECK["problems"](OPTIONAL, report(tmp_path / "r.xml", *cases)) == [
        f"NOT PASSED test_cdc_native.py::{NATIVE}[compiled-extension]"]


def test_a_report_that_declares_entities_is_refused(tmp_path):
    path = tmp_path / "entities.xml"
    path.write_text('<!DOCTYPE t [<!ENTITY a "a"><!ENTITY b "&a;&a;">]><testsuites><testcase name="&b;"/></testsuites>', encoding="utf-8")
    with pytest.raises(EntitiesForbidden):
        CHECK["problems"](OPTIONAL, path)


def test_every_required_entry_names_a_real_test_and_the_workflow_enforces_the_list():
    for entries in CHECK["REQUIRED"].values():
        for entry in entries:
            module, test, _ = CHECK["_ENTRY"].fullmatch(entry).groups()
            tree = ast.parse((ROOT / "backend" / "tests" / f"{module}.py").read_text(encoding="utf-8"))
            assert test in {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}, entry
    workflow = (ROOT / ".github" / "workflows" / "enterprise.yml").read_text(encoding="utf-8")
    assert "scripts/required_tests.py optional-dependencies" in workflow
    for entry in CHECK["REQUIRED"][OPTIONAL]:
        assert f"tests/{entry.partition('::')[0]}" in workflow  # a required file that the job does not run would always fail


def test_the_runner_enforces_the_other_gates():
    runner = (ROOT / "scripts" / "qualify_enterprise.ps1").read_text(encoding="utf-8")
    assert "scripts/required_tests.py" in runner and "--junitxml" in runner
    for gate in set(CHECK["REQUIRED"]) - {"optional-dependencies"}:
        assert f"$steps['{gate}']" in runner
