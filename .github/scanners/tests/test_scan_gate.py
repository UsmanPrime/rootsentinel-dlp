"""Tests for scan_gate.py with fixture inputs (vulnerability report, clean report, transport error, malformed or
unknown output, expired and valid review dates, an ignore entry missing its reason or date)."""
import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scan_gate as gate  # noqa: E402

TODAY = dt.date(2026, 11, 15)
GOOD_DATE = "2026-12-01"
GHSA = "GHSA-abcd-1234-wxyz"


def pip_report(vulns=None, skip=False):
    deps = [{"name": "clean", "version": "1.0", "vulns": []}]
    if vulns:
        deps.append({"name": "bad", "version": "2.0", "vulns": vulns})
    if skip:
        deps.append({"name": "skipped", "skip_reason": "not found on PyPI"})
    return json.dumps({"dependencies": deps, "fixes": []})


def npm_report(severity="high", via_id=GHSA, transitive=True):
    advisory = {"source": 1, "name": "lib", "title": "t", "url": f"https://github.com/advisories/{via_id}", "severity": severity}
    vulns = {"lib": {"name": "lib", "severity": severity, "via": [advisory], "isDirect": True}}
    if transitive:
        vulns["app"] = {"name": "app", "severity": severity, "via": ["lib"], "isDirect": False}
    counts = {"info": 0, "low": 0, "moderate": 0, "high": 0, "critical": 0, "total": 0}
    counts[severity] = len(vulns)
    return json.dumps({"auditReportVersion": 2, "vulnerabilities": vulns, "metadata": {"vulnerabilities": counts}})


CLEAN_NPM = json.dumps({"auditReportVersion": 2, "vulnerabilities": {}, "metadata": {"vulnerabilities": {"high": 0, "critical": 0, "total": 0}}})


class RegisterTests(unittest.TestCase):
    def check(self, text, name="ignore.txt", parser=gate.parse_ignore_file):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / name
            path.write_text(text, encoding="utf-8")
            errors, warnings = [], []
            result = parser(path, TODAY, errors, warnings)
            return result, errors, warnings

    def test_valid_entry(self):
        ids, errors, warnings = self.check(f"# comment\n{GHSA} | {GOOD_DATE} | upstream fix lands next week\n")
        self.assertEqual((ids, errors, warnings), ({GHSA}, [], []))

    def test_missing_reason_fails(self):
        _, errors, _ = self.check(f"{GHSA} | {GOOD_DATE} |\n")
        self.assertTrue(any("reason" in e for e in errors))

    def test_missing_date_fails(self):
        _, errors, _ = self.check(f"{GHSA} | | upstream fix lands next week\n")
        self.assertTrue(any("YYYY-MM-DD" in e for e in errors))

    def test_missing_id_fails(self):
        _, errors, _ = self.check(f" | {GOOD_DATE} | upstream fix lands next week\n")
        self.assertTrue(errors)

    def test_not_an_advisory_id_fails(self):
        _, errors, _ = self.check(f"everything | {GOOD_DATE} | upstream fix lands next week\n")
        self.assertTrue(errors)

    def test_too_few_columns_fails(self):
        _, errors, _ = self.check(f"{GHSA} | upstream fix lands next week\n")
        self.assertTrue(errors)

    def test_review_date_too_far_fails(self):
        _, errors, _ = self.check(f"{GHSA} | 2027-03-01 | upstream fix lands next week\n")
        self.assertTrue(any("days away" in e for e in errors))

    def test_review_date_at_limit_passes(self):
        _, errors, _ = self.check(f"{GHSA} | {(TODAY + dt.timedelta(days=30)).isoformat()} | upstream fix lands next week\n")
        self.assertEqual(errors, [])

    def test_expired_date_warns_but_does_not_fail(self):
        _, errors, warnings = self.check(f"{GHSA} | 2026-10-01 | upstream fix lands next week\n")
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)

    def test_missing_file_fails(self):
        errors, warnings = [], []
        gate.parse_ignore_file(Path("does-not-exist.txt"), TODAY, errors, warnings)
        self.assertTrue(errors)

    def test_annotated_file(self):
        good = f"# Reason: the example is not a secret in this project\n# Review: {GOOD_DATE}\nDS002\nDS031\n\n# Reason: another reasoned entry here\n# Review: {GOOD_DATE}\nDS026\n"
        count, errors, warnings = self.check(good, ".trivyignore", gate.check_annotated_file)
        self.assertEqual((count, errors, warnings), (3, [], []))

    def test_annotated_file_without_reason_or_review_fails(self):
        _, errors, _ = self.check("# some free text\nDS002\n", ".trivyignore", gate.check_annotated_file)
        self.assertEqual(len(errors), 2)
        _, errors, _ = self.check(f"# Reason: a long enough reason text\nDS002\n", ".trivyignore", gate.check_annotated_file)
        self.assertEqual(len(errors), 1)

    def test_annotated_file_header_does_not_cover_entries(self):
        _, errors, _ = self.check(f"# header text\n\nDS002\n", ".trivyignore", gate.check_annotated_file)
        self.assertEqual(len(errors), 2)

    def test_annotated_file_expired_warns(self):
        _, errors, warnings = self.check("# Reason: a long enough reason text\n# Review: 2026-01-01\nDS002\n", ".trivyignore", gate.check_annotated_file)
        self.assertEqual((errors, len(warnings)), ([], 1))

    def test_gitleaks_toml(self):
        good = f'[extend]\nuseDefault = true\n[[allowlists]]\ndescription = "Reason: synthetic public test token. Review: {GOOD_DATE}"\ncondition = "AND"\npaths = ["a"]\nregexes = ["b"]\n'
        errors, warnings = [], []
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / ".gitleaks.toml"
            path.write_text(good, encoding="utf-8")
            gate.check_gitleaks_toml(path, TODAY, errors, warnings)
            self.assertEqual((errors, warnings), ([], []))
            for broken in (good.replace("useDefault = true", "useDefault = false"), good.replace('condition = "AND"', 'condition = "OR"'),
                           good.replace(f" Review: {GOOD_DATE}", ""), good.replace("Reason: synthetic public test token.", ""), good + "[[allowlists]]\ndescription = \"x\"\n"):
                path.write_text(broken, encoding="utf-8")
                errors = []
                gate.check_gitleaks_toml(path, TODAY, errors, [])
                self.assertTrue(errors, broken)

    def test_inline_register_and_nosec_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "scripts").mkdir()
            (root / ".github/workflows").mkdir(parents=True)
            source = root / "scripts/demo.py"
            source.write_text("urlopen(x)  # nosec B310\n", encoding="utf-8")
            errors, warnings = [], []
            gate.check_inline_suppressions(root, {("scripts/demo.py", "B310")}, errors, warnings)
            self.assertEqual((errors, warnings), ([], []))
            gate.check_inline_suppressions(root, set(), errors, warnings)
            self.assertEqual(len(errors), 1)
            errors = []
            source.write_text("urlopen(x)  # nosec\n", encoding="utf-8")
            gate.check_inline_suppressions(root, set(), errors, warnings)
            self.assertTrue(any("blanket" in e for e in errors))
            errors = []
            source.write_text("pass\n", encoding="utf-8")
            gate.check_inline_suppressions(root, {("scripts/demo.py", "B310")}, errors, warnings)
            self.assertEqual(errors, [])
            self.assertTrue(any("no longer appears" in w for w in warnings))
            (root / ".github/workflows/ci.yml").write_text("x: 1  # zizmor: ignore[artipacked]\n", encoding="utf-8")
            gate.check_inline_suppressions(root, set(), errors, [])
            self.assertTrue(any("zizmor" in e for e in errors))

    def test_empty_yaml(self):
        for text, ok in (("# note\nskips: []\n", True), ("skips: [B101]\n", False), ("", False), ("skips: []\nexclude_dirs: [x]\n", False)):
            errors = []
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "bandit.yaml"
                path.write_text(text, encoding="utf-8")
                gate.check_empty_yaml(path, "skips: []", errors)
            self.assertEqual(not errors, ok, text)


class PipAuditTests(unittest.TestCase):
    VULN = [{"id": "PYSEC-2026-1", "fix_versions": ["2.1"], "aliases": [GHSA, "CVE-2026-0001"]}]

    def test_clean(self):
        self.assertIn("no known vulnerabilities", gate.eval_pip_audit(pip_report(), 0, set())[0])

    def test_vulnerability_fails(self):
        with self.assertRaises(gate.GateError) as caught:
            gate.eval_pip_audit(pip_report(self.VULN), 1, set())
        self.assertIn("bad 2.0 PYSEC-2026-1", str(caught.exception))

    def test_suppressed_by_alias_passes(self):
        self.assertIn("suppressed", gate.eval_pip_audit(pip_report(self.VULN), 1, {GHSA})[0])

    def test_suppressed_by_id_passes(self):
        gate.eval_pip_audit(pip_report(self.VULN), 1, {"PYSEC-2026-1"})

    def test_unrelated_suppression_still_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_pip_audit(pip_report(self.VULN), 1, {"CVE-2026-9999"})

    def test_exit_zero_with_findings_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_pip_audit(pip_report(self.VULN), 0, {GHSA})

    def test_nonzero_exit_without_findings_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_pip_audit(pip_report(), 1, set())

    def test_unexpected_exit_fails(self):
        for code in (2, 75, 127, -9):
            with self.assertRaises(gate.GateError):
                gate.eval_pip_audit(pip_report(), code, set())

    def test_skipped_dependency_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_pip_audit(pip_report(skip=True), 0, set())

    def test_malformed_fails(self):
        for text in ("", "   ", "not json", "[]", "{}", '{"dependencies": 3}', '{"dependencies": [3]}', '{"dependencies": [{"name": "a", "vulns": [{}]}]}'):
            with self.assertRaises(gate.GateError, msg=text):
                gate.eval_pip_audit(text, 0, set())


class NpmAuditTests(unittest.TestCase):
    def test_clean(self):
        self.assertIn("no high", gate.eval_npm_audit(CLEAN_NPM, 0, set())[0])

    def test_high_fails(self):
        with self.assertRaises(gate.GateError) as caught:
            gate.eval_npm_audit(npm_report(), 1, set())
        self.assertIn(GHSA, str(caught.exception))

    def test_critical_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_npm_audit(npm_report("critical"), 1, set())

    def test_moderate_alone_is_not_blocking(self):
        report = npm_report("moderate")
        gate.eval_npm_audit(report, 0, set())

    def test_suppressed_passes_including_transitive(self):
        self.assertIn("suppressed", gate.eval_npm_audit(npm_report(), 1, {GHSA})[0])

    def test_exit_zero_with_findings_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_npm_audit(npm_report(), 0, {GHSA})

    def test_nonzero_exit_clean_report_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_npm_audit(CLEAN_NPM, 1, set())

    def test_unexpected_exit_fails(self):
        for code in (2, 75, 127):
            with self.assertRaises(gate.GateError):
                gate.eval_npm_audit(CLEAN_NPM, code, set())

    def test_advisory_without_id_cannot_be_suppressed(self):
        report = json.loads(npm_report())
        report["vulnerabilities"]["lib"]["via"][0]["url"] = "https://example.invalid/none"
        with self.assertRaises(gate.GateError):
            gate.eval_npm_audit(json.dumps(report), 1, {GHSA})

    def test_error_object_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_npm_audit(json.dumps({"error": {"code": "ENOTFOUND", "summary": "x"}}), 1, set())

    def test_malformed_or_unknown_fails(self):
        bad = ["", "nope", "[]", "{}", '{"auditReportVersion": 1}', '{"auditReportVersion": 2}',
               json.dumps({"auditReportVersion": 2, "vulnerabilities": {"a": {"severity": "high", "via": ["ghost"]}}, "metadata": {"vulnerabilities": {}}}),
               json.dumps({"auditReportVersion": 2, "vulnerabilities": {"a": {"severity": "high", "via": []}}, "metadata": {"vulnerabilities": {}}}),
               json.dumps({"auditReportVersion": 2, "vulnerabilities": {"a": 5}, "metadata": {"vulnerabilities": {}}})]
        for text in bad:
            with self.assertRaises(gate.GateError, msg=text):
                gate.eval_npm_audit(text, 0, set())


def trivy_report(vulns=(), secrets=(), misconfigs=()):
    return json.dumps({"SchemaVersion": 2, "Results": [{"Target": "image", "Vulnerabilities": list(vulns), "Secrets": list(secrets), "Misconfigurations": list(misconfigs)}]})


class TrivyTests(unittest.TestCase):
    FIXED = {"VulnerabilityID": "CVE-2026-1", "PkgName": "libx", "InstalledVersion": "1", "FixedVersion": "2", "Severity": "HIGH"}

    def test_clean(self):
        self.assertIn("no blocking", gate.eval_trivy(trivy_report(), 0)[0])
        self.assertIn("no blocking", gate.eval_trivy(json.dumps({"SchemaVersion": 2}), 0)[0])

    def test_nonzero_exit_fails_and_reports(self):
        with self.assertRaises(gate.GateError) as caught:
            gate.eval_trivy(trivy_report([self.FIXED]), 1)
        self.assertIn("CVE-2026-1", str(caught.exception))

    def test_secret_reports_rule_and_line_only(self):
        secret = {"RuleID": "aws-access-key-id", "StartLine": 3, "Match": "A" + "KIA" + "FAKE" * 4}
        with self.assertRaises(gate.GateError) as caught:
            gate.eval_trivy(trivy_report(secrets=[secret]), 1)
        message = str(caught.exception)
        self.assertIn("aws-access-key-id", message)
        self.assertNotIn("A" + "KIA", message)

    def test_exit_zero_with_blocking_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_trivy(trivy_report([self.FIXED]), 0)

    def test_nonzero_exit_with_clean_report_still_fails(self):
        with self.assertRaises(gate.GateError):
            gate.eval_trivy(trivy_report(), 1)

    def test_unfixed_does_not_block(self):
        unfixed = dict(self.FIXED, FixedVersion="")
        gate.eval_trivy(trivy_report([unfixed]), 0)

    def test_misconfiguration(self):
        with self.assertRaises(gate.GateError):
            gate.eval_trivy(trivy_report(misconfigs=[{"ID": "DS-0002", "Severity": "HIGH", "Status": "FAIL"}]), 1)

    def test_missing_or_malformed_report_fails(self):
        for text in ("", "x", "[]", '{"SchemaVersion": 3}'):
            for code in (0, 1):
                with self.assertRaises(gate.GateError, msg=text):
                    gate.eval_trivy(text, code)


class TransportTests(unittest.TestCase):
    def test_classification(self):
        cls = gate.is_transport_failure
        self.assertFalse(cls("pip-audit", 0, "ConnectionError", ""))
        self.assertTrue(cls("pip-audit", 1, "requests.exceptions.ConnectionError: HTTPSConnectionPool", ""))
        self.assertFalse(cls("pip-audit", 1, "ConnectionError", pip_report([{"id": "PYSEC-1", "aliases": []}])), "a valid report wins")
        self.assertFalse(cls("pip-audit", 1, "some other failure", ""))
        self.assertTrue(cls("npm-audit", 1, "", json.dumps({"error": {"code": "ENOTFOUND"}})))
        self.assertTrue(cls("npm-audit", 1, "npm error code ECONNRESET", ""))
        self.assertFalse(cls("npm-audit", 1, "", json.dumps({"error": {"code": "ENOLOCK"}})))
        self.assertFalse(cls("npm-audit", 1, "", npm_report()))
        self.assertTrue(cls("trivy-db", 1, "FATAL failed to download vulnerability DB: TOOMANYREQUESTS", ""))
        self.assertFalse(cls("trivy-db", 1, "FATAL something else", ""))
        self.assertTrue(cls("docker-pull", 1, "Error response from daemon: toomanyrequests: rate limit", ""))
        self.assertFalse(cls("docker-pull", 1, "manifest unknown", ""))
        self.assertFalse(cls("unknown-tool", 1, "ConnectionError", ""))

    def retry(self, outputs, attempts=3, tool="trivy-db"):
        calls, sleeps = [], []

        def runner(command):
            calls.append(command)
            return outputs[min(len(calls) - 1, len(outputs) - 1)]

        result = gate.run_with_retry(["x"], tool, None, attempts, (10, 30), runner, sleeps.append)
        return result, len(calls), sleeps

    def test_retries_then_succeeds(self):
        (code, *_rest), calls, sleeps = self.retry([(1, "", "TOOMANYREQUESTS"), (0, "ok", "")])
        self.assertEqual((code, calls, sleeps), (0, 2, [10]))

    def test_exhausted_retries_are_flagged(self):
        result, calls, sleeps = self.retry([(1, "", "TOOMANYREQUESTS")])
        self.assertEqual((result[0], result[4], calls, sleeps), (1, True, 3, [10, 30]))

    def test_non_transport_failure_is_not_retried(self):
        result, calls, _ = self.retry([(1, "", "FATAL bad flag")])
        self.assertEqual((result[0], result[4], calls), (1, False, 1))

    def test_findings_are_not_retried(self):
        result, calls, _ = self.retry([(1, pip_report([{"id": "PYSEC-1", "aliases": []}]), "")], tool="npm-audit")
        self.assertEqual(calls, 1)

    def test_pass_requires_exit_zero_after_retry_exhaustion(self):
        result, _, _ = self.retry([(1, "", "i/o timeout")], attempts=2)
        self.assertTrue(result[4])


class CommandLineTests(unittest.TestCase):
    def run_main(self, *args):
        import contextlib
        import io
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            return gate.main(list(args)), buffer.getvalue()

    def test_audit_end_to_end_with_fake_scanner(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            ignore = root / "ignore.txt"
            ignore.write_text("# none\n", encoding="utf-8")
            report = root / "report.json"
            script = root / "fake.py"
            script.write_text(f"import sys, pathlib\npathlib.Path(sys.argv[1]).write_text(sys.argv[2])\nsys.exit(int(sys.argv[3]))\n", encoding="utf-8")
            base = ["audit", "--tool", "pip-audit", "--report", str(report), "--ignore", str(ignore), "--attempts", "2", "--delays", "0", "--", sys.executable, str(script), str(report)]
            self.assertEqual(self.run_main(*base, pip_report(), "0")[0], 0)
            self.assertEqual(self.run_main(*base, pip_report(PipAuditTests.VULN), "1")[0], 1)
            self.assertEqual(self.run_main(*base, "garbage", "0")[0], 1)
            self.assertEqual(self.run_main(*base, pip_report(), "1")[0], 1)
            soon = (dt.date.today() + dt.timedelta(days=10)).isoformat()
            ignore.write_text(f"{GHSA} | {soon} | accepted for the test run\n", encoding="utf-8")
            self.assertEqual(self.run_main(*base, pip_report(PipAuditTests.VULN), "1")[0], 0)
            self.assertEqual(self.run_main(*base, pip_report(PipAuditTests.VULN), "0")[0], 1)

    def test_audit_with_invalid_register_fails_before_running(self):
        with tempfile.TemporaryDirectory() as folder:
            ignore = Path(folder) / "ignore.txt"
            ignore.write_text(f"{GHSA} | {GOOD_DATE} |\n", encoding="utf-8")
            code, _ = self.run_main("audit", "--tool", "pip-audit", "--ignore", str(ignore), "--", sys.executable, "-c", "raise SystemExit(0)")
            self.assertEqual(code, 1)

    def test_retry_exhaustion_exit_code(self):
        code, _ = self.run_main("retry", "--tool", "trivy-db", "--attempts", "2", "--delays", "0", "--", sys.executable, "-c", "import sys; sys.stderr.write('TOOMANYREQUESTS'); sys.exit(1)")
        self.assertEqual(code, gate.TRANSPORT_EXIT)

    def test_retry_passes_other_failures_through(self):
        code, _ = self.run_main("retry", "--tool", "trivy-db", "--attempts", "2", "--delays", "0", "--", sys.executable, "-c", "raise SystemExit(3)")
        self.assertEqual(code, 3)

    def test_trivy_report_command(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / "t.json"
            report.write_text(trivy_report(), encoding="utf-8")
            self.assertEqual(self.run_main("trivy-report", "--report", str(report), "--exit-code", "0")[0], 0)
            self.assertEqual(self.run_main("trivy-report", "--report", str(report), "--exit-code", "1")[0], 1)
            self.assertEqual(self.run_main("trivy-report", "--report", str(Path(folder) / "missing.json"), "--exit-code", "0")[0], 1)


if __name__ == "__main__":
    unittest.main()
