#!/usr/bin/env python3
"""Gate logic for the CI security scanners (standard library only).

A scanner result becomes a pass in exactly these cases and no others:
  * the scanner exits 0 and its report is valid and shows no blocking finding, or
  * the scanner exits 1, its report is valid, and every blocking finding is listed in the reviewed
    suppression register of that tool (an entry needs an ID, a review date and a reason).
Anything else fails: a non-zero exit with no explanation, a malformed or unknown report, an exit code that
disagrees with the report, exhausted retries after a transport error, an invalid register entry.

Transport errors (a registry or database that cannot be reached) are retried a fixed number of times. They are
told apart from findings by looking for a valid report first, and only then for known transport signatures.
A review date in the past only prints a warning; a calendar date alone never turns a green build red.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import tomllib
from pathlib import Path

MAX_REVIEW_DAYS = 30
MIN_REASON = 10
TRANSPORT_EXIT = 75  # exit status when every retry hit a transport error
BLOCKING_NPM = {"high", "critical"}
BLOCKING_TRIVY = {"HIGH", "CRITICAL"}
ID_PATTERN = re.compile(r"^(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|[A-Z]+-\d{4}-\d+)$")
RULE_PATTERN = re.compile(r"^B\d{3}$")

SOURCE_DIRS = ("backend/app", "backend/migrations", "agent/rootsentinel_agent", "scripts", ".github/scanners")
SOURCE_EXCLUDE = (".github/scanners/tests",)

TRANSPORT_SIGNATURES = {
    "pip-audit": [
        r"ConnectionError", r"ConnectTimeout", r"ReadTimeout", r"Read timed out", r"Max retries exceeded",
        r"HTTPSConnectionPool", r"Temporary failure in name resolution", r"Connection reset",
        r"RemoteDisconnected", r"Name or service not known", r"\b(429|502|503|504)\b.{0,40}(Error|Too Many|Unavailable|Gateway)",
    ],
    "npm-audit": [
        r"\bENOTFOUND\b", r"\bECONNRESET\b", r"\bETIMEDOUT\b", r"\bEAI_AGAIN\b", r"\bECONNREFUSED\b",
        r"\bECONNABORTED\b", r"\bEPIPE\b", r"\bE429\b", r"\bE50[234]\b", r"network request .* failed",
        r"audit endpoint returned an error",
    ],
    "trivy-db": [
        r"TOOMANYREQUESTS", r"toomanyrequests", r"too many requests", r"i/o timeout", r"no such host",
        r"TLS handshake timeout", r"connection reset", r"unexpected EOF", r"failed to download",
        r"\b(429|502|503|504)\b", r"context deadline exceeded", r"temporary failure",
    ],
}
TRANSPORT_SIGNATURES["docker-pull"] = TRANSPORT_SIGNATURES["trivy-db"]
NPM_TRANSIENT_CODES = {"ENOTFOUND", "ECONNRESET", "ETIMEDOUT", "EAI_AGAIN", "ECONNREFUSED", "ECONNABORTED", "EPIPE", "E429", "E502", "E503", "E504"}


class GateError(Exception):
    """The gate cannot say pass: it reports the reason and fails."""


def emit(level: str, message: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::{level}::{message}")
    else:
        print(f"{level.upper()}: {message}")


# ---------------------------------------------------------------------------------------------------------------
# Suppression registers
# ---------------------------------------------------------------------------------------------------------------

def _check_date(value: str, today: dt.date, where: str, errors: list[str], warnings: list[str]) -> None:
    try:
        day = dt.date.fromisoformat(value)
    except ValueError:
        errors.append(f"{where}: review date {value!r} is not YYYY-MM-DD")
        return
    if (day - today).days > MAX_REVIEW_DAYS:
        errors.append(f"{where}: review date {value} is more than {MAX_REVIEW_DAYS} days away")
    elif day < today:
        warnings.append(f"{where}: review date {value} has passed, review this suppression")


def parse_ignore_file(path: Path, today: dt.date, errors: list[str], warnings: list[str]) -> set[str]:
    """Lines of 'ID | YYYY-MM-DD | reason'. Returns the set of suppressed IDs."""
    if not path.is_file():
        errors.append(f"{path}: register file is missing")
        return set()
    ids: set[str] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        where = f"{path}:{number}"
        parts = [part.strip() for part in raw.split("|")]
        if len(parts) != 3:
            errors.append(f"{where}: expected 'ID | YYYY-MM-DD | reason'")
            continue
        entry_id, review, reason = parts
        if not ID_PATTERN.match(entry_id):
            errors.append(f"{where}: ID {entry_id!r} is not an advisory ID")
        if len(reason) < MIN_REASON:
            errors.append(f"{where}: the reason is missing or too short")
        _check_date(review, today, where, errors, warnings)
        ids.add(entry_id)
    return ids


def parse_inline_register(path: Path, today: dt.date, errors: list[str], warnings: list[str]) -> set[tuple[str, str]]:
    """Lines of 'path | rule | YYYY-MM-DD | reason' for inline bandit suppressions."""
    if not path.is_file():
        errors.append(f"{path}: register file is missing")
        return set()
    entries: set[tuple[str, str]] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        where = f"{path}:{number}"
        parts = [part.strip() for part in raw.split("|")]
        if len(parts) != 4:
            errors.append(f"{where}: expected 'path | rule | YYYY-MM-DD | reason'")
            continue
        file_name, rule, review, reason = parts
        if not RULE_PATTERN.match(rule):
            errors.append(f"{where}: rule {rule!r} is not a bandit test ID")
        if len(reason) < MIN_REASON:
            errors.append(f"{where}: the reason is missing or too short")
        _check_date(review, today, where, errors, warnings)
        entries.add((file_name, rule))
    return entries


def check_annotated_file(path: Path, today: dt.date, errors: list[str], warnings: list[str]) -> int:
    """A tool-native ignore file (one entry per line). The comment block directly above an entry must carry
    'Reason: ...' and 'Review: YYYY-MM-DD'. Consecutive entry lines share the block above the first of them."""
    if not path.is_file():
        errors.append(f"{path}: register file is missing")
        return 0
    block: list[str] = []
    previous_was_entry = False
    count = 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        raw = line.strip()
        if not raw:
            block, previous_was_entry = [], False
            continue
        if raw.startswith("#"):
            if previous_was_entry:
                block = []
            block.append(raw.lstrip("#").strip())
            previous_was_entry = False
            continue
        count += 1
        if not previous_was_entry:
            held = list(block)
        where = f"{path}:{number}"
        reason = next((text[7:].strip() for text in held if text.startswith("Reason:")), "")
        review = next((text[7:].strip() for text in held if text.startswith("Review:")), "")
        if len(reason) < MIN_REASON:
            errors.append(f"{where}: no 'Reason:' comment above this entry")
        if not review:
            errors.append(f"{where}: no 'Review: YYYY-MM-DD' comment above this entry")
        else:
            _check_date(review, today, where, errors, warnings)
        previous_was_entry = True
        block = []
    return count


def check_gitleaks_toml(path: Path, today: dt.date, errors: list[str], warnings: list[str]) -> None:
    if not path.is_file():
        errors.append(f"{path}: register file is missing")
        return
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        errors.append(f"{path}: invalid TOML ({error})")
        return
    if data.get("extend", {}).get("useDefault") is not True:
        errors.append(f"{path}: [extend] useDefault = true is required so the default rules stay active")
    for index, allow in enumerate(data.get("allowlists", []), 1):
        where = f"{path} allowlist {index}"
        description = str(allow.get("description", ""))
        reason = re.search(r"Reason:\s*(.+?)(?:\s*Review:|$)", description, re.S)
        review = re.search(r"Review:\s*(\S+)", description)
        if not reason or len(reason.group(1).strip()) < MIN_REASON:
            errors.append(f"{where}: the description needs 'Reason: ...'")
        if not review:
            errors.append(f"{where}: the description needs 'Review: YYYY-MM-DD'")
        else:
            _check_date(review.group(1), today, where, errors, warnings)
        if allow.get("condition") != "AND":
            errors.append(f"{where}: condition must be AND")
        if not allow.get("paths") or not allow.get("regexes"):
            errors.append(f"{where}: an allowlist needs both paths and regexes")


def check_empty_yaml(path: Path, expected: str, errors: list[str]) -> None:
    """The bandit and zizmor config files carry no suppression: only comments and the one expected line."""
    if not path.is_file():
        errors.append(f"{path}: config file is missing")
        return
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip() and not line.strip().startswith("#")]
    if lines != [expected]:
        errors.append(f"{path}: must contain only comments and the line {expected!r} (suppressions are not allowed here)")


def iter_sources(root: Path):
    for directory in SOURCE_DIRS:
        for file in sorted((root / directory).rglob("*.py")):
            relative = file.relative_to(root).as_posix()
            if any(relative.startswith(prefix + "/") for prefix in SOURCE_EXCLUDE):
                continue
            yield relative, file


def check_inline_suppressions(root: Path, registered: set[tuple[str, str]], errors: list[str], warnings: list[str]) -> None:
    found: set[tuple[str, str]] = set()
    for relative, file in iter_sources(root):
        for number, line in enumerate(file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            match = re.search(r"#\s*nosec\b(.*)$", line)
            if not match:
                continue
            rules = re.findall(r"B\d{3}", match.group(1))
            if not rules:
                errors.append(f"{relative}:{number}: a blanket nosec without a test ID is not allowed")
            for rule in rules:
                found.add((relative, rule))
                if (relative, rule) not in registered:
                    errors.append(f"{relative}:{number}: nosec {rule} is not in .github/scanners/bandit-inline.txt")
    for entry in sorted(registered - found):
        warnings.append(f"bandit-inline.txt: {entry[0]} {entry[1]} no longer appears in the source, remove the entry")
    for workflow in sorted((root / ".github/workflows").glob("*.y*ml")):
        for number, line in enumerate(workflow.read_text(encoding="utf-8").splitlines(), 1):
            if "zizmor:" in line and "ignore" in line:
                errors.append(f"{workflow.relative_to(root).as_posix()}:{number}: an inline zizmor ignore is not allowed")


def check_registers(root: Path, today: dt.date) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    scanners = root / ".github/scanners"
    parse_ignore_file(scanners / "pip-audit-ignore.txt", today, errors, warnings)
    parse_ignore_file(scanners / "npm-audit-ignore.txt", today, errors, warnings)
    registered = parse_inline_register(scanners / "bandit-inline.txt", today, errors, warnings)
    check_annotated_file(root / ".trivyignore", today, errors, warnings)
    check_annotated_file(root / ".gitleaksignore", today, errors, warnings)
    check_gitleaks_toml(root / ".gitleaks.toml", today, errors, warnings)
    check_empty_yaml(scanners / "bandit.yaml", "skips: []", errors)
    check_empty_yaml(scanners / "zizmor.yml", "rules: {}", errors)
    check_inline_suppressions(root, registered, errors, warnings)
    return errors, warnings


# ---------------------------------------------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------------------------------------------

def load_json(text: str, what: str) -> dict:
    if not text or not text.strip():
        raise GateError(f"{what}: the report is empty")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as error:
        raise GateError(f"{what}: the report is not valid JSON ({error.msg})") from None
    if not isinstance(data, dict):
        raise GateError(f"{what}: the report is not a JSON object")
    return data


def eval_pip_audit(text: str, exit_code: int, ignores: set[str]) -> list[str]:
    """Returns the lines to print on success; raises GateError otherwise."""
    data = load_json(text, "pip-audit")
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, list):
        raise GateError("pip-audit: the report has no dependency list")
    findings: list[tuple[str, str, str, set[str]]] = []
    for dependency in dependencies:
        if not isinstance(dependency, dict) or "name" not in dependency:
            raise GateError("pip-audit: a dependency entry is malformed")
        if "skip_reason" in dependency:
            raise GateError(f"pip-audit: {dependency['name']} could not be audited ({dependency['skip_reason']})")
        vulns = dependency.get("vulns", [])
        if not isinstance(vulns, list):
            raise GateError("pip-audit: a vulns entry is malformed")
        for vuln in vulns:
            if not isinstance(vuln, dict) or "id" not in vuln:
                raise GateError("pip-audit: a vulnerability entry is malformed")
            ids = {vuln["id"], *[a for a in vuln.get("aliases", []) if isinstance(a, str)]}
            findings.append((dependency["name"], str(dependency.get("version", "?")), str(vuln["id"]), ids))
    unsuppressed = [item for item in findings if not (item[3] & ignores)]
    if exit_code == 0:
        if findings:
            raise GateError("pip-audit exited 0 but the report lists vulnerabilities")
        return [f"pip-audit: {len(dependencies)} packages audited, no known vulnerabilities"]
    if exit_code == 1:
        if not findings:
            raise GateError("pip-audit exited 1 but the report lists no vulnerability")
        if unsuppressed:
            raise GateError("pip-audit: unsuppressed vulnerabilities: " + ", ".join(f"{n} {v} {i}" for n, v, i, _ in unsuppressed))
        return [f"pip-audit: {len(findings)} vulnerabilities, all suppressed in the register"]
    raise GateError(f"pip-audit exited with unexpected status {exit_code}")


def _npm_advisory_id(advisory: dict) -> str | None:
    match = re.search(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", str(advisory.get("url", "")))
    return match.group(0) if match else None


def eval_npm_audit(text: str, exit_code: int, ignores: set[str]) -> list[str]:
    data = load_json(text, "npm audit")
    if "error" in data:
        raise GateError("npm audit returned an error object instead of a report")
    if data.get("auditReportVersion") != 2:
        raise GateError("npm audit: unknown report version")
    vulnerabilities = data.get("vulnerabilities")
    metadata = data.get("metadata")
    if not isinstance(vulnerabilities, dict) or not isinstance(metadata, dict) or not isinstance(metadata.get("vulnerabilities"), dict):
        raise GateError("npm audit: the report is malformed")
    blocking: list[tuple[str, str | None]] = []
    for name, entry in vulnerabilities.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("via"), list) or "severity" not in entry:
            raise GateError(f"npm audit: the entry for {name} is malformed")
        direct = [via for via in entry["via"] if isinstance(via, dict)]
        for via in entry["via"]:
            if isinstance(via, str) and via not in vulnerabilities:
                raise GateError(f"npm audit: {name} points at {via}, which is not in the report")
        if entry["severity"] in BLOCKING_NPM and not direct and not entry["via"]:
            raise GateError(f"npm audit: {name} has a high severity but no advisory")
        for advisory in direct:
            if advisory.get("severity") in BLOCKING_NPM:
                blocking.append((name, _npm_advisory_id(advisory)))
    unsuppressed = [(name, ident) for name, ident in blocking if ident is None or ident not in ignores]
    counts = metadata["vulnerabilities"]
    if exit_code == 0:
        if blocking or counts.get("high", 0) or counts.get("critical", 0):
            raise GateError("npm audit exited 0 but the report lists high or critical findings")
        return ["npm audit: no high or critical advisories"]
    if exit_code == 1:
        if not blocking:
            raise GateError("npm audit exited 1 but the report lists no high or critical advisory")
        if unsuppressed:
            raise GateError("npm audit: unsuppressed advisories: " + ", ".join(f"{n} {i or 'no advisory ID'}" for n, i in unsuppressed))
        return [f"npm audit: {len(blocking)} high or critical advisories, all suppressed in the register"]
    raise GateError(f"npm audit exited with unexpected status {exit_code}")


def eval_trivy(text: str, exit_code: int) -> list[str]:
    """Trivy applies its own ignore file and --ignore-unfixed; the gate checks that the report agrees with the exit code."""
    lines: list[str] = []
    try:
        data = load_json(text, "trivy")
    except GateError as error:
        if exit_code != 0:
            raise GateError(f"trivy exited {exit_code} and {error}") from None
        raise
    if data.get("SchemaVersion") != 2:
        raise GateError("trivy: unknown report schema")
    results = data.get("Results") or []
    if not isinstance(results, list):
        raise GateError("trivy: the results are malformed")
    blocking: list[str] = []
    for result in results:
        target = str(result.get("Target", "?"))
        for vuln in result.get("Vulnerabilities") or []:
            if vuln.get("Severity") in BLOCKING_TRIVY and vuln.get("FixedVersion"):
                blocking.append(f"{vuln.get('VulnerabilityID')} {vuln.get('PkgName')} {vuln.get('InstalledVersion')} fixed in {vuln.get('FixedVersion')} ({vuln.get('Severity')})")
        for secret in result.get("Secrets") or []:
            blocking.append(f"secret rule {secret.get('RuleID')} in {target} line {secret.get('StartLine')}")
        for misconfig in result.get("Misconfigurations") or []:
            if misconfig.get("Severity") in BLOCKING_TRIVY and misconfig.get("Status", "FAIL") == "FAIL":
                blocking.append(f"misconfiguration {misconfig.get('ID')} {misconfig.get('Severity')} in {target}")
    if exit_code == 0:
        if blocking:
            raise GateError("trivy exited 0 but the report lists blocking findings")
        return ["trivy: no blocking findings"]
    detail = "; ".join(blocking) if blocking else "no finding in the report, the scanner itself failed"
    raise GateError(f"trivy exited {exit_code}: {detail}")


# ---------------------------------------------------------------------------------------------------------------
# Transport errors and retries
# ---------------------------------------------------------------------------------------------------------------

def is_transport_failure(tool: str, exit_code: int, output: str, report: str) -> bool:
    """True only when no valid report exists and a known transport signature is present."""
    if exit_code == 0:
        return False
    if tool == "npm-audit":
        for source in (report, output):
            try:
                error = json.loads(source).get("error") if source.strip() else None
            except (json.JSONDecodeError, AttributeError):
                error = None
            if isinstance(error, dict):
                return str(error.get("code", "")).upper() in NPM_TRANSIENT_CODES
        if report.strip().startswith("{"):
            return False  # a JSON report without an error object is a result, not a transport failure
    elif tool == "pip-audit":
        try:
            if isinstance(json.loads(report).get("dependencies"), list):
                return False
        except (json.JSONDecodeError, AttributeError):
            pass
    elif tool not in ("trivy-db", "docker-pull"):
        return False
    return any(re.search(pattern, output, re.I if tool in ("trivy-db", "docker-pull") else 0) for pattern in TRANSPORT_SIGNATURES[tool])


def run_command(command: list[str]) -> tuple[int, str, str]:
    completed = subprocess.run(command, capture_output=True, text=True, errors="replace", check=False)
    return completed.returncode, completed.stdout, completed.stderr


def run_with_retry(command, tool, report_path=None, attempts=3, delays=(10, 30), runner=run_command, sleep=time.sleep):
    """Returns (exit_code, stdout, stderr, report_text, exhausted)."""
    code, out, err, report = 0, "", "", ""
    for attempt in range(1, attempts + 1):
        code, out, err = runner(command)
        if tool == "npm-audit":
            report = out
        elif report_path and Path(report_path).is_file():
            report = Path(report_path).read_text(encoding="utf-8", errors="replace")
        else:
            report = ""
        if code == 0 or not is_transport_failure(tool, code, out + "\n" + err, report):
            return code, out, err, report, False
        if attempt < attempts:
            emit("warning", f"{tool}: transport error on attempt {attempt} of {attempts}, retrying")
            sleep(delays[min(attempt - 1, len(delays) - 1)])
    return code, out, err, report, True


# ---------------------------------------------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------------------------------------------

def command_check(args) -> int:
    errors, warnings = check_registers(Path(args.root), dt.date.fromisoformat(args.today) if args.today else dt.date.today())
    for warning in warnings:
        emit("warning", warning)
    for error in errors:
        emit("error", error)
    if errors:
        return 1
    print(f"suppression registers valid ({len(warnings)} past review date)")
    return 0


def command_audit(args) -> int:
    command = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not command:
        emit("error", "no scanner command given")
        return 2
    errors: list[str] = []
    ignores = parse_ignore_file(Path(args.ignore), dt.date.today(), errors, [])
    if errors:
        for error in errors:
            emit("error", error)
        return 1
    code, out, err, report, exhausted = run_with_retry(command, args.tool, args.report, args.attempts, tuple(args.delays))
    if args.tool == "npm-audit" and args.report:
        Path(args.report).write_text(out, encoding="utf-8")
    sys.stderr.write(err if args.tool == "npm-audit" else out + err)
    if exhausted:
        emit("error", f"{args.tool}: the registry could not be reached after {args.attempts} attempts; this is an infrastructure failure, re-run the job")
        return TRANSPORT_EXIT
    try:
        lines = (eval_npm_audit if args.tool == "npm-audit" else eval_pip_audit)(report, code, ignores)
    except GateError as error:
        emit("error", str(error))
        return 1
    print("\n".join(lines))
    return 0


def command_retry(args) -> int:
    command = args.command[1:] if args.command and args.command[0] == "--" else args.command
    code, out, err, _report, exhausted = run_with_retry(command, args.tool, None, args.attempts, tuple(args.delays))
    sys.stdout.write(out)
    sys.stderr.write(err)
    if exhausted:
        emit("error", f"{args.tool}: still failing after {args.attempts} attempts; this is an infrastructure failure, re-run the job")
        return TRANSPORT_EXIT
    return code


def command_trivy(args) -> int:
    path = Path(args.report)
    text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    try:
        lines = eval_trivy(text, args.exit_code)
    except GateError as error:
        emit("error", str(error))
        return 1
    print("\n".join(lines))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command_name", required=True)
    check = sub.add_parser("check-registers")
    check.add_argument("--root", default=".")
    check.add_argument("--today", default=None)
    check.set_defaults(func=command_check)
    for name, func in (("audit", command_audit), ("retry", command_retry)):
        item = sub.add_parser(name)
        item.add_argument("--tool", required=True, choices=["pip-audit", "npm-audit"] if name == "audit" else ["trivy-db", "docker-pull"])
        item.add_argument("--attempts", type=int, default=3)
        item.add_argument("--delays", type=int, nargs="+", default=[10, 30])
        if name == "audit":
            item.add_argument("--report", default=None)
            item.add_argument("--ignore", required=True)
        item.add_argument("command", nargs=argparse.REMAINDER)
        item.set_defaults(func=func)
    trivy = sub.add_parser("trivy-report")
    trivy.add_argument("--report", required=True)
    trivy.add_argument("--exit-code", type=int, required=True)
    trivy.set_defaults(func=command_trivy)
    args = parser.parse_args(argv)
    if getattr(args, "attempts", 3) < 1:
        parser.error("--attempts must be at least 1")
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
