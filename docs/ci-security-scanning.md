# CI security scanning

This document says which security scanners run in CI, where, with which versions and thresholds, how a finding
is suppressed, and what to do when the scanners cannot run. The scanners are steps inside the nine existing CI
jobs. They add no job, no workflow and no check name, so the ruleset on `main` still requires exactly the nine
checks listed in [testing](testing.md).

## 1. Purpose and limits

The scanners look for known problems: published vulnerabilities in pinned dependencies and in the image,
credential patterns in the Git history and the working tree, risky patterns in the Python source, and unsafe
constructs in the workflow itself. A pass means that these tools found nothing that the policy blocks. It does
not prove that the code, the dependencies or the image are free of vulnerabilities.

Limits to keep in mind:

* The scanners run in CI only. They do not inspect the running hosted service, its database or its secrets, and
  they make no database call and keep nothing awake on the hosting platform.
* Trivy scans the image that the CI `container` job builds, not the image that Render builds from the same
  Dockerfile. Both builds apply the Debian security updates available at build time, so they normally match,
  but they are two builds and can differ by a package published between them.
* `--ignore-unfixed` hides every finding in the Debian base image that has no fixed version yet. At the time of
  this change the image has 47 HIGH findings of that kind and no CRITICAL finding, and none of them has a fix.
  They are not blocked and they are not listed in the CI log. A fix that appears later turns the same finding
  into a blocking one on the next run.
* A scanner only knows what its database knows. A vulnerability published after the last database update is not
  reported.
* The scanners protect the repository and the container image. They say nothing about protection of an
  operating system, a USB device, email or the clipboard, and the project makes no such claim.

## 2. What runs where

Each scanner is a step of a required job. A failing scanner step makes that job, and so that required check,
red. For example, `backend (3.12)` can be red because of a workflow lint failure, a vulnerable Python
requirement or a bandit finding, not only because a test failed. Read the failing step name in the job log.

| Required check | Step | Scanner | Version | Runs when |
|---|---|---|---|---|
| `backend (3.12)` | Security gate tests and suppression registers | `unittest` for the gate scripts, `scan_gate.py check-registers` | repository | 3.12 leg only |
| `backend (3.12)` | Security bandit | bandit | 1.9.4 | 3.12 leg only |
| `backend (3.12)` | Security pip-audit | pip-audit | 2.10.1 | 3.12 leg only |
| `backend (3.12)` | Security actionlint | actionlint (container image, includes shellcheck) | 1.7.12 | 3.12 leg only |
| `backend (3.12)` | Security zizmor | zizmor | 1.32.0 | 3.12 leg only |
| `frontend` | Security gitleaks, history and working tree | gitleaks (container image) | 8.30.1 | every run |
| `frontend` | Security npm audit | npm audit | the npm shipped with Node 22.14.0 | every run |
| `container` | Security Trivy database, image scan, Dockerfile scan | Trivy (container image) | 0.76.2 | every run |

`backend (3.13)`, `browser`, `postgres`, `agent (3.12)`, `agent (3.13)` and `agent-windows` run no scanner.
`postgres` is the longest job and is left alone on purpose, and the others have no scanner input that
`backend`, `frontend` or `container` do not already cover.

How the tools are obtained:

* bandit, pip-audit and zizmor are installed into a separate virtual environment from
  `.github/scanners/security-tools.lock`, with hash checking (`--require-hashes`). They never enter the tested
  environment, and pip-audit does not audit its own environment. It audits the three locked requirement files
  `backend/requirements.lock`, `requirements-dev.lock` and `requirements-browser.lock`, which together hold the
  full dependency set that the tests and the image use. The `-r` lines inside those files are not followed by
  pip-audit, so all three are passed explicitly.
* Trivy, gitleaks and actionlint run as container images pinned by digest. No third-party GitHub Action is
  added. The Trivy and gitleaks images come from GHCR. actionlint comes from Docker Hub, because its GHCR copy
  is not available without a login.
* The `frontend` job fetches the full Git history (`fetch-depth: 0`) and runs both gitleaks scans before Node is
  installed, so `node_modules` does not exist when the working tree is scanned.

## 3. Thresholds

| Scanner | Scope | Fails on |
|---|---|---|
| bandit | `backend/app`, `backend/migrations`, `agent/rootsentinel_agent`, `scripts`, `.github/scanners` | MEDIUM severity at MEDIUM confidence or above (`-ll -ii`) |
| pip-audit | the three locked requirement files | any known vulnerability that is not in the register |
| npm audit | all frontend dependencies, so production is included | HIGH or CRITICAL advisories that are not in the register (`--audit-level=high`) |
| Trivy image | the CI-built hosted image | HIGH or CRITICAL vulnerabilities that have a fix (`--ignore-unfixed`), and a second pass for secrets at every severity |
| Trivy Dockerfile | `Dockerfile` | HIGH or CRITICAL misconfigurations that are not in `.trivyignore` |
| gitleaks | the full Git history, then the working tree | any finding that is not allowed in `.gitleaks.toml` or `.gitleaksignore` |
| actionlint | `.github/workflows` | any error, including shellcheck findings in `run` blocks |
| zizmor | `.github/workflows`, offline, `regular` persona | any finding |

Notes:

* pip-audit cannot tell a fixed advisory from an unfixed one, so it fails on both. An advisory that has no fix
  can still be suppressed through the register below.
* zizmor runs offline so that it needs no API token and gives the same result every time. The `regular`
  persona is used because the stricter personas report `anonymous-definition` for every job that has no
  `name:`. Adding job names would change the required check names, so those findings are not acted on. The
  stricter personas also report `template-injection` for `${{ matrix.python-version }}` in the agent demo step.
  That value comes from a fixed list in the workflow and cannot be controlled by a contributor, so it is left
  as it is.
* Trivy reads `.trivyignore` through `--ignorefile`. The Dockerfile scan uses the checks embedded in the Trivy
  binary (`--skip-check-update`), so it does not depend on a download. Trivy logs an `ERROR` line about falling
  back to the embedded checks. That line is expected.

The gate script `.github/scanners/scan_gate.py` (standard library only) decides pass or fail for pip-audit, npm
audit and Trivy. A scanner result can pass in exactly two ways: the scanner exits 0 and its report is valid and
shows nothing blocking, or it exits 1 and every blocking finding is in the register of that tool. A
non-zero exit with no matching finding, a report that is malformed or unknown, an exit code that disagrees with
the report, or an unexpected exit code all fail. The gate has its own tests in `.github/scanners/tests`, which
run in the same job before the scanners do.

## 4. Source coverage of bandit

Every tracked `.py` file outside the test directories is in scope:

| Directory | Files | Covered |
|---|---|---|
| `backend/app` (including `backend/app/crypto`) | 43 | yes |
| `backend/migrations` (including `versions`) | 8 | yes |
| `agent/rootsentinel_agent` | 11 | yes |
| `scripts` | 22 | yes |
| `.github/scanners` (the gate scripts, not their tests) | 1 | yes |

Excluded: `backend/tests` and `agent/tests` (49 files, including helper modules such as
`backend/tests/browser_server.py` and `agent/tests/support.py`). Test code is full of asserts, temporary paths
and SQL built from constants, which produce about 1,970 LOW findings and a few MEDIUM findings at LOW confidence
and one MEDIUM finding for a fixed temporary path. None of it ships in the hosted image, and the helper servers
run only against disposable data in CI. The same exclusion applied in the earlier quality review.

## 5. Suppressions

Each tool has one reviewed register. An entry has an ID, a one-line reason and a review date that is at most 30
days ahead when the entry is written. There is no blanket ignore, no `continue-on-error`, and no inline
suppression except the two listed below.

| Tool | Register | Entry format |
|---|---|---|
| bandit | `.github/scanners/bandit.yaml` (no skips) and `.github/scanners/bandit-inline.txt` | `path`, rule, review date, reason |
| pip-audit | `.github/scanners/pip-audit-ignore.txt` | `ID`, review date, reason |
| npm audit | `.github/scanners/npm-audit-ignore.txt` | `GHSA ID`, review date, reason |
| Trivy | `.trivyignore` | comment block above the ID with `Reason:` and `Review:` |
| gitleaks | `.gitleaks.toml` and `.gitleaksignore` | `Reason:` and `Review:` in the description or in the comment block above the fingerprint |
| zizmor | `.github/scanners/zizmor.yml` (no rules changed) | none, inline `zizmor: ignore` comments are rejected |
| actionlint | none | none |

`scan_gate.py check-registers` runs in `backend (3.12)` and fails on an entry with no ID, no reason or no valid
date, on a date more than 30 days ahead, on a `# nosec` comment that has no entry, and on a `nosec` without a
rule ID. A review date that has passed only prints a warning. A date on the calendar never turns a green build
red, because that would be a failure with no code change behind it.

Current entries and why they exist. All of them were tested with the scanners and renewed on 27 December 2026. The entry for the
Trivy check DS026 (no `HEALTHCHECK`) was removed on that date, because the check has the level LOW and CI looks at HIGH and
CRITICAL only.

| Tool | Entry | Reason |
|---|---|---|
| bandit | `scripts/demo_agent.py` B310, two `# nosec B310` comments (lines that call `urlopen`) | `urlopen` is called only with the loopback URL of the disposable demo gateway that the script starts itself |
| Trivy | DS002 | The entrypoint prepares private service directories and installs provisioned secret files. It runs migrations and the server as uid 10001, which the container job checks |
| Trivy | DS031 | `ROOTSENTINEL_AUDIT_KEY_FILE` and `ROOTSENTINEL_TRANSPARENCY_KEY_FILE` are file paths, not key material |
| gitleaks | the synthetic canary token and its stored hash, in five named files | They are public test data (see [canary tokens](canary-tokens.md)). The allowlist needs both the exact path and the exact value to match, so a different secret in the same file is still reported |
| gitleaks | `docs/evidence/phase-01-final-checks.json` line 204 and commit c552b21 line 199 | A file digest under a JSON key that contains the word tokens |
| gitleaks | commit 7c45c97, `README.md`, line 14 of the diff hunk | A documentation path, not a credential |

The files that define the cryptographic core (`backend/app/crypto/merkle.py`, `fixtures/manifest.json` and the
existing test vectors) have no suppression. A finding in one of them would be handled in scanner
configuration with a written reason, never with an inline comment.

## 6. Override and emergency process

The checks stay required, `main` has no bypass actor, and nobody turns a scanner off. When a new advisory blocks
a change that must merge, for example during the grading window:

1. Try the fix first: bump the dependency in the lock file, or rebuild the image for a package update.
2. If there is no fix yet, open a normal pull request that adds one entry to the register of that tool, with the
   advisory ID, a reason that says why the project is not exposed or what limits the exposure, and a review
   date at most 30 days ahead.
3. The pull request needs a green `backend (3.12)`, which includes the register check. It merges the usual way.
4. Remove the entry when the fix is released. A passed review date shows as a warning in the job log.

## 7. Outages and robustness

The scanners need the network for their databases and registries. A failure of the outside service is told apart
from a finding by `scan_gate.py`: the gate looks for a valid report first and for known transport errors only
when there is none.

* The Trivy database comes from `mirror.gcr.io` first and `ghcr.io` second (the defaults of this Trivy
  version). The database step is retried three times, then the scan runs with `--skip-db-update`.
* pip-audit and npm audit are retried three times on a transport error only (name lookup failure, connection
  reset or timeout, HTTP 429, 502, 503 or 504). A finding is never retried.
* Pulls of the scanner images are retried three times in the same way.
* When every retry fails, the job fails with the message that it is an infrastructure failure. Re-run the job
  from the Actions page. There is no `continue-on-error`.

An outage of PyPI, npm, the Trivy database or an image registry can delay release. Wait for all nine checks to pass before the owner merges into `main`, which triggers the hosted deployment.

## 8. Reports

Reports are uploaded as workflow artifacts for seven days with the already pinned upload action:
`scan-reports-backend` (pip-audit JSON), `scan-reports-frontend` (npm audit JSON) and `scan-reports-container`
(the three Trivy JSON reports). Workflow artifacts are restricted by repository access while the repository is private. Review retained artifacts before any owner-approved visibility change. The Trivy reports mask
secret values (checked with a planted test key), and no gitleaks report is uploaded: findings appear only in the
redacted job log. SARIF is not uploaded to code scanning, because that adds a check run and needs a write
permission.

## 9. Running the scanners locally

Use the project environment for the tests and a separate environment for the scanners, so the tested
environment is not changed.

```powershell
$py = "$env:LOCALAPPDATA\RootSentinel\venvs\phase02\Scripts\python.exe"
& $py -B -m unittest discover -s .github/scanners/tests
& $py -B .github/scanners/scan_gate.py check-registers
```

For the scanners, create a throwaway environment, install `.github/scanners/security-tools.lock` with
`--require-hashes`, and run the same commands as the workflow steps. Run Trivy, gitleaks and actionlint with the
pinned image references from `.github/workflows/ci.yml`, in disposable containers with unique names, and
remove them afterwards. Pass `--redact` to gitleaks. Regenerate the tools lock with
`uv pip compile .github/scanners/security-tools.in --universal --python-version 3.12 --generate-hashes --no-header`
and check the new digests and hashes before committing them.

## 10. Freeze build checklist

* Confirm that `.github/workflows/ci.yml` on the `main` pull request contains the scanner steps and that all
  nine checks pass on it. `main` gets the scanners only at the milestone merge.
* Confirm that the ruleset still requires exactly the nine check names.
* Re-run the scanners just before the freeze and count the unfixed HIGH findings again.
* Check the review dates in the registers and renew or remove the entries that have passed.
