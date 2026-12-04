<img src="frontend/public/favicon.svg" alt="RootSentinel logo" width="64" align="right">

# RootSentinel DLP

RootSentinel DLP protects source code at a controlled transfer gateway. It identifies protected bytes, records the evidence behind each transfer decision, and verifies authorization and integrity before delivery.

**[Technical Report](docs/academic/RootSentinel_DLP_Technical_Report.pdf)** ? [Live application](https://rootsentinel-dlp.onrender.com/) ? [Instructor requirements](docs/requirements.md)

[![CI](https://github.com/UsmanPrime/rootsentinel-dlp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/UsmanPrime/rootsentinel-dlp/actions/workflows/ci.yml)
[![Live demo](https://img.shields.io/badge/live%20demo-rootsentinel--dlp.onrender.com-2b6cb0)](https://rootsentinel-dlp.onrender.com)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab)](backend/requirements.lock)
[![React](https://img.shields.io/badge/react-19-61dafb)](frontend/package.json)

![RootSentinel security overview](docs/screenshots/overview-1440.png)

The hosted demonstration uses operator-provisioned accounts and a synthetic-only [visitor workspace](docs/visitor-mode.md).
Expect a cold start after idle on the free tier. See [local operation and deployment](docs/deployment.md).

## What it does

The staging agent submits files from its configured folder. The browser uses the same gateway.
The gateway freezes the input and compares it with a protected asset registry using the active policy.
A BLOCK opens an incident and the staging agent quarantines the file. An ALLOW makes the transfer eligible
for a separate, single-use release. The agent checks the received bytes before writing them to the outbound folder.

## Screenshots

| | |
|---|---|
| ![Transfer gateway with drag and drop upload](docs/screenshots/transfer-gateway-1440.png) | ![A blocked transfer explaining why](docs/screenshots/partial-match-1440.png) |
| Drag in a file to review its details and label before evaluation. | Review the matched assets, byte coverage, blocks and thresholds behind a verdict. |
| ![Incident with analyst note](docs/screenshots/incident-1440.png) | ![Merkle explorer previewing a proof path](docs/screenshots/merkle-explorer-1440.png) |
| Each BLOCK opens an incident with its evidence and an audited investigation timeline. | The Merkle explorer previews a block's proof path on hover or keyboard focus. |
| ![Audit chain verification](docs/screenshots/audit-1440.png) | ![Mobile overview](docs/screenshots/overview-375.png) ![Mobile verdict](docs/screenshots/blocked-transfer-375.png) |
| The audit page verifies the HMAC chain and shows the verification result. | The dark glassmorphism workspace adapts to phone widths. |
| ![Sign-in screen with the layered shield](docs/screenshots/sign-in-1440.png) | ![Security evaluation charts and measured policy results](docs/screenshots/evaluation-1440.png) |
| The sign-in screen opens the authenticated workspace. | The Evaluation page compares synthetic-corpus results and describes the measurement limits. |

## How it works

```mermaid
flowchart LR
  S["Staging folder"] --> A["Staging agent"]
  B["Browser workspace"] -->|"upload over HTTPS"| I
  A -->|"upload over HTTPS"| I["Gateway intake: session, limits, frozen snapshot"]
  R[("Protected asset registry")] --> D
  I --> D["Policy-selected fingerprint and canary detection"]
  D --> P["Versioned policy"]
  P -->|"ALLOW"| C["Separate authenticated release request"]
  C --> L["Verify and consume the single-use release"]
  L --> O["Browser download or agent outbound folder"]
  P -->|"BLOCK"| Q["Quarantine and incident"]
  P --> U[("HMAC audit chain")]
  L --> U
  Q --> W["SOC workspace"]
  U --> W
  U --> H["Signed audit tree heads and proofs"]
  U --> X["Bounded administrator ECS export"]
  U --> F["Authenticated WebSocket notifications"]
  F --> W
```

The staging agent handles blocked and allowed transfers through the same intake:

```mermaid
sequenceDiagram
  autonumber
  participant E as Employee
  participant A as Staging agent
  participant G as Gateway
  participant P as Detection and policy
  participant L as Audit chain
  E->>A: Drop a file in the staging folder
  A->>G: Upload the bytes with an idempotency key
  G->>P: Compute evidence with the active rule set
  alt Protected bytes reach the policy threshold
    P-->>G: BLOCK with matched asset, bytes and policy version
    G->>L: Append decision and incident events
    G-->>A: BLOCKED and the incident id
    A->>A: Move the file to quarantine, deliver nothing
  else No qualifying match
    P-->>G: ALLOW
    G->>L: Append the decision event
    G-->>A: ALLOWED
    A->>G: Request the single use release
    G->>G: Recheck owner, expiry, policy, registry and audit chain
    G-->>A: The exact scanned bytes, once
    A->>A: Verify SHA-256 and length, then write to the outbound folder
  end
```

The browser workspace calls the same gateway, so an analyst can also submit synthetic test files, inspect evidence and release
allowed files without the agent.

## Features

* **Exact and partial matching.** The gateway hashes the whole file and each fixed 1 KiB block with SHA-256 and looks both up
  in an indexed registry. An exact file match always blocks. Otherwise the default policy blocks once 1,024 bytes match any one
  protected asset. See the [detection spec](docs/detection-spec.md).
* **Content defined chunks for shifted copies.** A second detection profile, `rs-cdc-gear-v1`, uses FastCDC with a SHA-256-derived gear table to choose chunk boundaries from content, so a copy with bytes added or removed in front still shares
  chunks with the original. Policy rule set `rs-policy-v2` evaluates both profiles and blocks at 2,048 shared bytes by
  default. Version 1 uses fixed evidence, version 3 adds active canaries, version 4 adds bounded base64 rescanning, and version 5
  adds raw-byte Winnowing. Winnowing selects fingerprints over rolling windows to detect excerpts that fixed blocks or
  FastCDC can miss. Administrators must explicitly activate v5 after backfilling incomplete current asset versions. The
  gateway applies the configured policy, and each verdict records the rule set used. See the [policy spec](docs/policy-spec.md).
* **Opt-in v6 inspection.** V6 preserves earlier decisions and adds bounded inspection of BOM-marked UTF-16 LE/BE,
  CRLF text, canonical whole-input hexadecimal and Base32, and single-level stored or deflated ZIP entries. Each view
  must qualify independently. Fingerprints, receipts and release remain bound to the original upload. V6 requires
  explicit administrator activation and the v5 registry readiness checks. The milestone leaves the hosted policy unchanged.
  See the [v6 policy](docs/policy-spec.md#rs-policy-v6).
* **Gateway demonstration fixtures.** The exact and renamed marker choices upload the registered 2,560-byte synthetic
  seed. The source choices use the separate source seed. The Guide, Assets and Integrity Explorer still use the
  eight-block teaching fixture where required. See the [demo runbook](docs/demo-runbook.md).
* **Canary tokens.** An administrator creates a honeytoken and plants its decoy document. Under rule set `rs-policy-v3` any
  scan whose content contains an active token is blocked with the reason `CANARY_TOKEN_MATCHED`, whatever the thresholds,
  and no role can bypass it. Only a hash of the token is stored, and the token is shown once. See
  [canary tokens](docs/canary-tokens.md).
* **Base64 is decoded.** Under rule set `rs-policy-v4` base64 content (standard and URL-safe alphabets, MIME and PEM wrapping, data URIs,
  JSON or XML strings, up to two levels deep) is decoded and matched like any file, and a file split into pieces that are each
  encoded is judged per depth. See the [detection spec](docs/detection-spec.md#base64-decode-layer-rs-policy-v4).
* **Verdicts that explain themselves.** Each transfer shows the rule that decided it, every matching asset with its matched
  bytes, matched chunks and share of the file for each detection profile, and the policy version, rule set and thresholds
  it was judged by.
* **Staging agent.** A standard library Python process watches one folder, uploads each new file and writes to the outbound
  folder only after an ALLOW and a release whose SHA-256 matches its own reading of the file. A journal flushed to disk lets it
  recover after a crash without losing or duplicating a file. It refuses links, junctions, nested folders and special files.
  See the [staging spec](docs/staging-spec.md).
* **Controlled release.** Each ALLOW can be released once, by its owner, after a confirmation. The gateway checks again that the
  policy and registry have not changed, then sends the same buffer it scanned; the browser checks the hash before saving.
* **Incidents.** Every BLOCK opens an incident that shows which blocks matched which asset and how much of the file they
  cover. Analysts filter and sort the queue, add notes, resolve incidents and export them as JSON.
* **Tamper evident audit.** Decisions, releases and incident changes are recorded as events in an HMAC SHA-256 chain, with
  checkpoints stored outside the database. The audit page verifies the chain on demand. See the [audit spec](docs/audit-spec.md).
* **Live feed.** Analysts and administrators see new audit events (decisions, releases, canary hits and changes, policy
  changes) appear on the audit page without a refresh, over a same-origin WebSocket that checks the session and the exact
  Origin. It is a notification only: every message carries the audit sequence number, and missed events are read again
  from the audit record. See the [API](docs/api.md#live-feed) and the [threat model](docs/threat-model.md#live-feed-delta).
* **Audit transparency log.** The audit events also form an RFC 9162 Merkle tree whose root the gateway signs with Ed25519 at
  every release. The Integrity page checks the signature, an event's inclusion proof and the log's consistency in the browser,
  and `scripts/witness.py` does the same from outside and verifies exported evidence offline.
* **Transfer receipts.** A separately provisioned HMAC-SHA-256 keyring authenticates supported committed outcomes for authorized accounts. See the [receipt specification](docs/transfer-spec.md#transfer-receipts).
* **ECS audit export.** Administrators can download bounded, redacted pages after audit verification. The projection supports interoperability and omits cryptographic proof material. See the [export contract](docs/api.md#ecs-audit-export).
* **Security evaluation.** The Evaluation page compares raw profiles and policy verdicts using measured, bundled results. See the [reproduction procedure](docs/security-evaluation.md).
* **Merkle explorer.** The fixed profile builds a Merkle tree from ordered SHA-256 block digests and hashes paired nodes
  to obtain the root. The workspace reconstructs the root from a block and its proof and rejects a mismatch. See the
  [cryptographic specification](docs/cryptographic-spec.md).
* **Role-based workspace.** The responsive React interface uses a dark glassmorphism design. Administrators manage
  assets and policies, analysts investigate incidents, and employees submit and release their own files. A guided
  walkthrough and a skippable, replayable tour introduce the workflow.
* **Visitor isolation.** Public visitors use independent, quota-limited workspaces with synthetic fixtures. The
  [visitor contract](docs/visitor-mode.md) describes the isolation boundary and guest permissions.
* **Hosted demo.** One Docker image serves the API and the built frontend from the same origin on Render, with PostgreSQL on
  Neon. See [deployment](docs/deployment.md).

## Security design

These controls apply to authenticated transfers through the local and hosted gateway.

* **ALLOW establishes eligibility.** A scan ALLOW never grants release by itself. Release requires a separate request
  and fresh checks of the session, owner, snapshot, policy and registry versions.
* **Release is single use.** A second release of the same transfer is refused, even when a dozen requests race.
* **A BLOCK never delivers.** Neither do stale, expired or failed transfers. The response carries no file content.
* **The audit fails closed.** A missing key, a broken chain, a failed checkpoint or a tree head that cannot be signed and
  verified stops the release.
* **Admins have no bypass.** There is no override, and closing an incident does not release the file.
* **Sessions.** Passwords are hashed with Argon2id. Sessions are random tokens in HttpOnly, SameSite=Strict cookies, marked
  Secure over HTTPS. Every change also needs a CSRF token and the exact Origin. Roles and ownership are checked on the server
  for every request; a test walks every route with every role. The interface only hides controls.
* **Content Security Policy.** Every response carries an enforced policy: scripts, styles, images and requests come from the
  same origin only, with no inline code. The browser tests fail on any violation.
* **Login throttling.** Each user name gets 5 attempts a minute, each client 15, and everyone together 30. On the hosted demo
  the client is the address that Cloudflare writes into `True-Client-IP`, so a forged header cannot choose its own bucket.
  This was tested live from two networks.

The full threat model, including what is out of scope, is in [docs/threat-model.md](docs/threat-model.md).

## Run it locally

Windows PowerShell, from the repository root. You need Python 3.12 or 3.13 and Node 22.12 or later (below 25).

Backend and its tests:

```powershell
py -3.13 -m venv "$env:LOCALAPPDATA\RootSentinel\venvs\phase02"
$py = "$env:LOCALAPPDATA\RootSentinel\venvs\phase02\Scripts\python.exe"
& $py -m pip install -r backend\requirements-dev.lock
$rsTestRoot = "$env:LOCALAPPDATA\RootSentinel\pytest-tmp"
New-Item -ItemType Directory -Force $rsTestRoot | Out-Null
Push-Location backend
& $py -m pytest --basetemp "$rsTestRoot\backend"
Pop-Location
```

End to end demo of the staging agent. It starts a throwaway gateway with generated keys and accounts, runs the agent against
synthetic files, checks every outcome and deletes everything afterwards:

```powershell
& $py -B scripts\demo_agent.py
Push-Location agent
& $py -m pytest -p no:cacheprovider --basetemp "$rsTestRoot\agent"
Pop-Location
```

Frontend checks and production build:

```powershell
Push-Location frontend
npm.cmd ci --ignore-scripts --no-audit --no-fund
npm.cmd run typecheck
npm.cmd run format:check
npm.cmd test
npm.cmd run build
Pop-Location
```

To use the full workspace in a browser against your own local gateway, follow [docs/deployment.md](docs/deployment.md). It
covers service configuration, account provisioning and the operator-managed keys. See the [developer guide](docs/developer-guide.md)
for local runtime and test directory setup.

## Testing

The tests check the security rules above from both sides: what must work and what must be refused. An authorization matrix
reads the OpenAPI routes and checks anonymous, employee, analyst and administrator access, with
and without the CSRF token, from a foreign Origin and with a foreign Host. Other tests cover replayed, expired and stale
releases, a dozen releases racing for one transfer, tampered audit events and checkpoints, upload size boundaries, refused
file names and content types, links and special files in the staging folder, and crashes at every agent step. The known
detection misses (shifted copies under rule set v1, re-encoded and compressed copies under both) are tests that assert the
miss, next to tests that the same shifted and inserted copies block under rule set v2.

The [final application CI run](https://github.com/UsmanPrime/rootsentinel-dlp/actions/runs/46238036583)
passed all nine jobs for release `63800af21406e1fc05f053d04a26dd87b8635ecd`.

| Scope | Verified evidence |
|---|---|
| CI backend, SQLite | 1,272 passed and 3 skipped on each of Python 3.12 and 3.13 |
| CI backend, PostgreSQL 17 | 2,093 passed and 3 skipped |
| CI staging agent | 107 passed and 2 skipped in each of the two Linux jobs and the Windows job. The end-to-end demonstration passed 13 checks in each job. |
| CI frontend | 104 tests across 12 files passed. Type checking, formatting and the production build also passed. |
| CI browser and container | Real-browser acceptance and fault handling, and Docker runtime smoke checks passed. |
| Local verification | The commands above run suites locally. [Verification evidence](docs/evidence/README.md) records separate local acceptance and scanner results. |
| Live production | On 29 November 2026, the public health endpoint returned HTTP 200, reported the frozen commit and confirmed visitor mode was enabled. The active production policy was not verified. |
| Most recent recorded hosted check | On 4 December 2026, public health reported commit `9cb8b22`, visitor mode enabled, a 1 MiB general upload limit and a 64 KiB visitor upload limit. Active policy verification required an authorized operator. |
| Local v6 milestone | Focused SQLite and PostgreSQL tests, frontend checks, browser acceptance and audited rollback passed locally. The milestone still requires full integration CI. |

The workflow runs the following checks.

| Job | What it runs |
|---|---|
| `backend (3.12)`, `backend (3.13)` | Backend tests on SQLite, fixture checks, API contract drift check |
| `postgres` | Backend tests against a PostgreSQL 17 service |
| `browser` | Builds the interface, serves it from the API with the enforced CSP, and runs the real browser and adversarial suites |
| `frontend` | Type check, format check, unit tests, production build |
| `agent (3.12)`, `agent (3.13)` | Agent unit, fault injection, crash recovery and real gateway tests on Linux, the end to end demo, and a publication audit for secrets and private paths |
| `agent-windows` | Agent tests and the end to end demo on Windows |
| `container` | Builds the Docker image, checks its size budget, that it refuses to start without an https origin and runs unprivileged, then runs the smoke test (including the deployed commit) before and after a restart |

Security scanners (bandit, pip-audit, npm audit, gitleaks, trivy, actionlint, zizmor) run as steps inside these jobs;
[docs/ci-security-scanning.md](docs/ci-security-scanning.md) lists what runs where, the thresholds and the suppression process.
Semgrep and hadolint were run for the verification evidence only; [docs/testing.md](docs/testing.md) lists them.

## Security evaluation

The bundled experiment measures raw fingerprint profiles and policy verdicts against 79 labeled synthetic cases,
including 70 protected-content or canary cases and nine benign controls. See the
[measured results](frontend/src/features/evaluation/results.json) and [reproduction procedure](docs/security-evaluation.md)
for detection rates, latency, exclusions and denominators. The related synthetic samples and limited benign controls
bound how far the results generalize.

A separate [24-case offline pilot](docs/security-evaluation.md#independent-v6-pilot) used two independently authored
synthetic assets. On the same fixed cases, v4 and v5 each blocked 8 of 18 protected inputs. V6 blocked 18 of 18
and produced zero false positives among six benign controls. The original benchmark remains available in the
Evaluation page.

A local v6 gateway run with PostgreSQL and a container capped at 0.15 CPU and 512 MiB processed a 918,198-byte ZIP
in 6.78 s. Two simultaneous uploads took 13.10 s and 14.99 s, with 248.2 MiB peak container memory. The concurrent
result leaves negligible headroom against the previous 15-second target. Hosted performance readiness remains
unverified. See [resource measurements](docs/security-evaluation.md#local-resource-measurement).

## Limitations

* **Only the gateway and the staging folder are covered.** USB drives, email, the clipboard, cloud sync and other applications
  are not monitored. A file copied anywhere other than the staging folder is not seen.
* **Byte-level detection has format limits.** V4 and later inspect supported Base64 up to two levels. V6 adds
  limited text and ZIP views. BOM-less UTF-16, wrapped hex and Base32, unsupported compression, and transformations
  inside v6 views remain outside coverage. Recognized unsupported ZIPs fail closed. See the
  [detection specification](docs/detection-spec.md#bounded-transformed-views-rs-policy-v6).
* **Shifted and edited copies may be missed.** Fixed blocks depend on alignment. FastCDC depends on cut points.
  Winnowing uses unnormalized bytes and requires sufficient coverage and distinct fingerprints. Backfill requires the
  original bytes because the protected registry retains fingerprints.
* **Canaries require the exact token.** The active policy determines which decoded views are searched. Retyped or split
  tokens, screenshots and unsupported formats remain outside coverage. Revoke a token after exposure.
  See [canary limits](docs/canary-tokens.md#limitations).
* **Content defined scanning costs CPU.** The chunker is pure Python: about 1.7 seconds for a 1 MiB upload on 0.15 CPU, against
  0.4 seconds or less for inputs up to 64 KiB. Under `rs-policy-v4` the decode layer adds about 0.4 to 4 seconds for 1 MiB of
  base64 at that size, and a 1 MiB file built to produce the most decoded segments (base64 alphabet noise in 32 character runs) is
  estimated at 9 seconds with the two seed assets and 12 seconds with a registry of about 1,700 assets. A scan under that load
  uses about 65 MiB of memory per MiB of upload, so the upload cap is 1 MiB by default and cannot exceed 2 MiB; two uploads are
  processed at a time and a third is refused at once with 503 and `Retry-After`. The visitor upload
  limit of 64 KiB bounds a visitor's worst case at a sixteenth of that. See the
  [scan time measurements](docs/detection-spec.md#scan-time-under-rs-policy-v4).
* **One worker.** Rate limits, processing slots and audit ordering assume a single process.
* **Free tier hosting.** The service sleeps when idle, so the first request waits for a cold start. File checkpoints live on the
  container's disk and are lost on every restart. Signed tree heads are in the database and survive, but a rollback that removes
  them too is noticed only by someone who kept an earlier head: the browser tab or the witness script.
* **The signing key is on the host.** Whoever holds it can sign any tree head. The log shows that recorded events were not
  changed later; it does not show that every action was recorded.
* **Shared networks share a limit.** A classroom behind one NAT shares one client bucket of 15 sign-ins a minute.

## Tech stack

| Area | Technology |
|---|---|
| Backend | Python 3.12 and 3.13, FastAPI, Pydantic, SQLAlchemy, Alembic, Uvicorn |
| Security | `hashlib` SHA-256, HMAC SHA-256 audit chain, Ed25519 signed tree heads (`cryptography`), Argon2id (`argon2-cffi`), enforced CSP |
| Database | SQLite locally, PostgreSQL (Neon) when hosted, via `psycopg` |
| Frontend | React 19, React Router, TypeScript, Vite, Lucide icons |
| Frontend tests | Vitest, Testing Library, jsdom, axe-core, Playwright (browser suite), Prettier |
| Staging agent | Python standard library only |
| Delivery | Docker, Render (free tier), GitHub Actions |

Exact versions are pinned in `backend/requirements.lock`, `backend/requirements-dev.lock` and `frontend/package-lock.json`.
The Python lock files carry SHA-256 hashes for every package, so an install refuses a changed or unlisted file.

## Project structure

```text
rootsentinel-dlp/
  agent/          staging agent
    rootsentinel_agent/
    tests/
  backend/        gateway API
    app/
    migrations/
    tests/
  docker/         container entrypoint
  docs/           specifications, screenshots and verification evidence
    evidence/
    screenshots/
  fixtures/       synthetic test fixture manifests
  frontend/       React workspace
    public/
    src/
  scripts/        demos, smoke test, browser checks, publication audit
  Dockerfile
  render.yaml
```

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/architecture.md) | Components, trust boundaries, detection and policy contract |
| [Threat model](docs/threat-model.md) | Abuse cases, controls, tests and residual risk |
| [Visitor mode](docs/visitor-mode.md) | Sandboxed visitor sessions, route allowlist, caps and audit arithmetic |
| [Cryptographic spec](docs/cryptographic-spec.md) | Hash profile, block layout, Merkle trees |
| [Detection spec](docs/detection-spec.md) | Matching rules and the misses we test for |
| [Security evaluation](docs/security-evaluation.md) | Synthetic corpus, metrics, latency and audit tamper demonstration |
| [Policy spec](docs/policy-spec.md) | Versioned policies and thresholds |
| [Canary tokens](docs/canary-tokens.md) | Honeytokens: user guide, what is stored, limitations |
| [Transfer spec](docs/transfer-spec.md) | Snapshot, release and transfer states |
| [Audit spec](docs/audit-spec.md) | HMAC chain, keys, checkpoints and the transparency log |
| [Staging spec](docs/staging-spec.md) | Agent behaviour, provisioning and crash recovery |
| [Authentication](docs/authentication.md) | Sessions, roles, CSRF and throttling |
| [API](docs/api.md) | REST contract ([OpenAPI](docs/openapi.json)) |
| [Database](docs/database.md) | Schema and migrations |
| [Frontend](docs/frontend.md) | Routes, design tokens, interaction and the guided demo |
| [Deployment](docs/deployment.md) | Local operation and the hosted demo |
| [Demo runbook](docs/demo-runbook.md) | Classroom walkthrough, hosting budget and fallbacks |
| [Developer guide](docs/developer-guide.md) | Toolchain, storage rules, repository rules |
| [Testing](docs/testing.md) | Test levels, CI jobs and scanners |
| [CI security scanning](docs/ci-security-scanning.md) | Scanners in CI: placement, thresholds, suppressions, override process |
| [Requirements](docs/requirements.md) | Course requirements and traceability |
| [Research](docs/research.md) | References |
| [Verification evidence](docs/evidence/README.md) | Measured results, test and scanner records |

## Team

CS-3002 Information Security, FAST-NUCES Islamabad. Topic 3 covers source-code transfer protection and integrity verification.
The team confirmed the following completed responsibilities.

### Usman Ibrahim (24i-2038)

Team Leader and Core Systems Developer

- Project leadership and system architecture.
- Core backend and database integration.
- SHA-256 fingerprinting and Merkle integrity verification.
- Gateway enforcement and secure file release.
- Local staging-directory agent.
- Authentication and authorization.
- Audit integrity, transparency and HMAC receipts.
- WebSocket live feed.
- Backend security and reliability testing.
- CI/CD, deployment and final system integration.

### Alishba Inam (24i-2036)

Lead Frontend and Security Evaluation Developer

- Frontend design and implementation.
- Responsive dark glassmorphism interface.
- Animations and interactive cryptographic visualizations.
- Winnowing fingerprint detection and policy v5.
- Empirical security evaluation and comparative charts.
- ECS audit export.
- Frontend, accessibility and production UI testing.
- Responsive login and visitor quota corrections.
- Technical documentation and demonstration preparation.

### Amna Zainab (24i-2085)

Documentation and Quality Assurance Contributor

- Requirements analysis and deliverable verification.
- Technical report preparation and proofreading.
- User guidance and onboarding documentation.
- Supporting functional testing.
- Screenshot and demonstration evidence organization.
- References and bibliography review.
- Presentation content and academic preparation.
- Final submission package review.

## License

All rights reserved.
