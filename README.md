# RootSentinel DLP

Hash-based data loss prevention: a gateway that stops protected source code from leaving through a controlled transfer path.

[![CI](https://github.com/UsmanPrime/rootsentinel-dlp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/UsmanPrime/rootsentinel-dlp/actions/workflows/ci.yml)
[![Live demo](https://img.shields.io/badge/live%20demo-rootsentinel--dlp.onrender.com-2b6cb0)](https://rootsentinel-dlp.onrender.com)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab)](backend/requirements.lock)
[![React](https://img.shields.io/badge/react-19-61dafb)](frontend/package.json)

![RootSentinel security overview](docs/screenshots/overview-1440.png)

**Live demo:** https://rootsentinel-dlp.onrender.com. Access is for presenters only: every account is created by the team, and
there is no visitor sign-up. The first load after idle takes about a minute on the free tier (measured; see the verification
evidence linked under [Documentation](#documentation)).

## What it does

An employee who wants to send a file out drops it into a staging folder. A small agent on their machine picks the file up
and sends it to the RootSentinel gateway. The gateway hashes the whole file with SHA-256 and every 1 KiB block of it, then
looks those hashes up in a registry of protected corporate code. If enough protected bytes match, the verdict is BLOCK: the
agent moves the file to quarantine and the gateway opens an incident for an analyst. If nothing protected matches, the verdict
is ALLOW, and the gateway releases the exact bytes it checked, once, to the employee's outbound folder.

## Screenshots

| | |
|---|---|
| ![Transfer gateway with drag and drop upload](docs/screenshots/transfer-gateway-1440.png) | ![A blocked transfer explaining why](docs/screenshots/partial-match-1440.png) |
| Submit a file by drag and drop; the details and the label sent are shown before evaluation. | Every verdict explains itself: the matched asset, bytes, blocks, share of the file and the policy threshold. |
| ![Incident with analyst note](docs/screenshots/incident-1440.png) | ![Merkle explorer previewing a proof path](docs/screenshots/merkle-explorer-1440.png) |
| Each BLOCK opens an incident with its evidence and an audited investigation timeline. | The Merkle explorer previews a block's proof path on hover or keyboard focus. |
| ![Audit chain verification](docs/screenshots/audit-1440.png) | ![Mobile overview](docs/screenshots/overview-375.png) ![Mobile verdict](docs/screenshots/blocked-transfer-375.png) |
| The audit page verifies the HMAC chain and retains checkpoints. | The workspace works down to phone width. |

## How it works

```mermaid
flowchart LR
  S["Staging folder"] --> A["Staging agent"]
  A -->|"upload over HTTPS"| I["Gateway intake: session, limits, frozen snapshot"]
  R[("Protected asset registry")] --> D
  I --> D["Detection: SHA-256 of the file and of each 1 KiB block"]
  D --> P["Versioned policy"]
  P -->|"ALLOW"| L["Single use release of the checked bytes"]
  L --> O["Outbound folder"]
  P -->|"BLOCK"| Q["Quarantine and incident"]
  P --> U[("HMAC audit chain")]
  L --> U
  Q --> W["SOC workspace"]
  U --> W
```

One blocked and one allowed transfer, from the agent's side:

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
  G->>P: Hash the file and each 1 KiB block, look them up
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
* **Content defined chunks for shifted copies.** A second detection profile, `rs-cdc-gear-v1`, cuts files where their content
  says so (FastCDC with a gear table derived from SHA-256), so a copy with bytes added or removed in front still shares
  chunks with the original. Policy rule set `rs-policy-v2` evaluates both profiles and blocks at 2,048 shared bytes by
  default; rule set `rs-policy-v1` keeps the earlier behaviour unchanged. The hosted demo starts on `rs-policy-v4`, which is v2 plus canary
  tokens plus a decode layer for base64; an administrator chooses the rule set on the Policies page. See the [policy spec](docs/policy-spec.md).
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
* **Merkle explorer.** Each registered asset version has a Merkle tree over its blocks. The integrity page draws the tree,
  previews a block's proof path, and verifies inclusion proofs for original and tampered blocks.
* **Role based workspace.** A React interface for three roles: ADMIN manages protected assets and policies, ANALYST
  investigates, EMPLOYEE submits and releases their own transfers. A short tour, which can be skipped and replayed, shows
  where everything lives.
* **Hosted demo.** One Docker image serves the API and the built frontend from the same origin on Render, with PostgreSQL on
  Neon. See [deployment](docs/deployment.md).

## Security design

These rules hold locally and on the hosted demo, and tests cover each one.

* **An ALLOW is not a release credential.** Release is a separate request. The gateway checks the session, the owner, the
  snapshot, and the current policy and registry versions again before it sends a byte.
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
py -3.13 -m venv "$env:LOCALAPPDATA\RootSentinel\venvs\backend"
$py = "$env:LOCALAPPDATA\RootSentinel\venvs\backend\Scripts\python.exe"
& $py -m pip install -r backend\requirements-dev.lock
Push-Location backend; & $py -m pytest; Pop-Location
```

End to end demo of the staging agent. It starts a throwaway gateway with generated keys and accounts, runs the agent against
synthetic files, checks every outcome and deletes everything afterwards:

```powershell
& $py -B scripts\demo_agent.py
Push-Location agent; & $py -m pytest -p no:cacheprovider; Pop-Location
```

Frontend checks and production build:

```powershell
Push-Location frontend
npm ci --ignore-scripts --no-audit --no-fund
npm run typecheck
npm run format:check
npm test
npm run build
Pop-Location
```

To use the full workspace in a browser against your own local gateway, follow [docs/deployment.md](docs/deployment.md). It
needs an audit key and an admin account, whose password you type at a hidden prompt. Keep runtime data outside the repository
and outside OneDrive; the [developer guide](docs/developer-guide.md) explains why. If pytest reports "Access is denied" on a
`pytest-of-<user>` folder in `%TEMP%`, add `--basetemp` with another folder, as the developer guide describes.

## Testing

The tests check the security rules above from both sides: what must work and what must be refused. An authorization matrix
reads every route from the OpenAPI document and calls it as an anonymous visitor, an employee, an analyst and an admin, with
and without the CSRF token, from a foreign Origin and with a foreign Host. Other tests cover replayed, expired and stale
releases, a dozen releases racing for one transfer, tampered audit events and checkpoints, upload size boundaries, refused
file names and content types, links and special files in the staging folder, and crashes at every agent step. The known
detection misses (shifted copies under rule set v1, re-encoded and compressed copies under both) are tests that assert the
miss, next to tests that the same shifted and inserted copies block under rule set v2.

A local Windows run gave:

| Suite | Result |
|---|---|
| Backend (`pytest`) | 809 passed, 2 skipped (cases that need a privilege or platform the account lacks); 94% branch coverage |
| Staging agent (`pytest`) | 104 passed, 3 skipped (Linux only cases); 86% branch coverage |
| Agent end to end demo | 13 of 13 checks passed |
| Frontend (`vitest`) | 55 tests in 7 files passed; type check and format check clean |
| Browser suite (Playwright, real API, enforced CSP) | 39 journey checks and 8 failure path checks passed; axe found no violation on 22 pages; no page overflows at 320 to 1920 px |
| Accessibility audit | axe found no violation in 96 page and width checks; Lighthouse accessibility and best practices 100 on 8 main routes |

GitHub Actions runs 9 jobs on every push, and all 9 must pass before `main` can change:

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

## Limitations

* **Only the gateway and the staging folder are covered.** USB drives, email, the clipboard, cloud sync and other applications
  are not monitored. A file copied anywhere other than the staging folder is not seen.
* **Re-encoded copies are missed, except base64 under `rs-policy-v4`.** CRLF or UTF-16 conversion, compression and every encoding
  other than base64 change the bytes, so neither detection profile finds them. The tests assert these misses. Base64 is decoded only
  under rule set `rs-policy-v4`, to two levels, with the limits in the [detection spec](docs/detection-spec.md#limits-of-the-decode-layer).
  A normalising winnowing profile is planned.
* **Shifted copies are found only under rule set `rs-policy-v2`, and not always.** Under `rs-policy-v1` a one byte insertion at
  the start still hides a file, and the tests still assert that. Under v2 the miss is closed for content that has cut
  points. Repetitive content without one, files of very few chunks, and asset versions registered before the profile
  existed (raw bytes are not stored, so they need a new version) can still be missed.
* **Canary tokens find plain text, and base64 under `rs-policy-v4`.** Content in UTF-16 or another encoding, compressed or archived content, a
  token that was retyped with a mistake, and text in a screenshot are not found, and a token that was seen once should be
  revoked. See the limitations in [canary tokens](docs/canary-tokens.md#limitations).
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
| [Demo runbook](docs/demo-runbook.md) | Keep-alive, budget checks and fallbacks for the grading window |
| [Developer guide](docs/developer-guide.md) | Toolchain, storage rules, repository rules |
| [Testing](docs/testing.md) | Test levels, CI jobs and scanners |
| [CI security scanning](docs/ci-security-scanning.md) | Scanners in CI: placement, thresholds, suppressions, override process |
| [Requirements](docs/requirements.md) | Course requirements and traceability |
| [Research](docs/research.md) | References |
| [Verification evidence](docs/evidence/README.md) | Measured results, test and scanner records |

## Team

Usman Ibrahim, Alishba Inam and Amna Zainab.

CS-3002 Information Security, FAST NUCES Islamabad, Topic 3. Individual contributions are documented in the final report.

## License

No license has been chosen yet; all rights reserved.
