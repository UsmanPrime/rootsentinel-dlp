<img src="frontend/public/favicon.svg" alt="RootSentinel logo" width="64" align="right">

# RootSentinel DLP

RootSentinel DLP checks files before they leave a controlled gateway. It compares each file with a list of protected files. A file that contains protected content is stopped. A file that passes can be released once, and every step is recorded.

[Live application](https://rootsentinel-dlp.onrender.com/) | [Technical report of the academic release](docs/academic/RootSentinel_DLP_Technical_Report.pdf) | [Results and limits](docs/enterprise/RESULTS.md) | [Threat model](docs/threat-model.md)

[![CI](https://github.com/UsmanPrime/rootsentinel-dlp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/UsmanPrime/rootsentinel-dlp/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776ab)](backend/requirements.lock)
[![React](https://img.shields.io/badge/react-19-61dafb)](frontend/package.json)

![RootSentinel security overview](docs/screenshots/overview-1440.png)

## What runs where

The `main` branch holds one product. It has a gateway, and further services for organizations with several users. The academic release was the first version, a course project for CS-3002 Information Security. The organization services were added later.

| | Gateway | Organization services |
|---|---|---|
| In `main` | Yes | Yes |
| On the live site | **Runs, with rule set `rs-policy-v4`** | Not deployed |
| Users | One workspace with accounts and synthetic visitors | Separate organizations with an external sign in |
| Rule sets | `rs-policy-v1` to `rs-policy-v8`. V7 and v8 are off by default | Their own inspection profiles. `rs-enterprise-structured-v2` is off by default |
| Release | Single use, with a signed audit log | Also needs an answer from an independent witness |
| Status | Live demo | Tested on one computer and in CI. See [status](docs/enterprise/STATE.md) |

A merge to `main` deploys the live site after the checks pass. Rule sets v7 and v8 cannot be selected unless the setting `ROOTSENTINEL_ENTERPRISE_DETECTION_ENABLED` is on. It is off by default. The [health page](https://rootsentinel-dlp.onrender.com/health) shows the commit that is running.

## The problem

Source code and documents are easy to copy. A person can rename a file, cut out a part, put it in a ZIP file or encode it as text. A check of the file name or of one hash misses all of these copies.

A second problem comes after the check. If the file can change between the check and the delivery, or if one approval can be used twice, the check has little value. RootSentinel therefore treats the check and the release as two separate steps.

## How it works

1. An administrator registers protected files. The gateway stores fingerprints of them and not the files.
2. A user uploads a file in the browser, or the staging agent takes it from a folder.
3. The gateway keeps a fixed copy and compares it with the fingerprints. The active rule set decides which methods are used.
4. The answer is ALLOW, BLOCK or "could not be checked". Only ALLOW makes a release possible. The other two never deliver the file.
5. The owner asks for the release. The gateway checks the user, the time limit, the rules and the stored copy again. Then it sends the same bytes once.
6. Each decision and each release becomes an event in a protected log.

### System overview

The dashed parts are in the repository, but the live site does not run them.

```mermaid
flowchart TB
  U["User in a browser"] --> G
  A["Staging agent"] --> G["Gateway: sign in, limits, fixed copy"]
  G --> D["Detection with the active rule set"]
  F[("Fingerprints of protected files")] --> D
  D --> P["Decision"]
  P -->|"BLOCK"| I["Incident for the analyst"]
  P -->|"ALLOW"| R["Separate release step"]
  R --> O["The checked bytes, once"]
  P --> L[("Audit log")]
  R --> L
  L --> H["Signed state of the log"]
  D -.-> X["Isolated reader for Word, PDF and PNG"]
  T["Tenant service with its own workers"] -.-> D
  T -.-> R
  R -.-> W["Independent witness"]
  R -.-> C["Browser, mail, cloud and Windows routes"]
  classDef enterprise stroke-dasharray: 5 5
  class X,T,W,C enterprise
```

### Path of one file from upload to release

```mermaid
sequenceDiagram
  autonumber
  participant U as User or agent
  participant G as Gateway
  participant D as Detection
  participant L as Audit log
  participant W as Witness (not on the live site)
  U->>G: Upload the file
  G->>G: Check the session and the size, keep a fixed copy
  G->>D: Compare with the protected fingerprints
  alt Protected content found
    D-->>G: BLOCK
    G->>L: Record the decision and open an incident
    G-->>U: Blocked, no file content
  else The file could not be checked completely
    D-->>G: No decision
    G->>L: Record the reason
    G-->>U: Held, no file content
  else Nothing found
    D-->>G: ALLOW
    G->>L: Record the decision
    U->>G: Ask for the release
    G->>G: Check owner, time, rules and copy again
    G->>L: Record the start of the release and use it up
    opt With a witness
      G->>W: Send the signed state of the log
      W-->>G: Confirm it
    end
    G-->>U: The same bytes, once
  end
```

### Two person approval

This belongs to the organization services, which are not deployed. One administrator cannot switch release on or off alone.

```mermaid
sequenceDiagram
  autonumber
  participant A as Administrator 1
  participant S as Tenant service
  participant B as Administrator 2
  A->>S: Propose to allow or to hold release
  S->>S: Record the proposal
  A->>S: Try to approve this proposal
  S-->>A: Refused
  B->>S: Open the page
  S-->>B: Show the proposal and all recent changes
  alt A protected file, member or inspection changed after a proposal to allow
    B->>S: Approve
    S-->>B: Refused, a new proposal is needed
  else Nothing changed
    B->>S: Approve
    S->>S: Record the new policy revision
    S-->>B: The policy is active
  end
```

Two accounts do not prove two people. The organization has to give each person one account.

### Trust boundaries

```mermaid
flowchart TB
  subgraph outside["Not trusted"]
    U["Browser, agent and uploaded files"]
    N["Network"]
  end
  subgraph gateway["Trusted: gateway or tenant service"]
    G["Sign in, limits and decisions"]
    R["Release"]
    K["Signing and audit keys"]
  end
  subgraph reader["Isolated: document reader"]
    X["Container without network, with limits for time and memory"]
  end
  subgraph data["Trusted storage"]
    D[("Database")]
    S[("Fixed copies of uploads")]
  end
  subgraph other["Run by somebody else"]
    W["Independent witness"]
    P["Identity provider"]
  end
  U --> N --> G
  G -->|"file bytes"| X
  X -->|"text only"| G
  G --> D
  G --> S
  S --> R
  K --> R
  R -->|"signed state of the log"| W
  P -->|"signed identity"| G
  R -->|"allowed bytes"| N
```

The live site does not use the document reader, the witness or an identity provider. Whoever controls the server and its keys is trusted. The witness makes later changes of the log visible, but it cannot show an action that was never recorded.

## Features

### Gateway

* **Exact and partial copies.** SHA-256 of the whole file and of each block of 1 KiB, and chunks that follow the content (FastCDC). See the [detection spec](docs/detection-spec.md).
* **Excerpts.** Rule set v5 adds Winnowing, which finds passages that the block methods miss.
* **Encoded copies.** Rule set v4 decodes Base64. The opt-in rule set v6 adds UTF-16, hexadecimal, Base32 and ZIP files. See the [policy spec](docs/policy-spec.md).
* **Canary tokens.** A secret marker in a decoy document. A file with an active marker is always blocked. See [canary tokens](docs/canary-tokens.md).
* **Merkle proofs.** The Merkle explorer shows how one block belongs to a file. See the [cryptographic spec](docs/cryptographic-spec.md).
* **Single use release.** Many requests at the same time still give one delivery. See the [transfer spec](docs/transfer-spec.md).
* **Audit log.** An HMAC chain and an Ed25519 signed Merkle log. A separate script can check it from outside. See the [audit spec](docs/audit-spec.md).
* **Staging agent.** It watches one folder and continues safely after a crash. See the [staging spec](docs/staging-spec.md).
* **Workspace.** Incidents, evidence, receipts, live events, an export for other tools and a [visitor mode](docs/visitor-mode.md) with synthetic files.

### Later additions

These are in `main`. The live site does not use them.

* **Rule sets v7 and v8.** Archives inside archives, more encodings, divided canary tokens and renamed Python source.
* **Document reader.** Text from Word, PDF and PNG files, read in a container without network access.
* **Organizations.** Each tenant has its own rows in PostgreSQL, protected by row security. Users sign in through OIDC.
* **Two person approval** for the release policy, and a permanent list of administrator actions.
* **Witnessed release.** Nothing is delivered before an independent service has confirmed the state of the log.
* **Delivery routes** for a managed browser, one mail relay, cloud storage and a Windows pickup service.
* **Operations.** Images, a Compose file, backup and restore scripts and extra CI jobs. See [operations](docs/enterprise/OPERATIONS.md).

## Screenshots

These pictures show the academic release.

| | |
|---|---|
| ![Transfer gateway with drag and drop upload](docs/screenshots/transfer-gateway-1440.png) | ![A blocked transfer explaining why](docs/screenshots/partial-match-1440.png) |
| Upload a file and check its details first. | A blocked file with the matching blocks. |
| ![Incident with analyst note](docs/screenshots/incident-1440.png) | ![Merkle explorer previewing a proof path](docs/screenshots/merkle-explorer-1440.png) |
| An incident with its evidence and history. | The proof path of one block. |
| ![Audit chain verification](docs/screenshots/audit-1440.png) | ![Security evaluation charts and measured policy results](docs/screenshots/evaluation-1440.png) |
| The check of the audit log. | The measured results of the first evaluation. |

## How to run it

You need Windows PowerShell, Python 3.12 or 3.13 and Node 22.12 or later (below 25). Run the commands in the root of the repository.

**Demo.** The first block installs the packages. The last line starts a temporary gateway with new keys, sends synthetic files through the agent, checks every result and deletes everything again.

```powershell
py -3.13 -m venv "$env:LOCALAPPDATA\RootSentinel\venvs\phase02"
$py = "$env:LOCALAPPDATA\RootSentinel\venvs\phase02\Scripts\python.exe"
& $py -m pip install -r backend\requirements-dev.lock
& $py -B scripts\demo_agent.py
```

**Backend and agent tests.**

```powershell
$rsTestRoot = "$env:LOCALAPPDATA\RootSentinel\pytest-tmp"
New-Item -ItemType Directory -Force $rsTestRoot | Out-Null
Push-Location backend
& $py -m pytest --basetemp "$rsTestRoot\backend"
Pop-Location
Push-Location agent
& $py -m pytest -p no:cacheprovider --basetemp "$rsTestRoot\agent"
Pop-Location
```

**Frontend tests and build.**

```powershell
Push-Location frontend
npm.cmd ci --ignore-scripts --no-audit --no-fund
npm.cmd run typecheck
npm.cmd run format:check
npm.cmd test
npm.cmd run build
Pop-Location
```

To use the workspace in a browser, follow [local operation](docs/deployment.md). It explains the settings, the keys and the first account. The [developer guide](docs/developer-guide.md) has more about the tools.

**Organization services.** They are not needed for the steps above. They need PostgreSQL 17, a private configuration outside the repository and images that are named by digest. Start with [operations](docs/enterprise/OPERATIONS.md).

## Testing

### Academic release

The [CI run of the final release](https://github.com/UsmanPrime/rootsentinel-dlp/actions/runs/46238036583) passed all nine jobs for commit `63800af`.

| Tests | Result |
|---|---|
| Backend with SQLite, Python 3.12 and 3.13 | 1,272 passed, 3 skipped on each |
| Backend with PostgreSQL 17 | 2,093 passed, 3 skipped |
| Staging agent | 107 passed, 2 skipped in each of three jobs |
| Frontend | 104 passed |

The [first evaluation](docs/security-evaluation.md) used 79 synthetic cases, and a separate pilot used 24. In the pilot v4 and v5 blocked 8 of 18 protected files each, and v6 blocked 18 of 18. The [health page](https://rootsentinel-dlp.onrender.com/health) of the live site shows the commit that is running.

### Later work

| Tests | Date | Result |
|---|---|---|
| Complete backend suite on Linux, SQLite and PostgreSQL 17, run in groups | 27 December 2026 | 3,615 passed, 100 skipped |
| Frontend | 27 December 2026 | 187 passed with one worker. With all workers two tests reached their time limit |

A blind accuracy test followed on 27 December 2026. The plan, the files and the code were fixed before the test, and each rule set ran once. It used 1,380 protected files in 23 groups and 645 ordinary files.

| Rule set | Caught | Held | Missed | Caught in percent | Ordinary files blocked | Ordinary files held |
|---|---|---|---|---|---|---|
| v4 | 359 | 0 | 1,021 | 26.0 | 1 | 0 |
| v7 | 1,179 | 4 | 197 | 85.4 | 1 | 19 |
| v8 | 1,273 | 11 | 96 | 92.2 | 1 | 19 |
| structured v2 | 1,275 | 38 | 67 | 92.4 | 1 | 31 |

A held file is not delivered, but it does not count as caught. The total hides weak groups:

| Group below 90 percent | v7 | v8 | structured v2 |
|---|---|---|---|
| Text in PNG pictures | 28.3 | 28.3 | 28.3 |
| Base64 inside another file or archive | 65.0 | 65.0 | 65.0 |
| Hexadecimal or Base32 inside other text | 76.7 | 76.7 | 83.3 |
| Base64 inside other text | 85.0 | 85.0 | 85.0 |
| Renamed Python inside other text | not claimed | 75.0 | 75.0 |

V4 claims only six of the groups. Two of them are below 90 percent: shifted copies with 65.0 and Base64 inside other text with 70.0.

The files are synthetic and come from one generator, so real files can give other numbers. The [results page](docs/enterprise/RESULTS.md) has the intervals, the causes, and the tests of speed, recovery, connectors and release races.

## Limitations

* **Only the gateway, the agent folder and the configured routes are covered.** USB drives, the clipboard and other programs are not watched. A file that is copied in another way is not seen.
* **Detection is not complete.** Encoded values and Python source in indented lines are not recognized. Most text in pictures is missed too. The [policy spec](docs/policy-spec.md#known-limits-of-v7-and-v8) lists more.
* **Ordinary files can be held.** V7 and v8 held 2.9 percent of the ordinary files in the blind test, and the structured inspection held 4.8 percent.
* **The live site is a demo.** It runs one process on a free plan, sleeps when nobody uses it, and is meant for synthetic files.
* **Large files take time.** The hosted image needed 2.9 seconds in the middle case for a file of 1 MB on 0.15 CPU, with one user.
* **The organization services have open points.** No outside key service, cloud account, mail provider or identity provider has been tested. There was no 24 hour test. See [status](docs/enterprise/STATE.md).

## Who built what

The table follows the authors of the commits.

| Area | Usman Ibrahim | Alishba Inam |
|---|---|---|
| Detection | Fixed blocks, Merkle core, content defined chunks, canary tokens, Base64 (v4), v6 and the inspection contract | Winnowing (v5), rule sets v7 and v8, document reader, native chunking and the accuracy fixes |
| Gateway and release | Registry, rules, single use release, audit log, receipts, sign in, visitor mode and live events | Audit export for other tools and streaming intake |
| Interface | First workspace, Merkle explorer and guided demo | Redesign, evidence views, evaluation page, sign in fixes, enterprise workspace and the browser extension |
| Agent and hosting | Staging agent, container, deployment and CI with its scanners | |
| Enterprise services | Tenant service with its structured inspection, row security, witnessed release, delivery routes, images, backup scripts and operations | Workspace for these services |
| Evaluation and documents | Specifications, operations and result pages | Offline evaluation, 34 case regression set and the final release documents |

### Team

CS-3002 Information Security, FAST-NUCES Islamabad. Topic 3: source code transfer protection and integrity verification.

* Usman Ibrahim (24i-2038), Team Leader and Core Systems Developer
* Alishba Inam (24i-2036), Lead Frontend and Security Evaluation Developer
* Amna Zainab (24i-2085), Documentation and Quality Assurance Contributor. This work covered requirements, the technical report, user guidance and the presentation. It is recorded in the [requirements](docs/requirements.md) and has no commits of its own.

## Technology

| Area | Used |
|---|---|
| Backend | Python, FastAPI, Pydantic, SQLAlchemy, Alembic |
| Security | SHA-256, HMAC, Ed25519, Argon2id, content security policy |
| Database | SQLite for local work, PostgreSQL when hosted |
| Frontend | React 19, TypeScript, Vite, Vitest, Playwright |
| Enterprise additions | PostgreSQL row security, Redis Streams, OIDC, pypdf, Tesseract, optional Rust module for chunking |
| Delivery | Docker, Render, GitHub Actions |

The lock files fix the exact versions, and the Python lock files also contain the hashes of the packages.

## Documentation

| Topic | Pages |
|---|---|
| Design | [Architecture](docs/architecture.md), [threat model](docs/threat-model.md), [database](docs/database.md), [API](docs/api.md) with [OpenAPI](docs/openapi.json) |
| Detection | [Detection](docs/detection-spec.md), [policies](docs/policy-spec.md), [canary tokens](docs/canary-tokens.md), [cryptography](docs/cryptographic-spec.md) |
| Transfer and audit | [Transfers](docs/transfer-spec.md), [audit](docs/audit-spec.md), [authentication](docs/authentication.md), [staging agent](docs/staging-spec.md), [visitor mode](docs/visitor-mode.md) |
| Work with the project | [Developer guide](docs/developer-guide.md), [testing](docs/testing.md), [scanners](docs/ci-security-scanning.md), [frontend](docs/frontend.md), [deployment](docs/deployment.md), [demo](docs/demo-runbook.md) |
| Records of the academic release | [Evaluation](docs/security-evaluation.md), [verification records](docs/evidence/README.md), [requirements](docs/requirements.md), [references](docs/research.md) |
| Enterprise | [Status](docs/enterprise/STATE.md), [results](docs/enterprise/RESULTS.md), [roadmap](docs/enterprise/ROADMAP.md), [operations](docs/enterprise/OPERATIONS.md) |

The technical report and the records in `docs/evidence` describe the academic release. They do not describe the present code.

## License

All rights reserved.
