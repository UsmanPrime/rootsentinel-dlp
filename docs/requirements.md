# Instructor requirements and traceability

RootSentinel DLP completed Topic 3, covering source-code transfer protection and
integrity verification. The traceability table uses paragraph indices from
`Project_Overview_and_Deliverables.docx` (O) and `Project_Topic_Guide.docx` (T),
counting blank paragraphs. The instructor documents are held separately.

| Document | SHA-256 |
|---|---|
| O | `6ce519febd203a89f5e50632edb678d6161e2aab1bdb1cc61aec0516d1784e47` |
| T | `a60dff190d637b4e5bb780a91ffcb892cc3a06d3e4ea9bfd2174fb8515004aa7` |

## Mandatory administrative rules

- O P5: exactly three members; one- and two-person groups are not allowed.
- O P6 to P8: first-come topic reservation; no duplicate topic within a section;
  changing another group's entry incurs a penalty of two absolute marks.
- O P34: **"Update the Topic Selection Sheet with your GitHub repository link and
  hosted project URL. No submission is required on GCR."**
- O P35: a thorough technical PDF covering architecture, threat model, library
  choices, implementation hurdles and security analysis belongs on GitHub with
  deployable code.
- O P36: PPTX/PDF presentation; direct reading from slides is prohibited and heavily penalized.
- O P37: live demonstration of the deployed web application with real inputs.
- O P38: mandatory Q&A participation and targeted technical questions for the
  group presenting immediately afterward.

[Designated Topic Selection Sheet](https://docs.google.com/spreadsheets/d/1DMW-z8OS7DDUZSGB8PtRbnAUT-8Aa6P75jC5kcHvPU8/edit?usp=sharing).
The team still needs to verify the reservation and enter the repository and hosted links.

## Traceability

| ID | Source | Requirement | Status and evidence |
|---|---|---|---|
| C01 | O P5 | Three students | Usman Ibrahim (24i-2038), Team Leader and Core Systems Developer. Alishba Inam (24i-2036), Lead Frontend and Security Evaluation Developer. Amna Zainab (24i-2085), Documentation and Quality Assurance Contributor. See the confirmed [completed responsibilities](../README.md#team). |
| C02 | O P6 to P8 | Valid reservation | Team checks its sheet entry; pending |
| C03 | T P13 | SHA-256 and block fingerprints | Implemented: `backend/app/crypto`, `backend/app/detection.py`; tests `test_crypto.py`, `test_detection_policy.py` |
| C04 | T P13 | Merkle integrity/proofs | Implemented: [cryptographic spec](cryptographic-spec.md), Merkle explorer in the workspace |
| C05 | T P14 | Detect/block unauthorized source transfers | Implemented: controlled release ([transfer spec](transfer-spec.md), `test_gateway.py`) and staging agent ([staging spec](staging-spec.md)) |
| C06 | T P15 | Staging-directory gateway scenario | Windows-primary agent with Linux CI proof ([staging spec](staging-spec.md), [Phase 05 evidence](evidence/phase-05.md)) |
| C07 | O P13 | Established cryptographic libraries | Python `hashlib` and `hmac`, Argon2id via `argon2-cffi`, and Ed25519 via `cryptography`. See the [cryptographic](cryptographic-spec.md) and [audit](audit-spec.md) specifications. |
| C08 | O P14 | Key generation/distribution/storage/revocation | Audit keyring generation and rotation (`python -m app.audit_keys init` / `rotate`, old verification keys kept), private-file checks, hosted distribution as a platform secret file ([deployment](deployment.md)); session revocation ([authentication](authentication.md)); key compromise handling is a manual procedure ([audit spec](audit-spec.md)) |
| C09 | O P15 | Explicit threat model | [Threat model](threat-model.md) |
| C10 | O P17 | Modular architecture | Detection, policy and enforcement are separate modules (`detection.py`, `policy.py`, `transfers.py`) plus the separate agent ([architecture](architecture.md)) |
| C11 | O P18 | Data/protocol diagrams | TLS and plaintext boundaries, flow and sequence diagrams ([architecture](architecture.md)) |
| C12 | O P19 | Secure integration | Bounded crypto and proof validation; authenticated single-use release gateway ([transfer spec](transfer-spec.md)) |
| C13 | O P21 to P22 | End-to-end responsive full stack | React workspace ([frontend](frontend.md)), deployed at https://rootsentinel-dlp.onrender.com |
| C14 | O P23 | Onboarding/tooltips | Guided synthetic walkthrough at `/guide` and a skippable first-run tour ([frontend](frontend.md)) |
| C15 | O P24 | API, secure sessions, persistence | REST API ([api](api.md), [OpenAPI](openapi.json)), server sessions ([authentication](authentication.md)), SQLite and PostgreSQL persistence ([database](database.md)) |
| C16 | O P26 | GitHub source and README | The original release `63800af` passed [all nine CI jobs](https://github.com/UsmanPrime/rootsentinel-dlp/actions/runs/46238036583). [PR #20](https://github.com/UsmanPrime/rootsentinel-dlp/pull/20) published the academic report to main. The v6 milestone awaits integration CI. |
| C17 | O P27 | Free public hosting | [Hosted application](https://rootsentinel-dlp.onrender.com/) on Render with Neon PostgreSQL. See the [deployment verification](../README.md#testing) and [deployment guide](deployment.md). |
| C18 | O P28 | REST and WebSocket integration | Versioned [REST API](api.md) and [authenticated WebSocket feed](api.md#live-feed). |
| C19 | O P30 | Attack surface mapping | [Threat model](threat-model.md) tables per boundary |
| C20 | O P31 | Empirical attacks and mitigations | Tested: proof corruption, forged and replayed release, CSRF, Origin and Host, session handling, rate limits, client IP spoofing, audit tampering ([testing](testing.md), [quality review](evidence/quality-review.md)) |
| C21 | O P32 | Security and usability evaluation | [Original benchmark, independent v6 pilot and local resource measurement](security-evaluation.md), [historical hosted measurements](evidence/phase-06a.md), and automated accessibility checks in the [quality review](evidence/quality-review.md). The evaluation included no user usability study. |
| C22 | O P34 | Sheet submission; no GCR | Team action; pending |
| C23 | O P35 | Technical PDF | [Published technical report](academic/RootSentinel_DLP_Technical_Report.pdf) records the original release and benchmark. |
| C24 | O P36 | Presentation and delivery | The academic package includes the 43-slide deck and rehearsal guide. The classroom presentation remains pending. |
| C25 | O P37 | Deployed live demonstration | The hosted application and demonstration materials are ready. The live classroom demonstration with real inputs remains pending. |
| C26 | O P38 | Q&A and peer interrogation | The viva materials include adaptable technical questions. Participate in Q&A and ask the next presenting group targeted questions in class. |

## Implementation scope

The fixed-block SHA-256 and Merkle core, asset registry, versioned policies, gateway and staging agent are implemented.
The release also includes FastCDC, canaries, bounded base64 inspection, opt-in Winnowing under policy v5, transfer
receipts, audit transparency and a synthetic visitor sandbox. See the [product overview](../README.md#features) and
[threat model](threat-model.md). The Python staging agent controls delivery through its outbound directory.

The v6 milestone aligns gateway demonstration uploads with their registered
synthetic seeds and adds opt-in UTF-16 and CRLF normalization, strict whole-input
hex and Base32 inspection, and bounded single-level ZIP inspection. These checks
retain the original upload and the same release authorization. The offline
pilot measures 18/18 protected detections compared with 8/18 under v4 and v5,
with zero false positives among six benign controls. The live policy remains
unchanged. See the [v6 policy](policy-spec.md#rs-policy-v6).

## Classroom and submission actions

The owner publishes the repository and technical PDF with deployable source. The team updates its entry in the Topic
Selection Sheet with the GitHub repository and hosted application URLs. The brief specifies no GCR submission.

The team presents without reading directly from the slides, demonstrates the deployed application live with real
inputs, participates in Q&A and asks the next presenting group targeted technical questions. The academic package
contains the presentation, demonstration guide and viva preparation.
