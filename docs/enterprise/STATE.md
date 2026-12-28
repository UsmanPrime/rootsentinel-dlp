# RootSentinel Enterprise status

The organization services are not deployed. The `main` branch holds them together with the gateway, and the hosted demonstration runs the gateway only, with rule set `rs-policy-v4`. This page records what is built, what has been proven and what has not. [RESULTS.md](RESULTS.md) has the measured numbers with their dates and limits, [ROADMAP.md](ROADMAP.md) the targets and [OPERATIONS.md](OPERATIONS.md) the operating steps. Last updated on 28 December 2026.

## What is built

| Area | Contents |
|---|---|
| Detection | Opt-in policies `rs-policy-v7` and `rs-policy-v8`: bounded text, encoding and archive views, divided canary tokens at any place, Python source fingerprints that ignore names |
| Documents | Word, PDF and PNG text extraction in an isolated, digest pinned container |
| Streaming and CDC | Incremental hashing at intake, optional Rust CDC with the Python path as default |
| Tenant service | Organizations with PostgreSQL row level security, OIDC sign in with PKCE, recorded administrator actions, jobs with leases and fences, local or Redis Streams wake |
| Release and trust | Witnessed single use release, external signer and MAC interfaces, log frontier for long release histories |
| Storage and connectors | PostgreSQL or Azure retained snapshots, connector enrollment, browser, mail, cloud and Windows pickup routes |
| Workspace | React screens for jobs, incidents, members, assets, release policy and evidence |
| Clients | Windows pickup agent and service, Chromium extension for managed origins, staged Git scan |
| Operations | Enterprise, parser, Redis and native images, Compose file, qualification, backup and artifact verification scripts |

## What is proven and how

These are local results on one development machine, taken before publication unless a row says otherwise. The checks on each pull request are the record for the published commits.

| Claim | Evidence |
|---|---|
| Backend behavior on SQLite and PostgreSQL 17 | The complete suite on Linux in groups of files on 27 December 2026: 3,615 passed, 100 skipped. On Python 3.12 only the changed tests ran, the complete suite there is a CI job |
| Detection accuracy | A blind test on 27 December 2026 with 1,380 protected and 645 ordinary files. V8 caught 92.2 percent, and five groups are below 90 percent. See [RESULTS.md](RESULTS.md#accuracy) |
| Speed of the hosted image at 0.15 CPU and 512 MiB | 1,200 requests of one user without an error, 2.88 s in the median for a scan of 1 MB |
| Database backup and restore | One exercise on 27 December 2026 with a small data set: 21.5 s from a new database to all checks passed |
| Browser, pickup and mail routes | 180 cases, no wrong release and no double delivery. Two mails arrived although the record says not confirmed |
| Canary tokens in hexadecimal and Base32 | 880 forms under both policies and tenant inspection: 864 blocked, 16 held, none allowed |
| Single use release under contention | 100 rounds per snapshot mode: 400 attempts to release twice, 400 transfers delivered once. The witness gate was on |
| Migrations | Fresh install, and a full downgrade and upgrade to revision 0032. The service refuses a database without forced row security on every tenant table, and one with an unexpected policy on such a table |
| Parser isolation | Live container tests on Linux, without network access |
| Redis wake and failover | Live TLS primary and replica on one host, with manual promotion |
| Native CDC parity | 1512 inputs with no difference from the Python boundaries |
| Incident listing | 100,000 incidents on PostgreSQL over HTTP, 95th percentile 149 ms |
| Documents | Sample files from nine libraries are allowed, and protected text in any read part is blocked. In the blind test 60 of 60 Word files and 55 of 60 PDF files made by Microsoft Word were blocked |
| Hosted image | Builds, migrates to revision 0032 and answers the health check. In a rehearsal on one computer on 28 December 2026 it was idle for 20 minutes and sent SQL only to clean up one expired approval |
| Agent and frontend | Agent and frontend test suites, type check and both builds |
| 34 enterprise cases | Behave as recorded under `rs-policy-v7` and `rs-policy-v8`. This is a regression set and not a blind holdout |

## What is not proven

| Item | State |
|---|---|
| External key custody | The signer and MAC services in the repository are synthetic. The production witness signs with a private key file |
| Azure storage | Tested against stand-ins only |
| Mail relay | Tested against a local peer only |
| Identity provider | Tested against a synthetic provider only |
| 24 hour soak, availability and recovery targets | Not run |
| One hour idle observation of the tenant service | Not run. The hosted image had one hour without SQL on 22 December 2026 |
| Gateway performance at 0.15 CPU and 512 MiB | Measured with one user and v4 only. The target of the roadmap, two scans at once compared with a base version, is not measured |
| Detection target of 90 percent for each group | Not reached. Encoded values inside other text, Base64 inside another file, text in pictures and Python inside other text are below it |
| Target of at most 1 percent false blocks | Reached in the blind test: 1 of 645, interval 0.0 to 0.9 percent. Held files are counted apart: 2.9 percent for v7 and v8, 4.8 percent for the structured inspection |
| Workspace screens and Chromium extension with a real identity provider | One recorded browser run each, on one machine, with synthetic data and a synthetic provider. No run in a managed browser of an organization |
| Windows service | No recorded run on a real service manager |
| Compose environment | Started from nothing once with synthetic services, an additional file for volumes and a synthetic identity provider. Without the document reader |
| Manual jobs `release-race` and `image-evidence` | Not run on GitHub. They start by hand, which GitHub allows once `enterprise.yml` is on `main`. `image-evidence` runs only on an `enterprise/` branch |
| Loss of stored uploads or of the witness state, restore of an old backup | Not tested. Only the database was restored |
| Signed image attestation | Not run |

## Known limits

- USB, removable media and clipboard controls are not built and are not planned. Coverage is limited to the gateway, the agent staging folder and the configured connector routes.
- A PNG without a configured parser is held. Other picture formats are matched by bytes only, and the number of uninspected pictures is recorded.
- `docs/policy-spec.md` lists what `rs-policy-v7` and `rs-policy-v8` do not find. The most important ones are encoded values and Python source in indented lines, text in pictures, hexadecimal or Base32 values below the length limits, and source of assets without a source profile. V7, v8 and `rs-enterprise-structured-v2` are frozen, so a fix of these needs a new rule set or profile.
- The cuts of the native content-defined chunking are compared with the Python ones by tests and at start, not during a scan.
- The parser holds pictures, macros, forms, embedded content and any part it does not know. It cannot detect letters drawn as shapes or a font map that misstates its letters. Word and PDF files from one version of Microsoft Word were tested, other versions were not.
- Redis failover is a manual promotion.
- A provider call that exceeds its time limit is treated as failed and can still complete later.
- An invalid connector token costs one database check, and a flood from very many networks can use up the request total of the database. Tenants behind one public address share its limit.
- Two members together can use all open transfers of a tenant until they expire, and two slow uploads occupy one service process.
- Two administrator accounts do not prove two people, and tenants that share a runtime role depend on that role. OPERATIONS.md describes both.
- The parser image pins its base by digest, and its Debian packages are not version pinned.

## How to run it

Local development and the test commands are described in the [developer guide](../developer-guide.md) and [testing](../testing.md). The enterprise services need a private configuration outside the repository; see [OPERATIONS.md](OPERATIONS.md). `compose.enterprise.yaml` describes a synthetic environment with local stand-ins for the signer and MAC. `scripts/qualify_enterprise.ps1 -Plan` lists the automated gates and the gates that need a person.
