# RootSentinel Enterprise status

The enterprise edition is not deployed. The hosted demonstration runs the academic gateway only, with enterprise features disabled. This page records what is built, what has been proven and what has not. [ROADMAP.md](ROADMAP.md) holds the targets and [OPERATIONS.md](OPERATIONS.md) the operating steps.

## What is built

| Area | Contents |
|---|---|
| Detection | Opt-in policies `rs-policy-v7` and `rs-policy-v8`: bounded text, encoding and archive views, separator repaired canaries, Python source fingerprints |
| Documents | Word, PDF and PNG text extraction in an isolated, digest pinned container |
| Streaming and CDC | Incremental hashing at intake, optional Rust CDC with the Python path as default |
| Tenant service | Organizations with PostgreSQL row level security, OIDC sign in with PKCE, recorded administrator actions, jobs with leases and fences, local or Redis Streams wake |
| Release and trust | Witnessed single use release, external signer and MAC interfaces, log frontier for long release histories |
| Storage and connectors | PostgreSQL or Azure retained snapshots, connector enrollment, browser, mail, cloud and Windows pickup routes |
| Workspace | React screens for jobs, incidents, members, assets, release policy and evidence |
| Clients | Windows pickup agent and service, Chromium extension for managed origins, staged Git scan |
| Operations | Enterprise, parser, Redis and native images, Compose file, qualification, backup and artifact verification scripts |

## What is proven and how

These are local results on one development machine, taken before publication. The checks on each pull request are the record for the published commits.

| Claim | Evidence |
|---|---|
| Backend behavior on SQLite | The complete suite on Linux with Python 3.12 and 3.13, no failure |
| Behavior on PostgreSQL 17 | The complete suite with PostgreSQL switched on, no failure |
| Canary tokens in hexadecimal and Base32 | 880 forms under both policies and tenant inspection: 864 blocked, 16 held, none allowed |
| Single use release under contention | 100 rounds per snapshot mode: 400 attempts to release twice, 400 transfers delivered once |
| Migrations | Fresh install, and a full downgrade and upgrade to revision 0032. The service refuses a database without forced row security on every tenant table, and one with an unexpected policy on such a table |
| Parser isolation | Live container tests on Linux, without network access |
| Redis wake and failover | Live TLS primary and replica on one host, with manual promotion |
| Native CDC parity | 1512 inputs with no difference from the Python boundaries |
| Incident listing | 100,000 incidents on PostgreSQL over HTTP, 95th percentile 149 ms |
| Ordinary documents | Sample files from nine libraries are allowed, and protected text in any read part is blocked |
| Hosted image unaffected | Builds, migrates to revision 0030, answers the health check and sends no SQL while idle for 15 minutes |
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
| One hour idle observation of the tenant service | Not run |
| Gateway performance at 0.15 CPU and 512 MiB | Not measured |
| Detection recall and false block targets | Not measured. The corpus is smaller than the roadmap requires |
| Workspace screens and Chromium extension with a real identity provider | One recorded browser run each, on one machine, with synthetic data and a synthetic provider. No run in a managed browser of an organization |
| Windows service | No recorded run on a real service manager |
| Compose environment | The file resolves and refuses images without a digest. It has not been started end to end |
| Manual jobs `release-race` and `image-evidence` | They cannot be started today. GitHub needs the workflow file on the default branch, and `main` does not have it |
| Backup restore drill and signed image attestation | Not run |

## Known limits

- USB, removable media and clipboard controls are not built and are not planned. Coverage is limited to the gateway, the agent staging folder and the configured connector routes.
- A PNG without a configured parser is held. Other picture formats are matched by bytes only, and the number of uninspected pictures is recorded.
- `docs/policy-spec.md` lists what `rs-policy-v7` and `rs-policy-v8` do not find. The most important ones are hexadecimal or Base32 values below the length limits, text in pictures, and source of assets without a source profile.
- The cuts of the native content-defined chunking are compared with the Python ones by tests and at start, not during a scan.
- The parser holds pictures, macros, forms, embedded content and any part it does not know. It cannot detect letters drawn as shapes or a font map that misstates its letters. No file written by Microsoft Word itself has been tested.
- Redis failover is a manual promotion.
- A provider call that exceeds its time limit is treated as failed and can still complete later.
- An invalid connector token costs one database check, and a flood from very many networks can use up the request total of the database. Tenants behind one public address share its limit.
- Two members together can use all open transfers of a tenant until they expire, and two slow uploads occupy one service process.
- Two administrator accounts do not prove two people, and tenants that share a runtime role depend on that role. OPERATIONS.md describes both.
- The parser image pins its base by digest, and its Debian packages are not version pinned.

## How to run it

Local development and the test commands are described in the [developer guide](../developer-guide.md) and [testing](../testing.md). The enterprise services need a private configuration outside the repository; see [OPERATIONS.md](OPERATIONS.md). `compose.enterprise.yaml` describes a synthetic environment with local stand-ins for the signer and MAC. `scripts/qualify_enterprise.ps1 -Plan` lists the automated gates and the gates that need a person.
