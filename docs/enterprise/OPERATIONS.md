# Enterprise deployment and recovery

This page is about the organization services. The gateway that the live site runs from `main` is covered in [deployment](../deployment.md). For the organization services, use separate credentials, dedicated services and an approved private configuration directory. Keep new delivery held while replacing the API or worker, changing a snapshot backend, or restoring state. Both the API and worker must share the same tenant, database revision, wake configuration, snapshot namespace and inspection profile. Retain the prior image by immutable digest.

## Build and verification

The manual enterprise image workflow runs on an `enterprise/` branch and uses a digest-pinned Python base. It uploads the image archive only after vulnerability scanning and verification of signed provenance and the SPDX SBOM predicate for that exact archive. Verify the downloaded object with the recorded archive checksum, reviewed source commit and approved signer workflow.

```powershell
& .\scripts\verify_enterprise_artifact.ps1 -ImageArchive $env:RS_APPROVED_IMAGE_ARCHIVE -Repository $env:RS_APPROVED_REPOSITORY -Commit $env:RS_APPROVED_COMMIT -ExpectedSha256 $env:RS_APPROVED_IMAGE_SHA256
```

A registry deployment additionally needs a reviewed immutable registry digest and the organization's registry signature policy. Do not equate a local image ID, a mutable tag and a registry manifest digest. Image publishing is an owner operation. The verification script uses GitHub's artifact attestation trust and pins the source revision and signer workflow. [GitHub artifact attestation verification](https://cli.github.com/manual/gh_attestation_verify)

After independent review and artifact verification, the operator may configure `production_activation: true` for the tenant API and Redis worker. Supply a private `qualified_evidence_file` and its operator-approved `qualified_evidence_sha256`. The record contains `source_commit` and a `passed` list with `detection`, `performance`, `tenancy`, `custody`, `connectors`, `soc`, `resilience`, `artifact_verification` and `peer_review`. The application checks these declarations against the embedded source commit and requires Azure retained storage, Redis and mandatory external MAC custody. Only the owner may create the approval record after measuring the gates. `local_qualification` is for isolated fixtures. Hold tenant release until verified service startup and recovery checks pass.

### Optional native CDC

Keep `cdc_backend` set to `python` while qualification is pending. On each supported native Linux or Windows CPython platform, build the platform wheel with an approved Rust installation and the pinned Maturin version. Run `maturin build --release --locked --interpreter <approved-native-python>` from `native/cdc`. Install the wheel into the isolated qualification environment and record its checksum. For Linux, build the native derivative from a verified enterprise image digest and a separate build context containing only the approved wheel. Pass `ENTERPRISE_IMAGE`, the wheel filename in `WHEEL` and `WHEEL_SHA256` to `docker/enterprise-native.Dockerfile`. Verify the resulting derivative as its own artifact before approving it.

Explicit activation requires both `cdc_backend: native` and `qualified_native_cdc: true` in the private service configuration. Startup compares native and reference boundaries for empty, repetitive and deterministic random input. After startup, native errors fail inspection. Use the native parity gate and both gateway performance runs under the roadmap limits. A passing startup probe is narrower than the release qualification.

## Operator commands

`migrate`, `provision-tenant`, `witness`, `document-supervisor` and `independent-gateway` run in production with a small private configuration of their own. It needs `production_activation: true`, the same qualified evidence as the services, and `approved_operation` with the exact name of the command. A file approved for one command does not start another. The synthetic services and the isolated imports never run in production mode.

`dependency-check` asks the database, the wake queue and the witness once each and prints a fixed state for each. It also finds a missing grant for the table of migration `0032`. It does not ask the signer, the MAC service, the object storage or the mail relay, so "Healthy" says nothing about them. A tenant administrator can request the same check at `/api/v1/enterprise/operations/dependencies`. It runs only on request, never on a timer, so an idle service stays idle. The parser is reported as configured and not probed.

A managed route accepts `observation_public_key`, the public key of the receiving device. The device then reports each pickup and the connector delivery moves to `PICKUP_REPORTED`. This proves what the device signed. It does not prove what a person did with the file.

Migration `0030` adds the paging indexes, the listing times and guards on indicators, transfer identity and history profiles. Its downgrade is refused while a job records uninspected pictures. Apply `docker/enterprise-runtime-grants.sql` again after the upgrade.

Migration `0031` adds the table `enterprise_admin_actions`. It records the administrator, the order, the time and the target of each change to the organization name, a member, a protected file, the inspection profile, a historical profile, a connector and the release policy. Rows cannot be changed or deleted, and the downgrade is refused while the table holds any. Administrators and analysts read them under Administrator actions in the workspace. Apply the grants file again after this upgrade as well. Without it these changes fail and nothing is altered. Members that the operator adds with `provision-tenant` are not in this table, because no administrator of the tenant made that change.

Migration `0032` adds the table `enterprise_release_mac_starts`. It keeps the number of the first release event that needs a MAC. A log that already has events with a MAC gets its number during the upgrade. Rows cannot be changed or deleted, and the downgrade is refused while the table holds any. Stop all services for the upgrade and apply the grants file before they start again. Until then every release answers `RELEASE_GRANTS_MISSING` and the dependency check is not healthy. A service of the older version that still runs after the migration can write the first event with a MAC without its number. After that every release is refused with `AUDIT_MAC_MISSING`.

Retiring a protected file, choosing another inspection profile and switching off a historical profile need the release policy on hold first. The answer is `HOLD_RELEASE_BEFORE_ASSET_RETIREMENT` or `HOLD_RELEASE_BEFORE_PROFILE_CHANGE`. Allowing release again takes two administrators. Changing the role of a member still takes one administrator and is recorded.

The workspace shows the second administrator every retirement, member change and inspection change since release was last allowed. Retired files and inspection changes come first and are all listed. Of the member changes only the newest 200 are listed, and the page says how many older ones are hidden. The complete record is under Administrator actions.

The policy page has the number of the newest administrator action. A proposal to allow release and its approval send that number back as `seen_action`. If a newer change of one of these kinds exists, the answer is `CHANGES_NOT_SEEN`, and the page loads again and shows it. A client that sends no number gets 422. Holding release and rejecting a proposal are never refused for this reason. The number proves what the page had loaded, not that a person read it.

A proposal covers only what happened before it was made. If one of these changes comes later, approving it answers `CHANGES_SINCE_PROPOSAL` and a new proposal is needed. A newer change of these kinds never refuses a proposal to hold release. A hold is still refused if the page shows an outdated policy revision, and if the same administrator already has three open proposals to hold for the current revision. Proposals to allow release are counted apart, ten for each administrator, so they never use up the places for a hold. Rejecting a proposal to hold leaves the policy as it was.

Two administrator accounts do not prove two people. One administrator can promote a second account that the same person controls, and then propose with one and approve with the other. The promotion is recorded, and it is shown before the approval unless 200 newer member changes hide it, but no software check can tell who sits at the keyboard. Let the identity provider guarantee one account for each person, require strong sign-in for administrators, and let an analyst who is not an administrator read the actions regularly.

## Switches and limits

Every switch in the environment or in the private configuration is `true` or `false`, in any case. Any other value stops the start, also an empty one. With `production_activation: true` every switch has to be a real JSON boolean, not the word in quotes.

Requests are limited for each network, account, device and tenant. Each tenant has its own total for strangers and for signed-in traffic, and all tenants that share a database have a higher total together. A flood at one tenant can still delay new sign-ins at that tenant. An IPv6 address counts for its /64 and for its /48. Tenants whose users share one public address also share the limit of that address. A flood from very many networks can reach the total of the database, so put a filter in front of the service that drops such traffic.

An administrator can change members five times a minute and inspection settings five times a minute. The same limit counts for each member who changes incidents, saves filters, delegates transfers or starts releases, and separately for each purpose. A connector can ask for the outcome of deliveries as often as it can deliver.

A member can have 10 open transfers, and a tenant 20. Two members together can still use all places of a tenant until their transfers expire. A member can upload one file at a time. Each service process counts this for itself, and it has two upload places, so two slow uploads by two members still occupy one process.

A member can have 10 scans waiting, and a tenant 20. A waiting scan is cancelled when its transfer has expired and the next submission arrives, or when `tenant-release-reap` runs. Content that was cancelled this way was never inspected, so it creates no incident. A plain scan without a transfer does not expire. Cancel it in the workspace if the worker stays down.

## Compose images

`compose.enterprise.yaml` takes an image only by digest. Set the name without a tag in `RS_ENTERPRISE_IMAGE` and `RS_ENTERPRISE_POSTGRES_IMAGE`, and the 64 hexadecimal characters of the digest in `RS_ENTERPRISE_IMAGE_SHA256` and `RS_ENTERPRISE_POSTGRES_SHA256`. All services, the database too, run without root, capabilities or a writable root file system. The database runs as user 999, so on a Linux host that user must own its data directory and be able to read the bootstrap password.

## Runtime role and tenant isolation

Row security keeps the rows of tenants apart. The service tells the database which tenant it works for, and the database believes it. Whoever holds the credential of the runtime role can name any tenant. If several tenants share one runtime role, a stolen credential or a flaw that runs SQL in one service exposes all of them.

Give each tenant its own runtime role, and better its own database, with its own credential file and its own service process. A separate role limits the damage only when that role can reach nothing of the other tenants, so a separate database is the stronger choice. Share a role only between tenants of one owner who accepts this.

At the start and in every transaction the service checks that its role owns none of the tables, cannot bypass row security and cannot read the accounts, and that row security is on and forced on every tenant table. Each of these tables must have exactly one policy, the one from the migrations. A further policy or a changed one is refused as well, because it could show rows of other tenants. Otherwise it refuses with `TENANT_RUNTIME_ROLE_UNSAFE` or `TENANT_ISOLATION_UNSAFE`.

## Checking the release log

`tenant-release-verify` reads the whole log of a tenant from the first event. It checks every event, stored checkpoint, signature and MAC, and compares the end with the independent witness. Run it once a day, and also before and after each upgrade, key rotation and restore, and whenever a page or a release answers `AUDIT_HEAD_INVALID` or `AUDIT_MAC_MISSING`. Schedule it outside the service, because the service itself starts no timers. It does not block releases. Its time grows with the length of the log, so measure it and alert when it fails or does not run.

Between two runs less is checked. A release checks the end of the log. The status page checks the event it shows against the signed checkpoint of that event. A change to an older event is found by the next complete run.

Once a log has an event with a MAC, every later event needs one. The number of that first event is stored, so a log whose MACs were all removed is refused too. A MAC that is empty or has the wrong form counts as missing. A service without the MAC service cannot continue such a log and answers `AUDIT_MAC_UNAVAILABLE`. Someone who owns the database and can also use the signing key could remove the stored number together with the MACs. Then only the independent witness still shows that the log was changed. Commission the MAC service before the first release, because events before it have no MAC.

## Lost delivery grants

A delivery grant is shown once and expires after 90 seconds. It cannot be shown or issued again, and the transfer cannot be downloaded in the workspace after it was delegated. If the grant is lost or expires, submit the file again. It is inspected again and gets a new transfer. The same holds when a release was started and the file did not arrive.

## Choosing the inspection

V7, v8 and `rs-enterprise-structured-v2` stop more copies than v4, and they also hold some ordinary files. In the blind test of 27 December 2026 v7 and v8 held 2.9 percent of the ordinary files and the structured inspection 4.8 percent. Plan who answers when such a file is held. A held file is not delivered and nobody can release it. The sender has to change it, for example by saving a picture without extra data or by packing a ZIP file with another program.

Do not rely on these rule sets for encoded values or Python source in indented lines, or for text in pictures. The numbers are in [RESULTS.md](RESULTS.md#accuracy) and the reasons in the [policy spec](../policy-spec.md#known-limits-of-v7-and-v8).

## Approved files that do not arrive

An approval allows one delivery attempt. It does not promise that the file arrives, and the service never records an arrival that it did not see.

A mail can arrive although the record says that the delivery is not confirmed. This happens when the mail server accepts the message and closes the connection before its answer is complete. The service cannot tell this from a lost message, so it does not send again. Ask the recipient before you submit the file a second time.

After some faults an approved file needs a new transfer. The attempt is used up when the independent witness cannot be reached during the release, when the answer to a pickup is lost, and when the destination fails before it has the file. The record then says that the delivery is not confirmed or was not started. Submit the file again. It is inspected again and gets a new transfer.

## Document parser and Redis images

Build the parser with `docker build -f docker/enterprise-parser.Dockerfile .`. The base image is pinned by digest and Tesseract comes from Debian 12. Record the digest of the result and use it in the supervisor and gateway configuration. `tests/test_parser_live.py` qualifies that image on a Linux host with `ROOTSENTINEL_LIVE_DOCUMENT_IMAGE`.

The parser reads the text, headers, footers, notes, comments, tables, properties and custom data of a Word file, and the text, annotations, bookmarks, properties and tags of a PDF. It holds pictures, macros, embedded or linked content, form fields, scripts, encryption and every part it does not know. It also holds a PDF with content outside its objects, a PNG with text, a colour profile or bytes after its end, and a Word file with data in a directory entry. It cannot see letters drawn as plain shapes, and it trusts the character map of an embedded font.

Each parser container carries a label with an expiry time one minute after its creation. When the service starts, it removes parser containers whose time has passed. This covers a removal that failed earlier.

`docker/enterprise-redis.Dockerfile` and `docker/enterprise-redis.conf` define the primary and the replica. Keep `appendfsync always` on both. An admission waits until both copies are on disk while it holds the tenant row, and with `everysec` that takes up to two seconds. There is no automatic failover. After the loss of the primary, stop the worker and the API, promote the replica with `REPLICAOF NO ONE`, attach a new replica, change the configured host and start the services again. New jobs are refused until the new replica is attached. Never start the old primary as a primary again. `tests/test_redis_live.py` exercises these steps with `ROOTSENTINEL_LIVE_REDIS=1`.

## Retained object storage

Use `snapshot_mode: azure` only with a dedicated private versioned Azure Blob container and scoped workload authorization. The private `retained_objects` record contains `account`, `container`, `credential_file`, `qualified_private_versioned_container` and optional `max_age_hours` between 1 and 168. The credential file is provisioned and refreshed by the operator's workload identity. The container must be separate from quarantine and publication. API and worker must use the same account/container namespace. Redis wake delivery accepts either PostgreSQL or Azure retained snapshots.

Retention is enforced on capture and cleanup is explicit. Schedule tenant release reaping and orphan reconciliation as approved maintenance, and qualify provider lifecycle expiration for interrupted or externally orphaned objects. No background SQL polling is required by the adapter. Set provider lifecycle long enough to cover the intended active-job, backup and reconciliation windows. Verify Azure versioning, conditional creation, scoped access, version deletion, expiration and ETag/version behavior on a disposable container. [Azure versioning and authorization](https://learn.microsoft.com/en-us/azure/storage/blobs/versioning-overview)

## Backup, restore and rollback

Freeze writes and record the approved image digest, database revision, versioned object inventory and independent witness heads. Back up with the private libpq service configuration. The script writes only below `%LOCALAPPDATA%\RootSentinel` unless `ROOTSENTINEL_PRIVATE_ROOT` names another private directory. Preserve the independent witness and object versions through their separately administered recovery processes. The SQL backup preserves metadata references and does not contain Blob payloads.

The backup is not encrypted, and the script does not check who can read the folder. It holds the rows of every tenant in that database. Keep it on an encrypted disk, in a folder that only the backup operator can read, and encrypt it before it leaves the machine.

```powershell
& .\scripts\enterprise_backup.ps1 -Action Backup -Service $env:RS_BACKUP_SERVICE -Destination $env:RS_PRIVATE_BACKUP_DIR
& .\scripts\enterprise_backup.ps1 -Action Verify -Destination $env:RS_PRIVATE_BACKUP_DIR
& .\scripts\enterprise_backup.ps1 -Action Restore -Service $env:RS_RESTORE_SERVICE -RestoreDatabase $env:RS_RESTORE_DATABASE -Destination $env:RS_PRIVATE_BACKUP_DIR -Held
```

Restore into a named, empty isolated database. Reapply reviewed runtime grants, run migrations with the migration identity, verify tenant isolation, inventory retained versions and reconcile witness heads before enabling delivery. A missing version, digest disagreement or conflicting head holds release. Measure restore time and data loss against ROADMAP on an isolated exercise. One exercise is recorded in [RESULTS.md](RESULTS.md#recovery). It restored the database only, with a small data set. The stored uploads and the witness state were kept, so practise their loss as well before you rely on this procedure. For rollback to Python, hold admission and restart all compatible processes with Python. For storage rollback, drain jobs and deliveries against the old backend first. Migration `0028` refuses downgrade while retained-object metadata or Azure jobs remain active. Restore an approved compatible image and schema rather than changing a job's backend or version.

## Operations evidence

The tenant administrator can read the API process histogram and counters at `/api/v1/enterprise/operations/metrics`. Queue depth comes from the separately authorized operations view. Metrics contain fixed operation/result keys and aggregate timing. Worker, witness and connector timing is also emitted to standard service logs as redacted JSON events. Use separate log streams for each replica and restrict the collector with the enterprise operator's normal access controls. Health requests do not query the database. The production operator must qualify readiness visibility, scoped monitoring, recovery and replica aggregation before accepting service objectives.
