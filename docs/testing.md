# Testing and evaluation

This document lists the tests by level, says what each level proves and where it runs, and
states what is not tested. Run results are recorded in the evidence files
([evidence index](evidence/README.md)), not here.

## 1. CI jobs

`.github/workflows/ci.yml` runs on every push and pull request. Actions are pinned to commit SHAs,
checkout uses `persist-credentials: false`, and the workflow token is read-only. The nine jobs are the
required checks on `main`. Security scanners run as steps inside these jobs and add no job or check name
([CI security scanning](ci-security-scanning.md) lists what runs where).

| Job | Runs |
|---|---|
| `backend (3.12)`, `backend (3.13)` | `pytest` in `backend` (SQLite), `scripts/fixtures.py`, `scripts/cdc_vectors.py`, `scripts/frontend_contracts.py --check`, `git diff --exit-code`; on the 3.12 leg also the gate script tests, bandit, pip-audit, actionlint and zizmor |
| `browser` | Builds the interface, serves it from the API (`tests.browser_server`), runs `scripts/browser_phase04.py` and `scripts/browser_phase04_negative.py`, then on a second harness with visitor mode on `scripts/browser_visitor.py` and `scripts/browser_live_feed.py`; uploads only the sanitized JSON reports |
| `postgres` | The same backend `pytest` suite against a disposable PostgreSQL 17 service (image pinned by digest), `git diff --exit-code` |
| `frontend` | `npm ci`, `npm run typecheck`, `npm run format:check` (Prettier), `npm test` (Vitest), `npm run build`, `git diff --exit-code`; also gitleaks over the full history and the working tree (before Node is installed) and `npm audit` |
| `agent (3.12)`, `agent (3.13)` | `scripts/source_corpus.py`, agent `pytest`, `scripts/demo_agent.py`, `scripts/audit_publication.py`, `git diff --exit-code` |
| `agent-windows` | `scripts/source_corpus.py`, agent `pytest` and `scripts/demo_agent.py` on Windows |
| `container` | Builds the hosted image with `--build-arg ROOTSENTINEL_COMMIT=$GITHUB_SHA`, checks its size budget, startup refusal, smoke test with `--expect-commit`, unprivileged uid, server `HOME`, and restart idempotence (two seeds and the synthetic canary registered once, rule sets `rs-policy-v2` and `rs-policy-v3` activated once each); also the Trivy image scan (vulnerabilities with a fix, secrets) and the Trivy Dockerfile scan |

## 2. Unit and cryptographic tests

From `backend`, without any dependency: `python -B -m unittest tests.test_crypto tests.test_config -v`.
With the pinned test environment: `python -m pytest` runs every backend test.

`test_crypto.py` checks standard SHA-256 vectors, exact chunk boundaries, short reads, raw encoding,
independent descriptor bytes and three-leaf tree expectations, every leaf for specified and additional
deterministic tree sizes, malformed proofs, empty trees, maximum and oversize inputs, file mutations and
ordering. `test_config.py` checks safe external path configuration.

From the repository root, `python -B scripts/fixtures.py` rebuilds the synthetic fixtures in memory and
checks `fixtures/manifest.json`. `--write-manifest` deliberately updates the manifest but never writes
payload files; do not use it to hide unexplained drift. `python -B scripts/cdc_vectors.py` does the same for
`fixtures/cdc-vectors.json`, the vectors of the content-defined profile (gear table hash and exact chunk boundaries), after
checking the chunker against a second, unoptimised implementation. `python -B scripts/frontend_contracts.py --check`
fails when `frontend/src/lib/contracts.ts` no longer matches `docs/openapi.json`.

## 3. API and integration tests

Every test database is created by the real Alembic migration. By default the suite runs on SQLite. Set
`ROOTSENTINEL_TEST_POSTGRES_URL` to a private, dedicated test DSN to run the same system fixtures on
PostgreSQL as well; the fixture creates and drops random test schemas. A passing SQLite run proves SQLite
behavior only; the `postgres` CI job covers PostgreSQL.

| File (`backend/tests`) | Covers |
|---|---|
| `test_api_security.py` | Complete API journey, anonymous denial, role restrictions, object access, session hashing/expiry/revocation/rotation, CSRF/Origin/Host, login throttling, filename and label injection, upload limits and cleanup, frozen bytes, infrastructure failure never allows, `public_demo` denial, OpenAPI release contract |
| `test_additional_gates.py` | Concurrent scans, immutable historical rows, incomplete Content-Length, actual-byte counting, ASGI disconnects, sanitized unexpected errors, no content in logs, missing registry fails closed, no combining of assets, cookie settings, snapshot links, disabled users |
| `test_detection_policy.py` | Fixture evaluation matrix, size boundaries, empty registration rejected, one-byte change, documented transform misses, repetition and shared assets, versions and retirement, policy threshold and disable, invalid thresholds, query count and evidence cap |
| `test_cdc.py` | Content-defined profile without a database: gear table recomputed from its rule, published parameters and masks, exact chunk boundaries and chunk hashes of nine fixed inputs, agreement with an independent reference on random inputs, determinism, size bounds, concatenation, resynchronisation after an inserted or deleted prefix and after an insertion in the middle, maximum-size fallback for repetitive content, strict inputs |
| `test_profiles.py` | Profile registry (fixed profile unchanged, no replacement, unknown id fails closed), both profiles stored at registration, insert-only chunk rows, versions without content-defined rows, rule set v1 untouched (no chunk table read, nothing new stored), shifted and inserted corpus copies blocked under rule set v2 while the fixed profile still misses them, benign files allowed, union scoring and no summing across assets, current versions only, evidence caps, the pure v2 evaluator and its fail-closed cases, policy versions and rule set inheritance, the HTTP journey with a blocked transfer that cannot be released, bootstrap seeding, seed completion and one-time activation |
| `test_rescan_decoder.py` | The base64 decoder without a database: both alphabets, wrapping, data URIs, JSON and XML values, the 32 character minimum, glued alignment, partial quanta, malformed input without a crash or any output, depth 2 and the pinned depth 3 limitation, the decoded size bound |
| `test_rescan_escapes.py` | Escaped base64 (PHP and .NET style, upper and lower case hex), spans in original offsets, literal line breaks and the `n` or `r` rule after a backslash, quote bounds, the shift rule for unpadded runs, the documented glue gap, the purity of the decoder (imports and calls), the 1 MiB unpadded and double encoded controls under the budget, a nested input over the budget, a randomized recovery check |
| `test_scan_capacity.py` | Capacity refusals: 503, `Retry-After: 5`, no audit event, no visitor submission, for scans and transfers; a registry lock timeout classified the same way; decode before the lock; the bounded PostgreSQL lock wait with a lock held from a second connection (needs `ROOTSENTINEL_TEST_POSTGRES_URL`) |
| `test_scan_concurrency.py` | A real uvicorn process: `/health` under 300 ms while a scan holds the CPU for 2 seconds, two concurrent scans succeed, a third upload is refused at once and leaves nothing |
| `test_rescan_match.py` | The batched matcher against the per-layer matchers on every fixture and every decoded layer (same matches, intervals and versions), a constant number of queries, more than 65,535 keys, the visitor scope |
| `test_rescan_policy.py` | Rule set `rs-policy-v4`: every encoded variant ALLOW under v3 and BLOCK under v4 with its reason and span, canary precedence, no summing across layers or depths, the split attack and its controls, evidence trimming that never changes a decision, the decoder bound, the byte identity of v3 evidence, delivery and admin rules, no decoded bytes in any output, the bootstrap activation, the visitor scope |
| `test_database.py` | Migration indexes and constraints, immutability triggers and foreign keys, rollback, concurrent registration |
| `test_gateway.py` | Single-use verified download and checkpoint, BLOCK with zero content, preflight fail-closed, ownership, unsafe filenames, idempotency, missing key and audit failure, concurrent release, expiry and restart, incident conflicts, buffer survives snapshot change after capture, rate and capacity bounds, disconnect and send failure (`DELIVERY_UNKNOWN`), tampered audit, private snapshot permissions, no payload in logs |
| `test_gateway_edges.py` | Upload cap boundaries, a lying Content-Length, empty file, safe and refused names, exact content type, release replay, release after expiry, policy and registry staleness, repeated BLOCK release, a 12-way parallel release race that delivers once, edited stored audit event, deleted newest event against the checkpoint, tampered and corrupt checkpoint files |
| `test_authorization_matrix.py` | Every OpenAPI operation against anonymous, EMPLOYEE, ANALYST and ADMIN; every mutation without CSRF, from another Origin, and every operation with a foreign Host; cross-employee isolation; `/auth/session` 204 and never 401; session fixation; logout; expiry; hosted cookie flags; concurrent sessions |
| `test_audit.py` | Independent HMAC reference, tamper attacks, uncheckpointed tail limitation, key rotation, concurrent appends, checkpoint detection of a rewritten head, log injection, private-file link checks |
| `test_presentation.py` | Tree projection bounds and uneven topology, overview roles, tree route trusted-root proof and authorization, incident filter and sort |
| `test_hosted.py` | Hosted settings, static serving and traversal, enforced CSP with HSTS only when hosted, every anonymous route denied, `public_demo` still closed, hop-count client address, upload/session/retention/rate overrides, `bootstrap`, and the gateway invariants in the hosted configuration |
| `test_client_ip.py` | `ROOTSENTINEL_CLIENT_IP_HEADER`: one valid address only, forged `X-Forwarded-For` ignored, shared `unidentified` bucket, startup refusal with hops, stable 429 codes, health probes counted separately, Host check before client identification, the counter advances only on sign-in, fixed log classification with no request value |
| `test_idle.py` | Zero database statements and zero connection checkouts over a simulated idle hour with `/health` every 10 minutes, `/health` without a database call, expiry at the due time and not before, the due time after a restart, cleanup triggered by snapshot files without the registry lock, retry after a failed pass, pool settings; an idle hour after registration, activation of rule set v2 and a content-defined block; the profile list reads no table; startup reads no fingerprint rows |
| `test_operations.py` | `/health` fields (`hosted`, `commit`, `max_upload_bytes`), commit validation and fallback order, peak-memory (`VmHWM`) reading and logging |
| `test_transparency_tree.py` | RFC 9162 tree without a database: every root, inclusion proof and consistency proof for sizes 1 to 128 against an independent reference, the published Certificate Transparency vectors, tampered leaf, root and path, forked and rewritten trees, the signed-bytes encoding, RFC 8032 key vector, wrong key and altered head rejected |
| `test_transparency_log.py` | Heads at every 64th event, at release and on request; API bounds; append-only triggers; restart rebuild; altered event, altered head, truncation and rollback fail closed; release refused without the key or when signing fails; memory equals database after a failed transaction; events from another process; evidence export bundle; key tool and key file checks; rotation |
| `test_witness.py` | `scripts/witness.py` over real HTTP against a local server: first head, unchanged, growth with a consistency proof, rollback and rewrite detected with the saved head kept, unpinned key, sign-in and network failures; offline bundle verification and every change to a bundle rejected |
| `test_operator_tools.py` | `app.cli` account commands and `app.audit_keys` provisioning: hidden prompts, no secret output, no overwrite, rotation |
| `test_smoke_probe.py` | The login-throttle probe in `scripts/smoke_public.py` with mocked responses |
| `test_feed_hub.py` | Live feed without a network: an allowlist for every audit kind, the exact key set and a forbidden field and value scan for all 26 kinds, publish once after the outermost commit, nothing after a rollback or a rolled-back savepoint, nothing at a savepoint release, faults in staging, hand-off, publishing and delivery that change no decision and no audit row, publishing after the loop closed, a cancelled connection that still unregisters and frees the caps |
| `test_feed_endpoint.py` | Live feed over the real application: every handshake refusal (no cookie, wrong or missing Origin, foreign Host, public mode, expired, revoked, disabled, employee, visitor) before accept with no data and no audit event; one message per event in sequence for transfers, blocks, canary hits, releases, canary create and revoke and policy changes; visitor labels; the gap from an event written by another process and its REST fill; sign-out, a replacing sign-in, expiry, lifetime and role change; shutdown with 1001; the caps, a slow consumer, oversized, unexpected and flooding inbound messages, idle and heartbeat timers, the attempt limiter; 8 idle connected clients over a simulated idle hour with no database call and a drained hub afterwards |
| `test_feed_config.py` | The uvicorn WebSocket options in `docker/entrypoint.sh`, read through uvicorn's own parser, and in every test server equal `app.feed.UVICORN_WS`; the CSP `connect-src` names the exact WebSocket origin (`ws://` locally, `wss://` hosted); scope types other than HTTP, WebSocket and lifespan are not served |
| `test_leak_check.py` | The leak check itself: it reports an open test client, a running lifespan and a live non-daemon thread, ignores other daemon threads, and does not count a lifespan that failed at startup |

Controlled thread barriers prove that policy and registry changes wait for release acquisition. ASGI
send-failure and disconnect probes verify `DELIVERY_UNKNOWN`; they do not infer recipient receipt. An
explicit audit test demonstrates the uncheckpointed tail limitation. Linux CI exercises POSIX symlinks and
modes; Windows runs additionally exercise DACL validation. A Windows account without symlink creation
privilege cannot prove native symlink coverage locally.

API-only callers must supply Origin and the CSRF token as well as a session cookie.

Test reliability. A test that starts the application must also exit it: `TestClient` as a context manager stops the
maintenance loop, and a client entered by hand (`client.__enter__()`) must be exited, or its loop keeps running for the
rest of the process and logs on shared loggers. A WebSocket test session that is entered and never exited blocks its test
client's exit for good; `tests/feedsupport.py` opens sockets through an exit stack and reads with a timeout, so such a test
fails instead of hanging.

Leak check. `tests/conftest.py` holds an autouse, module scoped fixture (`tests/leakcheck.py`) that fails a test module
which leaves work running after a grace period of up to 2 s: an application lifespan (each owns a maintenance loop, counted
by `app.api.running_lifespans()`), an open live feed connection (`app.feed.live_connections()`), or a thread started during
the module that is still alive. Test client portals run on daemon threads named `asyncio-portal-*`, so they are watched by
name; other daemon threads are not. Session hooks repeat the check at the end of the run. A clean module costs one pass over
the threads; over the whole SQLite suite the check adds about 0.1 s. A precondition that depends on random input is pinned instead: the
chunk-straddle test uses six fixed token and filler pairs, because a random token has no placement that crosses a chunk
boundary in about 2 of 100 cases. Tests that wait for an event wait on that event with a bounded timeout and a failure
message, not on a sleep, and judge only the lines their own application logged.

## 4. Frontend tests

From `frontend`: `npm test`, `npm run typecheck`, `npm run format:check` and `npm run build`.

| File | Covers |
|---|---|
| `src/api.test.ts` | Same-origin cookies, CSRF only in the header, 401 handling, empty logout, fixture byte identity |
| `src/lib/hooks.test.tsx` | Same-tick double-submission guard, safe error state and intentional retry |
| `src/lib/quality.test.tsx` | Hosted badge from `/health` and never from the hostname, label sanitizer, verdict numbers, incident sorting |
| `src/features/integrity/Integrity.test.tsx` | Tampered copies leave the stored proof unchanged, uneven topology, keyboard leaf selection, empty tree |
| `src/features/transfers/Gateway.test.ts` | Independent hashing of downloaded bytes before saving |
| `src/lib/feed.test.ts` | Live feed client: full-jitter backoff under a 30 s cap, the URL from the page origin, allowlisted message fields, in-order delivery once, the gap wait and its REST fill, a gap only the heartbeat shows, one resync at a time and at most one every 5 s, close codes (stop, offline, resync, reconnect), one session probe per failed handshake, the 30 minute input pause and no reconnect from a pause |
| `src/features/audit/LiveFeed.test.tsx` | Text-only rendering of hostile event fields, every connection state and the resume button, the list bounded to the newest 100, stop on sign-out and unmount, pause on a hidden tab until resumed |

## 5. Browser acceptance

`scripts/browser_phase04.py` and `scripts/browser_phase04_negative.py` drive a real Chromium against the
built interface served by the API (`backend/tests/browser_server.py` with `ROOTSENTINEL_FRONTEND_DIR`), on a
disposable SQLite database with random credentials that are never printed. They run in the `browser` CI job.

* `browser_phase04.py` asserts that the served page carries the enforced CSP (`default-src 'none'`, no
  `'unsafe-inline'`, no report-only header). It signs in for each role, registers and verifies proofs, checks
  BLOCK with a forged release denied, clicks "Verified download" then "Download once" and compares the saved
  bytes, exports evidence, verifies the audit chain, checks stale release, 48 route and viewport overflow
  checks (8 routes at 320, 375, 768, 1024, 1440 and 1920 px), mobile navigation, RBAC through the interface and
  the API, and session revocation. It injects axe with `page.evaluate` (the page's CSP does not govern that
  channel) and fails on any violation of the axe rules tagged `wcag2a`, `wcag2aa`, `wcag21aa` and `wcag22aa`. It fails on any CSP violation and on any console
  error other than Chrome's "Failed to load resource" lines for HTTP error statuses the negative checks cause
  on purpose.
* `browser_phase04_negative.py` covers expired transfers, CSRF rejection, offline error and recovery,
  same-tick duplicate submission, session expiry, a tampered audit chain, and a mandatory audit failure that
  prevents release. It fails on any CSP violation. `browser_phase04_faults.py` is its helper and only touches
  the disposable browser database.

Both write their reports and screenshots to `$ROOTSENTINEL_BROWSER_EVIDENCE` (default
`<ROOTSENTINEL_BROWSER_STATE>/evidence`), never into `docs/evidence`. Do not publish raw traces, HARs or
snapshots containing form values. axe results are automated checks, not a full accessibility audit.

Local run (Windows PowerShell, repository root, browser lock installed with
`pip install -r backend/requirements-browser.lock`, then `python -m playwright install chromium`):

```powershell
$env:ROOTSENTINEL_FRONTEND_DIST = Join-Path $env:LOCALAPPDATA 'RootSentinel\ui-build'
Push-Location frontend; npm.cmd run build; Pop-Location
$env:ROOTSENTINEL_BROWSER_STATE = Join-Path $env:LOCALAPPDATA ('RootSentinel\browser-' + (Get-Date -Format yyyyMMddHHmmss))
$env:ROOTSENTINEL_FRONTEND_DIR = $env:ROOTSENTINEL_FRONTEND_DIST
$env:ROOTSENTINEL_ORIGIN = 'http://127.0.0.1:5173'
$env:ROOTSENTINEL_API_PORT = '5173'
$env:ROOTSENTINEL_BROWSER_CHANNEL = ''
Push-Location backend; python -B -m tests.browser_server
```

The state directory must be new and outside the source tree and OneDrive. In a second terminal with the same
`ROOTSENTINEL_BROWSER_STATE`, `ROOTSENTINEL_ORIGIN` and `ROOTSENTINEL_BROWSER_CHANNEL`, run
`python -B scripts/browser_phase04.py`, then `python -B scripts/browser_phase04_negative.py`. An empty channel
uses Playwright's Chromium; leaving the variable unset uses installed Chrome. Stop the server with Ctrl+C,
which removes its credential file; never point it at an operator database. For a classroom demonstration,
use the normal hidden-prompt account setup from the [developer guide](developer-guide.md), not the browser
test credentials.

`scripts/browser_check.py` and `scripts/browser_phase03.py` have been removed.

## 6. Staging agent

From `agent`: `python -m pytest -p no:cacheprovider` (ideally with `--basetemp` outside OneDrive). Levels:
unit tests (`test_labels_journal_admission.py`, `test_fsutil_cli.py`), fault injection against a stateful fake
gateway (`test_pipeline_faults.py`: 401, 403, 429, 503, timeouts, dropped connections, tampered and truncated
release bodies), the ADMIN register tool against a scripted client (`test_register_tool.py`), and real-gateway
tests (`test_gateway_integration.py`, `test_cli_ready_register.py`) that start the actual FastAPI application
over a real loopback socket with Secure cookies. The real-gateway fixture bypasses only the login throttle and
the transfer-call counter, in the test process, so a whole suite from one address does not trip them; the
fake gateway covers throttle behavior. Crash tests run the agent in a subprocess, end it with `os._exit` at
named failpoints, then restart it.

`python -B scripts/demo_agent.py [--evidence PATH]` starts a disposable gateway (temporary runtime,
generated key and credentials, synthetic corpus), runs the agent through 13 end-to-end checks, and removes
everything. `python -B scripts/source_corpus.py` checks the synthetic corpus manifest. See
[staging-spec](staging-spec.md).

## 7. Container and hosted checks

The `container` job builds the image, measures its uncompressed size (`du -sxb /` in the image) against
`IMAGE_SIZE_BUDGET_MIB` (258), checks that it refuses to start without an https origin, starts it with a
disposable SQLite database and throwaway generated secrets, and runs `scripts/smoke_public.py --expect-commit
$GITHUB_SHA`. The smoke test checks the warm-up, `/health` and the deployed commit, the hosted headers
including the enforced CSP, sign-in, an ALLOW and a BLOCK, single use, and the audit sequence. The job then
checks that the server runs as uid 10001 with `HOME=/nonexistent`, and restarts the container to prove that
bootstrap is idempotent and data survives.

After a deploy, run the same smoke test against the hosted URL ([deployment](deployment.md)). Deployed
measurements (cold start, sign-in time, client identification) are in the
[Phase 06A evidence](evidence/phase-06a.md).

## 8. Scanners and publication hygiene

In CI: `scripts/audit_publication.py` (credential patterns, private paths, generated files) in the agent
jobs, and `git diff --exit-code` after the backend, postgres, frontend and agent jobs, so a run that changes
tracked files fails.

Also in CI, as steps of the jobs above: `bandit` (Python static analysis), `pip-audit` and `npm audit` (known
vulnerable dependencies), `gitleaks` (secrets in history and the working tree), `trivy` (image and Dockerfile)
and `actionlint` and `zizmor` (workflow). Versions, thresholds, suppression registers and the override process
are in [CI security scanning](ci-security-scanning.md).

Run during the quality review only, not in CI: `semgrep` (Python and TypeScript static analysis) and `hadolint`
(Dockerfile).

## 9. Security scenario matrix

| Scenario | Expected behavior | Covered by |
|---|---|---|
| Exact and renamed protected file | BLOCK; release returns no payload | `test_detection_policy.py`, `test_gateway.py`, `test_gateway_edges.py`, agent `test_gateway_integration.py` |
| Ordinary distinct file | ALLOW; returned bytes have the scanned digest | `test_gateway.py`, `test_hosted.py`, `Gateway.test.ts`, `browser_phase04.py` |
| Empty file | Scan valid; protected registration rejected | `test_detection_policy.py`, `test_gateway_edges.py` |
| Size boundaries | Correct at the upload cap; one byte over is 413 | `test_detection_policy.py`, `test_gateway_edges.py`, `test_api_security.py` |
| Single-byte change in a multiblock file | Remaining aligned blocks trigger BLOCK | `test_detection_policy.py` |
| Aligned partial copy or embedding | BLOCK at the configured threshold | `test_detection_policy.py`, agent `test_gateway_integration.py` |
| One-byte shift or an inserted line | Rule set v1: documented fixed-block miss. Rule set v2: BLOCK by the content-defined profile, with the fixed profile still reporting no match | `test_detection_policy.py`, `test_profiles.py`, agent `test_gateway_integration.py` |
| Line endings, encoding, compression | Documented misses of both profiles, not fake prevention | `test_detection_policy.py`, `test_profiles.py`, agent `test_gateway_integration.py` |
| Base64 encoded copies, and a file split into encoded pieces | Rule set v3 misses them; rule set v4 blocks with the inner reason and the span. Depth 3 and other encodings are documented misses | `test_rescan_policy.py`, `test_rescan_decoder.py`, `Decoded.test.tsx`, `browser_visitor.py` |
| Shared content | All implicated assets shown; no combining across assets | `test_detection_policy.py`, `test_additional_gates.py` |
| Valid and corrupt proofs | Success or failure against the registry's trusted root | `test_crypto.py`, `test_presentation.py`, `Integrity.test.tsx`, `browser_phase04.py` |
| Concurrency | Isolated decisions; overload rejected; one delivery | `test_additional_gates.py`, `test_gateway.py`, `test_gateway_edges.py`, `test_database.py` |
| Interrupted or oversized uploads | No release; cleanup; 413 for excess bytes | `test_additional_gates.py`, `test_api_security.py`, `test_gateway.py`, `test_gateway_edges.py` |
| Malformed names, links, traversal | Unsafe input refused; no escaped file access | `test_api_security.py`, `test_gateway_edges.py`, `test_hosted.py`, `test_audit.py`, agent `test_fsutil_cli.py` |
| Policy precedence, no override | Exact match wins; no role bypasses BLOCK | `test_detection_policy.py`, `test_gateway.py` |
| Unauthorized or cross-user access | Denied without evidence disclosure | `test_authorization_matrix.py`, `test_api_security.py` |
| CSRF, Origin, Host | Refused on every operation | `test_authorization_matrix.py`, `test_api_security.py`, `test_hosted.py` |
| Session fixation, expiry, logout | Client-chosen IDs never adopted; expired and ended sessions refused | `test_authorization_matrix.py`, `test_api_security.py` |
| Login guessing, client IP spoofing | Per-account, per-client and global limits; forged headers cannot pick a bucket | `test_api_security.py`, `test_client_ip.py`, `test_hosted.py`, `test_smoke_probe.py` |
| Release replay, expiry, staleness | Nothing delivered; a fresh transfer rescans | `test_gateway.py`, `test_gateway_edges.py`, agent `test_gateway_integration.py` |
| Audit edits and reordering | Verification fails without the audit key; release stops | `test_audit.py`, `test_gateway.py`, `test_gateway_edges.py` |
| Audit tail deletion | Detected against a retained checkpoint; uncheckpointed tail is a stated limitation | `test_audit.py`, `test_gateway_edges.py` |
| Audit rollback or rewrite across a restart | Refused at startup against the stored signed tree heads; detected by a witness that kept a head; a rollback that removes the heads is invisible to a party without one (stated limitation) | `test_transparency_log.py`, `test_witness.py` |
| TOCTOU mutation | Only frozen checked bytes can be delivered | `test_api_security.py`, `test_gateway.py`, agent `test_pipeline_faults.py` |
| Agent or network disconnection | No delivery on an unknown decision; idempotent retry | agent `test_pipeline_faults.py`, `test_gateway_integration.py` |
| Secrets in output | No password, token or key in logs, reports or command output | `test_operator_tools.py`, `test_hosted.py`, `test_gateway.py`, agent `test_pipeline_faults.py` and `test_fsutil_cli.py`, publication audit |
| Content Security Policy | Enforced on every response; zero violations in the browser run | `test_hosted.py`, `browser_phase04.py`, `browser_phase04_negative.py`, `smoke_public.py` |
| Live feed hijacking and exposure | Wrong or missing Origin, no session, wrong role and visitors refused before accept; allowlisted fields only; nothing before commit | `test_feed_endpoint.py`, `test_feed_hub.py`, `test_authorization_matrix.py`, `browser_live_feed.py` |
| Live feed overload or faults | Caps, queue bound, inbound limits; a feed fault changes no decision and no audit row; idle clients make no database call | `test_feed_endpoint.py`, `test_feed_hub.py` |
| Copy outside the gateway | Not prevented; no gateway event is invented | No test: outside the enforcement boundary |

## 10. Benchmarks (not executed in full)

`scripts/benchmark_phase02.py --output <file>` and `scripts/benchmark_phase03.py` measured local synthetic
samples (SQLite, deterministic blocks); their results are in the Phase 02 and Phase 03 evidence. Traced Python
allocation peaks are not process RSS. Shared-host load and tracing affect timings. Deployed cold start and
sign-in time are in the Phase 06A evidence.

The full protocol below has not been executed. Use synthetic files of 0 B, 100 B, 1 KiB, 8 KiB, 1 MiB and
10 MiB. Compare fixed chunk sizes 256 B, 1 KiB and 4 KiB offline without changing the product's v1 profile.
Perform five warm-ups and thirty measured repetitions; retain raw results, environment and commit. Report
median, p95 and range, throughput, peak memory, fingerprint storage, proof size and proof verification time.
Separate cold starts.

Measure precision, recall and false positive rate against labelled ground truth. Use N/A for zero
denominators. Separate detector recall from correct enforcement of its decision: a correctly enforced ALLOW
may still be a false negative. Content-defined chunking comparisons need a real validated implementation;
no placeholder results.

## 11. Phase gate scripts (historical)

`scripts/verify_phase02.py`, `verify_phase03.py` and `verify_phase05.py` were the release gates of their
phases. They rerun the test suites and write sanitized results to `docs/evidence/phase-02-checks.json`,
`phase-03-checks.json` and `phase-05-checks.json`; `benchmark_phase03.py` writes
`docs/evidence/phase-03-benchmark.json`, and `benchmark_phase02.py` writes wherever `--output` points.
**Running them rewrites recorded evidence**: inspect the diff and discard it unless a new record is intended.
`verify_phase05.py` also checks that `backend/app`, `backend/migrations`, `docs/openapi.json` and `frontend`
are unchanged from the Phase 04 head; later phases changed those paths, so that check now fails by design.
`python -B scripts/export_openapi.py` regenerates `docs/openapi.json` after an approved API change.

## 12. Visitor mode

`backend/tests/test_visitor.py` covers entry (kill switch, Origin, `Sec-Fetch-Site`, no password, cookie flags, per
address limit, concurrent, daily and audit ceiling caps, configuration bounds), the session (idle and absolute expiry,
the 60 s throttle, no role change, sign out), the route allowlist (every registered route classified, 403 outside the
list, nothing audited), isolation (two visitors and accounts, `include_visitors`), the real flow (a shifted synthetic
source blocked under `rs-policy-v2`, a benign file released once, the audit chain verifying), lazy cleanup, the idle
guarantee, the actor column check and migration 0006. `scripts/browser_visitor.py` runs the anonymous journey and the
expiry page in a real browser against `tests.browser_server` started with `ROOTSENTINEL_BROWSER_VISITOR=1`, and
requires zero CSP violations.

## 13. Live feed

`scripts/browser_live_feed.py` runs on the same visitor harness after `browser_visitor.py`. An analyst opens the audit
page and the feed goes live on the page's own origin; an employee in a second browser context submits a transfer, which
must appear in the analyst's feed within 5 s without a reload; every frame is checked against the allowlist; signing out
closes the socket and nothing reconnects for 3 s; a visitor has no feed panel and no socket, and a socket the visitor's
page opens by hand is refused at the handshake with no message. Zero CSP violations. It adds about 15 s to the `browser`
job. Run it locally like `browser_visitor.py`, with `ROOTSENTINEL_BROWSER_VISITOR=1`, `ROOTSENTINEL_ORIGIN` and
`ROOTSENTINEL_API_PORT` set to `http://127.0.0.1:5174` and `5174`.

The backend tests are `test_feed_hub.py`, `test_feed_endpoint.py` and `test_feed_config.py` (section 3); the frontend
tests are `feed.test.ts` and `LiveFeed.test.tsx` (section 4).
