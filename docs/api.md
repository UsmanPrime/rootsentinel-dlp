# REST API

Version prefix `/api/v1`; same-origin cookie authentication. In local mode over plain
http the application also serves OpenAPI at `/openapi.json` and interactive documentation
at `/docs`; a hosted (https origin) or `public_demo` deployment serves neither. The
checked-in [OpenAPI snapshot](openapi.json) is generated from the application.

All protected endpoints require `rs_session`. Mutations require an exact configured
`Origin`; cookie-authenticated mutations additionally require `X-CSRF-Token`. Login
returns user metadata and CSRF, with the opaque session in an HttpOnly cookie.
`/auth/session` and `/auth/me` support reload without storing tokens in localStorage.

| Method / route | Role / behavior |
|---|---|
| POST `/auth/login` | JSON username/password; generic failures and throttling |
| POST `/auth/logout` | Authenticated; revoke current session; 204 |
| GET `/auth/session` | Public session check: 200 with user and current CSRF value, or 204 when there is no valid session; never 401 |
| GET `/auth/me` | User ID/username/role and current CSRF value; 401 when signed out |
| GET `/assets` | ADMIN/ANALYST; `q`, `retired`, `offset`, `limit` filters |
| POST `/assets?label=...` | ADMIN; raw bytes; new asset/version; 201 |
| GET `/assets/{asset_id}` | ADMIN/ANALYST; display metadata and state |
| POST `/assets/{asset_id}/versions?expected_version=N` | ADMIN; raw bytes, optimistic precondition; 201 |
| GET `/assets/{asset_id}/versions` | ADMIN/ANALYST; paginated manifest summaries; `profiles` states per detection profile whether the version carries its fingerprints and how many chunks |
| GET `/assets/{asset_id}/versions/{version_id}` | ADMIN/ANALYST; manifest and ordered chunks |
| POST `/assets/{asset_id}/retire` | ADMIN; idempotent retirement |
| GET `/assets/{asset_id}/versions/{version_id}/proofs/{index}` | ADMIN/ANALYST; real Phase 01 proof |
| POST `/integrity/verify` | ADMIN/ANALYST; proof, asset_id, version_id; trusted root from registry |
| GET `/detection/profiles` | All authenticated roles; the registered detection profiles with id, version and published parameters; reads no table |
| GET `/policies/active` | All authenticated roles; includes `rule_set` and `cdc_threshold` |
| GET `/policies/history` | ADMIN/ANALYST; paginated immutable versions |
| POST `/policies` | ADMIN; threshold, block_enabled, expected_version UUID, optional `rule_set` (`rs-policy-v1` or `rs-policy-v2`; omitted keeps the current one) and `cdc_threshold` (only with `rs-policy-v2`); 201 |
| POST `/scans?filename=...` | Authenticated; raw bytes; persistent evidence/decision; 201 |
| GET `/scans` | ADMIN/ANALYST all; EMPLOYEE own; paginated summaries |
| GET `/scans/{scan_id}` | Object-authorized complete evidence; `detection.matches` is the fixed profile's evidence and `detection.profiles` lists every evaluated profile with matched bytes, matched chunks, share of the file and matched byte runs |

Pagination defaults to 25, permits limit 1 to 100 and offset 0 to 100,000. Version summaries
default to five with maximum ten. Sorts include stable IDs or unique version numbers.
Resource path IDs are UUIDs. Integrity verification checks descriptor inclusion,
not full-file verification; the caller cannot supply the trusted root.

## Intake protocol

Raw `application/octet-stream` avoids multipart spool locations and hidden parser
limits. Supply `label`/`filename` as display metadata, never storage paths. Labels
allow ASCII alphanumeric plus spaces, periods, underscores, parentheses and hyphens,
beginning with an alphanumeric character, maximum 120. Filenames do not affect hashes.

The server counts received bytes, accepts at most the upload cap
(`ROOTSENTINEL_MAX_UPLOAD_BYTES`, default 1 MiB, at most 2 MiB; `/health` reports it as
`max_upload_bytes`), and checks Content-Length only for consistency after intake. JSON
bodies are limited to 32 KiB. Intake has a 60-second limit. Private temporary bytes
become one immutable memory buffer before evaluation, then the temporary handle is
removed. For scans, snapshot UUIDs are correlation IDs and no payload is kept.
Transfers keep a private retained snapshot until release, BLOCK or expiry
([transfer specification](transfer-spec.md)).

Extensions to the original route plan: version creation/list routes, raw rather than
multipart bodies, and a registry-selected baseline for proof verification. The
cryptographic wire format is unchanged.

## Response and error contract

A scan contains identity/actor/time/filename, snapshot ID, policy UUID,
`detection.manifest`, registry revision, match arrays, and a separate decision.
Match evidence includes asset/version IDs, exact flag, matched bytes, rational
coverage, outbound intervals, and grouped digest/length/source/outbound indices.
Every scan includes `release_authorized: false`.

Errors never echo input or stack traces:

```json
{"error":{"code":"DATABASE_UNAVAILABLE","outcome":"INDETERMINATE","release_authorized":false}}
```

401 authentication; 403 role/CSRF/Origin/public-mode denial; 404 absent or hidden
resource; 409 duplicate/stale/conflicting write; 413 byte limit; 415 wrong media
type; 422 schema/empty protected registration; 429 login limit
(`LOGIN_RATE_LIMIT_ACCOUNT`, `LOGIN_RATE_LIMIT_CLIENT` or `LOGIN_RATE_LIMIT_GLOBAL`);
503 database, capacity or evaluation failure. Interrupted intake returns 400, and a
`Host` header outside the permitted list returns 400 `HOST_REJECTED`. None authorizes release.

Default `public_demo` mode denies every operational `/api/v1` route with 403
`PUBLIC_DEMO_NOT_READY`. There are no anonymous upload, forwarding or download
endpoints. The browser workspace needs `local` mode, which the hosted demo also uses
behind its https origin, and never fabricates verdicts.

References inspected: [FastAPI direct Request support](https://fastapi.tiangolo.com/advanced/using-request-directly/)
and [Starlette streaming requests](https://starlette.dev/requests/). Direct Request
use requires the explicit validation, byte accounting and OpenAPI declarations here.

## Phase 03 additions

All routes retain `/api/v1`, existing cookie/Origin/CSRF checks and public-mode denial.
Mutation requests require `X-CSRF-Token`; raw uploads use `application/octet-stream`.
Transfer creation requires a UUID `Idempotency-Key`. Query pagination: limit 1 to 100,
offset 0 to 100,000. Errors retain the existing safe INDETERMINATE/release_authorized=false envelope.

| Method and route | Permission and behavior |
|---|---|
| POST /transfers?filename=... | Authenticated raw input; bounded intake, persisted evaluation; 201. The interface sends the chosen file name as a sanitized display label, falling back to `candidate.bin` |
| POST /transfers/fixtures | Authenticated local `{fixture: benign or protected}`; same real gateway; 201 |
| GET /transfers | Own transfers for EMPLOYEE, metadata across users for ADMIN/ANALYST |
| GET /transfers/{id} | Same ownership rules; actual evidence/state and release eligibility |
| POST /transfers/{id}/release | Owner only; single-use verified bytes; no administrator BLOCK bypass |
| POST /transfers-maintenance/expire | ADMIN bounded expiry/cleanup |
| GET /incidents | ADMIN/ANALYST; optional OPEN/INVESTIGATING/RESOLVED status, HIGH/MEDIUM severity and newest/oldest order |
| GET /incidents/{id} | ADMIN/ANALYST real scan and bounded investigation history |
| PATCH /incidents/{id} | ADMIN/ANALYST; expected_revision, status, note, resolution |
| GET /exports/incidents/{id} | ADMIN/ANALYST sanitized JSON; audited export. With a signing key configured it carries a `transparency` section: a signed tree head and an inclusion proof for every referenced event |
| GET /audit/events | ADMIN/ANALYST; after sequence 0 to 20,000 and limit 1 to 100 |
| POST /audit/verify | ADMIN/ANALYST; first-invalid-event result and checked head/checkpoint |
| POST /audit/checkpoint | ADMIN; verify and retain independent signed head metadata |
| GET /transparency/key | ADMIN/ANALYST; `algorithm` (`Ed25519`), `active_key_id` and every public key with its key id. Public keys only |
| GET /transparency/sth | ADMIN/ANALYST; the latest signed tree head; 404 when none has been signed |
| POST /transparency/sth | ADMIN; sign and store a head for the current log, or return the stored one for that size; 409 on an empty log |
| GET /transparency/sth/{size} | ADMIN/ANALYST; the stored head of exactly that size, 1 to 20,000; 404 when none |
| GET /transparency/proof/inclusion | ADMIN/ANALYST; `leaf_index` 0 to 19,999 and `tree_size` 1 to 20,000, index below size; 404 when the size exceeds the log |
| GET /transparency/proof/consistency | ADMIN/ANALYST; `first` and `second` 1 to 20,000, first not above second; 404 when a size exceeds the log |

The fixture endpoint's `protected` marker is synthetic; it only BLOCKs if its bytes are
registered. The browser's established eight-block fixtures are a separate deterministic
fixture family and use the raw local upload route. No name creates an automatic verdict.

Release response is octet-stream with generated attachment name, no-store and nosniff.
Denials contain JSON, never file bytes: 401 authentication, 403 role/CSRF/origin, 404 unknown
or unowned object, 409 blocked/stale/consumed/conflict, 410 newly detected expiry, 413 size,
422 invalid schemas/UUIDs, 429 `TRANSFER_RATE_LIMIT` or `PENDING_TRANSFER_CAPACITY`, 503 infrastructure/audit/integrity/capacity.

A capacity refusal is 503 with the code `SCAN_CAPACITY` (both intake slots are taken, or the registry lock could not be had
within 15 seconds) or `TRANSFER_CAPACITY`, and the header `Retry-After: 5`. It is made before any work is recorded: no scan, no
transfer, no audit event, and no visitor submission is charged. The one exception is a transfer whose second transaction
(the scan itself) waits out the lock: its first transaction has already recorded the submission and its audit event, so the
transfer ends in `ERROR` like any failed evaluation, and the response is the same 503.
A prior terminal EXPIRED record returns 409 on subsequent release attempts. See generated
[OpenAPI](openapi.json) for precise schemas and [transfer contract](transfer-spec.md).

`GET /api/v1/transfers/{id}/receipt` downloads a versioned JSON receipt for the
current supported recorded outcome. `POST /api/v1/transfers/{id}/receipt/verify`
accepts the receipt JSON as its body with `Content-Type: application/json` and the
session CSRF header. Requests are limited to 4 KiB. Verification returns
`{"valid": true}` or `{"valid": false}`. Malformed bodies return `422`, oversized
bodies return `413`, an outcome pending issuance returns `409`, and unavailable keys
or unverified audit evidence return `503`. Employee access is owner-only. Analysts
and administrators can access account transfers. Visitor sessions and visitor records
are excluded. See the [receipt format and key procedure](transfer-spec.md#transfer-receipts).

## Phase 04 presentation APIs

- `GET /api/v1/overview`: authenticated exact aggregates; EMPLOYEE sees own
  transfers and no registry/incident/audit totals. Seven UTC days include today.
- `GET /api/v1/assets/{asset_id}/versions/{version_id}/tree?index=0&offset=0&limit=16`:
  ADMIN/ANALYST only. Returns registered manifest, real proof, server-computed tree
  nodes and bounded chunk page. Limit 1 to 32; index 0 to 10,239; offset 0 to 10,240. Full tree at <=16 leaves,
  selected proof path otherwise. No bytes or keys are returned.

OpenAPI and generated frontend contracts are checked in. Run
`python -B scripts/frontend_contracts.py --check` to detect type drift.

## Health

`GET /health` (outside `/api/v1`, no authentication) returns:

| Field | Meaning |
|---|---|
| `status` | `ok` when the process answers |
| `mode` | `local` or `public_demo` |
| `release_configured` | `true` in local mode when an audit key file and a checkpoint root are configured |
| `hosted` | `true` when the server's configured origin is https; the interface shows "Hosted demo" or "Local" from this field, never from the hostname |
| `commit` | the deployed commit (7 to 40 lowercase hex characters) from `ROOTSENTINEL_COMMIT`, else `RENDER_GIT_COMMIT`, else `unknown` |
| `max_upload_bytes` | the upload cap the interface enforces before sending |
| `visitor_mode` | `true` when [visitor mode](visitor-mode.md) is enabled; the sign-in page shows its button from this field |
| `visitor_upload_bytes` | the lower upload cap of a visitor session |

`/health` makes no database call, so a keep-alive request to it does not wake the database.
With `ROOTSENTINEL_CLIENT_IP_HEADER` set, a `/health` request without a valid header is
counted separately and does not advance the `unidentified` client counter; health probes
never reach the login limiter. The Host check runs before any client identification, and
only a route that uses the client key (sign-in) advances the `unidentified` counter.

## Audit transparency log

### ECS audit export

Administrators can call `POST /api/v1/audit/export?after=0&limit=100`
with their session cookie, CSRF header and same-origin request. The response
is a no-store attachment with one ECS 9.5.0 JSON document per line
(`application/x-ndjson`). `after` is exclusive and `through` is inclusive.
Omit `through` on the first request to capture the current audit watermark.
For each continuation, use `X-Audit-Next-After` as `after` and the original
`X-Audit-Through` as `through`. An absent next cursor means the range is
complete. Visitor rows are excluded before paging, so sequence gaps are normal.

The gateway verifies the audit chain and commits `AUDIT_ECS_EXPORTED` before
returning the page. Each download permits up to 100 records and 32 KiB.
The worker accepts one export at a time and returns 429 when that slot is
busy. The newly committed export event is beyond the captured watermark.

Each projected record carries `@timestamp`, `ecs.version`, `event.kind`
(`event`), `event.dataset` (`rootsentinel.audit`), `event.action`, and the
integer `event.sequence`. `decision_blocked` is an enforcement action and
carries no outcome field. The projection omits visitor events, identifiers,
raw event bodies, file metadata, audit MACs and key data. It cannot be used
to verify the cryptographic audit chain independently. Use the audit proof
and checkpoint workflows for that purpose.

The deliberate synthetic encoded-file case is a teaching analogy for
[MITRE ATT&CK T1027.013](https://attack.mitre.org/techniques/T1027/013/).
The gateway observes content and decisions within its transfer path.
Ordinary events carry no ATT&CK labels, attacker intent, destination claim
or confirmation of exfiltration.

The transparency routes are readable by the roles that can read the audit events (ADMIN and ANALYST); EMPLOYEE
gets 403, an anonymous caller 401. Signing on request is ADMIN only and needs the CSRF token like every other
mutation. All values are lowercase hex except `tree_size`, `leaf_index`, `first` and `second`.

| Response | Fields |
|---|---|
| Tree head | `log_id`, `tree_size`, `root_hash`, `timestamp`, `key_id`, `signature` |
| Inclusion proof | `leaf_index`, `tree_size`, `leaf_hash`, `path` |
| Consistency proof | `first`, `second`, `path` |

A parameter outside its range answers 422. A size larger than the log, or a head that was never signed, answers
404. `TRANSPARENCY_KEY_UNAVAILABLE` (503) means no signing key is configured; `AUDIT_LOG_INVALID` and
`AUDIT_LOG_ROLLBACK` (503) mean the stored log failed its own checks and every audited action is refused.
How to verify a head and a proof is in the [cryptographic specification](cryptographic-spec.md#audit-transparency-log-tree-and-signed-tree-heads).

## Visitor mode additions

| Route | Access |
|---|---|
| `POST /auth/visitor` | public; 404 while the mode is off; the sign-in Origin check, and a `Sec-Fetch-Site` header, when present, must be `same-origin` or `none`. Returns the session and a `visitor` object (`expires_at`, `idle_seconds`, `submissions_remaining`, `submissions_total`) |
| `GET /visitor/audit/events`, `GET /visitor/transparency/key`, `GET /visitor/transparency/sth`, `GET /visitor/transparency/proof/inclusion` | VISITOR only; the visitor's own events and the signed head that covers them |
| `include_visitors=true` on `GET /scans`, `GET /transfers`, `GET /incidents`, `GET /overview` | ADMIN only; by default these views exclude visitor sandboxes |

`GET /audit/events` labels each event `actor_kind` as `VISITOR`, `ACCOUNT` or `SYSTEM`. Visitor error codes, all 429
unless stated: `VISITOR_RATE_LIMIT`, `VISITOR_CAPACITY`, `VISITOR_DAILY_CAP`, `VISITOR_AUDIT_BUDGET`,
`VISITOR_SCAN_CAP`, `VISITOR_RELEASE_CAP`; `VISITOR_SESSION_ENDED` is 401. The full list of routes a visitor may call,
the caps and the audit arithmetic are in [visitor mode](visitor-mode.md).

## Canary token routes

Described in [canary tokens](canary-tokens.md). All three routes need a session. Visitors are refused by the default-deny
allowlist (403, nothing audited). Every response is `Cache-Control: no-store`.

| Route | Access | Behaviour |
|---|---|---|
| `POST /canaries` | ADMIN | Body `{"label": "..."}` with a label of 1 to 64 characters from `A-Z a-z 0-9 . _ -` that does not contain `RSC1` in any case (otherwise 422). Returns 201 with `id`, `label`, `created_at`, `revoked_at`, `synthetic`, and, **this once**, `token` and `decoy` (plain-text decoy document with the token embedded). Audits `CANARY_CREATED` with the label. `CANARY_LIMIT` (409) when 200 canaries exist |
| `GET /canaries` | ADMIN, ANALYST | `{"items": [...]}` with `id`, `label`, `created_at`, `revoked_at` and `synthetic` for each canary. Never a token and never a hash |
| `POST /canaries/{canary_id}/revoke` | ADMIN | Idempotent. Returns the canary. The first call sets `revoked_at` and audits `CANARY_REVOKED` with the label. A repeat changes nothing and writes no event. An unknown id answers 404 |

A scan under rule set `rs-policy-v3` can return the decision reason `CANARY_TOKEN_MATCHED`. The scan's
`detection.profiles` then has an entry with `profile_id: "rs-canary-v1"`. For that profile `asset_id` and `version_id`
both hold the canary id, `matched_chunks` is the number of occurrences, and `intervals` are the byte offsets of up to
the first 100 occurrences. The token and its hash never appear. `POST /policies` accepts `rule_set: "rs-policy-v3"`.

## Live feed

`GET /api/v1/feed`, upgraded to a WebSocket on the application's own origin (`wss://` when hosted). Administrators and
analysts only. It sends a short summary of each audit event after its transaction commits. It is a notification, not the
record: `GET /api/v1/audit/events` stays the source, and nothing sent here is accepted anywhere as a credential. The route is
not in `docs/openapi.json` (OpenAPI describes no WebSocket routes); the authorization matrix lists it separately.

**Handshake.** The browser's session cookie (path `/api/v1`) and an `Origin` header exactly equal to `ROOTSENTINEL_ORIGIN`.
Nothing goes in the URL. A refused handshake gets no data; browsers report it as close code 1006, so the interface then asks
`GET /auth/session` once.

**Server messages** (JSON text):

| `type` | Fields | When |
|---|---|---|
| `hello` | `v`, `head` (newest stored sequence), `heartbeat` (25), `lifetime` (900) | First message after accept |
| `event` | `v`, `seq`, `kind`, `ts`, `actor_kind` (`ACCOUNT`, `VISITOR`, `SYSTEM`), `resource_id`, and only for some kinds `state`, `reason`, `policy_id` | After the commit of each audit event |
| `heartbeat` | `v`, `head` (highest sequence published) | After 25 s without another message |

The client sends only `{"type":"ping"}` (at most 256 bytes, at most 5 per 10 s). Anything else closes the connection.

**Ordering.** `seq` is the audit sequence. A client that sees `seq` above its last plus one, or a `head` above it, reads
`GET /api/v1/audit/events?after=<last>` (the interface waits 1.5 s for a late message first, runs one read at a time and at
most one every 5 s).

**Close codes.**

| Code | Meaning | Client action |
|---|---|---|
| 4401 | No valid session, signed out, replaced or expired | Stop |
| 4403 | Origin, Host, mode or role refused | Stop |
| 4408 | Lifetime (15 min) or idle (75 s) limit | Reconnect |
| 4409 | This client fell 64 messages behind | Read the events again, then reconnect |
| 4429 | Too many attempts or inbound messages | Back off longer |
| 1013 | Connection caps full (32 in all, 4 per account, 8 per address) | Back off |
| 1001 | Application stopping (1012 from the server itself on SIGTERM) | Reconnect |
| 1008, 1009 | A message that is not a ping, or too large | Back off |

**`resource_id` by event kind.** No resource id is a session id, a token or derived from one.

| Kind | `resource_id` | Extra fields |
|---|---|---|
| `ASSET_REGISTERED`, `ASSET_RETIRED`, `ASSET_PROFILE_ADDED` | Asset id | None |
| `POLICY_CHANGED` | Policy version id | `policy_id` (the same id) |
| `TRANSFER_SUBMITTED`, `SCAN_COMPLETED`, `RELEASE_ATTEMPT`, `RELEASE_STARTED`, `STREAM_FINISHED` | Transfer id | None |
| `DECISION_ALLOWED` | Transfer id | `state` |
| `DECISION_BLOCKED` | Transfer id | `state`, `reason` when a canary fired |
| `TRANSFER_ERROR` | Transfer id | `state`, `reason` |
| `TRANSFER_EXPIRED`, `TRANSFER_STALE`, `DELIVERY_UNKNOWN` | Transfer id | `reason` |
| `RELEASE_DENIED` | Transfer id | `state`, `reason` |
| `INCIDENT_CREATED`, `INCIDENT_UPDATED`, `EVIDENCE_EXPORTED` | Transfer id of the incident | None |
| `AUDIT_VERIFIED`, `CHECKPOINT_CREATED` | None | None |
| `VISITOR_ENTERED`, `VISITOR_ENDED`, `VISITOR_EXPIRED` | Visitor account id (a random UUID, not the session) | None |
| `CANARY_CREATED`, `CANARY_REVOKED` | Canary id (a random UUID, never the token) | None |

## Evidence found inside base64 (rule set rs-policy-v4)

`POST /policies` also accepts `rule_set: "rs-policy-v4"`, with `cdc_threshold` as for v2 and v3. A scan under it decodes
base64 content (up to two levels) and judges the decoded bytes with the v3 rules. The response shape is unchanged. The
entries of `detection.profiles` that describe decoded content use the existing entry shape and carry one more field,
`encoding`, which is left out of every other entry:

```json
{"profile_id": "rs-fixed-sha256-v1", "chunk_count": 8, "matches": [...],
 "encoding": {"encoding": "base64", "depth": 1, "variant": "standard", "shift": 0,
              "encoded_span": [37, 10961], "decoded_length": 8192, "occurrences": 1,
              "aggregate": false, "omitted_after": 0}}
```

`profile_id` is the inner profile that matched (`rs-fixed-sha256-v1`, `rs-cdc-gear-v1` or `rs-canary-v1`), and the
`intervals` of its matches are byte ranges inside the decoded segment. `encoded_span` is where the encoded text sits in the
submitted file (for depth 2, the span of the outermost run). Identical decoded segments make one entry, with the first
span and `occurrences` as the count. An entry with `aggregate: true` is the combination of all runs at one depth; it has
no span and empty `intervals`, and `occurrences` is the number of runs it combines. Only decoded content with a match has
an entry, aggregates come first, at most 64 entries are returned, and `omitted_after` on the last one counts the rest.
The decision does not depend on what is shown. The decision reason is the inner rule's (`EXACT_PROTECTED_FILE`,
`BLOCK_THRESHOLD_MET`, `CDC_THRESHOLD_MET` or `CANARY_TOKEN_MATCHED`). A new reason, `RESCAN_LIMIT_EXCEEDED`, is a BLOCK
returned when the decoded size of an upload exceeds the decoder's bound. Decoded bytes are never returned.

## Winnowing and registry backfill

`POST /api/v1/assets/{asset_id}/profiles?expected_version=N` accepts the
original bytes as `application/octet-stream`. It requires the ADMIN role
and the normal mutation CSRF token. It returns the current version with
its profile completion status. A repeat request with the same version
and bytes returns the same status without another registry revision or
audit event. A stale version or mismatched content returns 409. A
fingerprint quota refusal returns 422. The backfill body is processed in
memory.

`POST /api/v1/policies` accepts opt-in `rs-policy-v5` or `rs-policy-v6` and an optional
`winnowing_threshold` of 128 through 2,097,152 bytes. Omitting the
threshold retains the current value or uses 2,048 bytes. A missing
profile on a current active version causes a 409
`WINNOWING_BACKFILL_REQUIRED`. Asset version responses distinguish
missing fingerprints from a completed profile that selected zero
fingerprints.

V6 adds a `transform` object on evidence for matched views, with ordered
`steps` and `transformed_size`. ZIP evidence also carries the zero-based
`member_index`. Its match intervals refer to that view. The manifest,
receipt and release remain tied to the uploaded bytes. A recognized
unsupported ZIP yields an indeterminate verdict and prevents release.

When the server offers them, the endpoint also accepts `rs-policy-v7` and `rs-policy-v8`. `GET /api/v1/policies/options`
(administrators) returns the `rule_sets` on offer and `unindexed_assets`, the number of current assets that v8 cannot compare
as source, or null when v8 is not on offer. A request that selects v8 while that number is not zero must repeat it in
`confirm_unindexed_assets`; otherwise the answer is a 409 `SOURCE_UNINDEXED_CONFIRMATION_REQUIRED`. The answer to a change
that selects v8 contains `unindexed_assets`. Evidence under these rule sets can have a `view` object, which names the
derived content that matched, and an entry with `uninspected_images`, the number of pictures that were compared by their
bytes only. See the [limits](policy-spec.md#known-limits-of-v7-and-v8).

Winnowing scan evidence uses `profile_id: "rs-winnowing-v1"` and adds
`distinct_fingerprints` to its version matches. Coverage and intervals
describe destination bytes. For this profile, `chunk_count` is the number
of distinct selected digests in an upload or segment. A depth aggregate has
no common count across its per-version interpretations and uses zero.
A qualifying match returns
`WINNOWING_THRESHOLD_MET`. Incomplete evaluations may return
`WINNOWING_LIMIT` or `WINNOWING_BACKFILL_REQUIRED` with
`INDETERMINATE`. See the [policy specification](policy-spec.md) for
activation and rollback.
