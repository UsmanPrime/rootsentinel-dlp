# Implemented threat model

## Final release boundaries

| Exposure | Control | Residual risk |
|---|---|---|
| Encoded or edited copies | Versioned raw matchers, bounded Base64 and opt-in v6 text, encoding and ZIP views | Unsupported formats and edits below thresholds can erase useful evidence |
| Receipt misuse | Authorization and audit correlation for receipt verification. Separate owner and single-use checks for release | A receipt depends on the service's shared secret and retained audit evidence |
| Audit export disclosure or overload | ADMIN authorization, exact origin, CSRF, verification and commit before delivery, visitor exclusion, fixed projection, one concurrent export per worker | Authorized recipients can redistribute the projected metadata. Independent verification requires the audit evidence workflow |
| Overstated detection coverage | Synthetic labels, separate raw and policy results, published latency boundaries and denominator definitions | A classroom corpus cannot establish accuracy on production data |

The gateway supplies no network destination or adversary attribution from a
content match. The encoded-file ATT&CK reference is limited to the deliberate
synthetic scenario in the [evaluation](security-evaluation.md).

The system evaluates authenticated uploads and enforces bounded single-use
downloads through its controlled gateway, locally and on the hosted demo. The product context and trust-boundary
diagram are in [architecture](architecture.md); this document specifies today's controls.

Trusted: backend process, OS, private runtime-directory owner, database operator,
authorized asset baseline and administrator. Untrusted: browser parameters, filenames,
payload bytes, cookie/proof submissions and other authenticated users. A compromised
host/key holder is outside the protection boundary. Database-only event modification
is checked by the Phase 03 HMAC chain and independent checkpoint. No cross-tenant
isolation claim is made; the deployment is a single workspace.

```mermaid
flowchart LR
  B[Untrusted browser] --> V[Same origin: Vite proxy in development, built frontend served by the API when hosted]
  V --> G[Origin Host size and public-mode guards]
  G --> A[Opaque session and role authorization]
  A --> I[Private temporary intake]
  I --> F[Immutable in-memory bytes]
  F --> D[Fingerprint and indexed detection]
  D --> P[Deterministic policy]
  P --> DB[(Atomic evidence persistence)]
  R[(Immutable registry and policy versions)] --> D
  R --> P
  DB --> B
```

| Abuse | Implemented control / test | Residual limitation |
|---|---|---|
| Session guessing or credential reuse | Random token, digest storage, Argon2id, expiry/revocation and bounded attempts | Restart resets throttling; no MFA |
| CSRF and hostile origin | Origin, Host, SameSite and CSRF checks | XSS or host compromise can act as user |
| Employee reads other scans/registry | Role plus ownership checks; cross-user tests | Own evidence reveals equality with protected material |
| Client chooses hashes | Hash server-received bytes; no registration hash input | Authorized malicious baseline remains possible |
| Traversal/filename injection | Strict display labels, generated tempfile name, no supplied storage paths | Not a hostile local filesystem admission adapter |
| Mutable upload source | One streamed temporary copy becomes immutable bytes; original never reread | Client can upload arbitrary bytes; no producer authenticity |
| Partial/oversized upload | Count actual bytes against the configurable upload cap, 60-second intake timeout, declared-length consistency, cleanup | Process crash may leave platform-dependent temporary files; no secure erasure claim |
| Memory/query amplification | Upload cap `ROOTSENTINEL_MAX_UPLOAD_BYTES` (default 1 MiB, at most 2 MiB, because a worst case scan costs about 65 MiB per MiB of input), two intake slots, batched indexed lookup, evidence caps, bounded pages | Sustained authenticated traffic can exhaust disk metadata; operator quotas/retention later |
| Availability on small hosting (one worker, 0.15 CPU, 512 MB) | The decode step runs in a worker thread and before the registry lock; two intake slots, a third upload is refused at once (503, `Retry-After: 5`); the registry lock wait is bounded at 15 seconds on both databases; the decode total is bounded and a larger one is blocked; `/health` makes no database call and answers on the event loop; visitors upload at most 64 KiB | An authenticated user can keep both slots busy and so refuse other uploads for the length of a scan (up to about 5 to 7 seconds for a 1 MiB worst case input on the hosted plan); the interpreter is shared, so other requests slow down while a decode runs (measured: `/health` about 40 ms instead of 1 ms); no per-account scan quota |
| Historical changes | Immutable-version DB triggers and immutable persisted evaluations | DBA can disable triggers; HMAC verification detects covered event tampering without keys |
| Concurrent policy/registry edit | Shared state transaction lock and optimistic version preconditions | Serialized writes limit throughput |
| Infrastructure failure | Rollback and INDETERMINATE response, never authorized release | Unavailable DB cannot persist its own failure |
| Logs disclose input | Allowlisted errors, hidden SQL parameters, no body logging; sentinel tests | Operator/infrastructure logs still need review |
| Public upload exposure | Visitor mode creates a scoped sandbox with synthetic assets and canaries, limited submissions and default-deny route access. Operational accounts keep their own authorization checks | Public clients share host capacity. A visitor can observe only their own activity and synthetic matches |
| Shifted content, or content with bytes inserted or removed | Closed under policy rule set `rs-policy-v2`: the content-defined profile `rs-cdc-gear-v1` finds the chunks behind the change (`test_profiles.py`, `test_cdc.py`). Open under `rs-policy-v1`, where the miss is still asserted | Needs an asset version that carries content-defined chunks; repetitive content without a cut point and files of very few chunks can still be missed; see the [detection specification](detection-spec.md#testable-limitations) |
| Re-encoded or compressed content | V4 adds bounded Base64. V6 adds bounded independent views for supported text, encodings and ZIP entries | No recursive v6 transformations or document semantics. Unsupported formats and below-threshold edits remain outside coverage |
| Archive expansion and unsafe entries | V6 validates structure and bounds directory bytes, entry count, expansion and evidence. It refuses unsupported archives and never extracts entries to disk | Inspection uses worker capacity and can refuse legitimate archives. Hosted latency readiness remains unverified |
| Chosen chunk boundaries | The gear table is public, so a sender can predict the cut points of a file. Minimum 512 and maximum 8,192 bytes bound every chunk; evidence caps bound lookups | A sender who edits inside every chunk defeats chunk matching, as editing every block defeats block matching |
| Transfers outside this application | No claim of prevention | All other network/OS exfiltration paths remain possible |

Runtime directories must be external to source and known synchronized storage.
POSIX directory permissions are checked for 0700; Windows relies on the private
user-profile parent ACL, which operators must inspect before using non-synthetic data.
The application rejects configured symlink/junction storage directories, but does
not claim to withstand a local attacker who can replace private parent directories.
Temporary files are closed/unlinked on normal errors, disconnects and cancellation;
their bytes briefly exist in plaintext and are not securely erased from disks/RAM.

SHA-256 is unkeyed. Session tokens rotate at login and can be revoked; password reset
revokes existing sessions. Audit integrity keys are independently generated, stored
outside the database and source, rotated with key IDs and checkpointed externally; see
the [audit specification](audit-spec.md).

## Phase 03 implemented boundary

See [transfer invariant](transfer-spec.md) and [audit trust assumptions](audit-spec.md).
The only payload route is an authenticated owner-only POST release. BLOCK, stale/expired
revisions, missing/altered snapshots, missing keys, failed mandatory audit or checkpoint
operations cannot construct a payload response. Current policy/registry locking is checked
at acquisition, not continuously during network delivery. The immutable buffer defeats
path mutation after capture. No recipient-storage/exactly-once guarantee is claimed.

Windows DACL and POSIX mode checks reject broad storage permissions. The host, application
identity and operator-owned parents remain trusted. HMAC protects canonical event fields
against database-only modification without keys; it does not authenticate every mutable
application table or defeat a compromised key/host. Tail truncation needs an independent
trusted checkpoint. Pre-Phase-03 records have no retroactive HMAC guarantee. Runtime and
checkpoint failures may deny service; safety is prioritized over automatic retries.

Resource limits: upload cap `ROOTSENTINEL_MAX_UPLOAD_BYTES` (default 1 MiB, at most 2 MiB), two processing slots, 20 pending snapshots globally, ten per account,
`ROOTSENTINEL_TRANSFER_RATE_PER_MINUTE` transfer attempts per account per minute (default 30,
10 on the hosted demo) and 120 globally, 20,000 audit events.
Deployment is one worker; restart clears in-memory rate buckets. Analysis notes are
user-entered text: do not paste sensitive source or secrets into them. Export is unsigned
metadata, not independently certified forensic evidence.

## Phase 04 frontend boundary

Route guards and hidden controls do not grant authorization. Every mutation retains
server-side RBAC, ownership, Origin and CSRF checks. The client stores no sessions in
localStorage and clears private views on logout/401. GET requests abort on navigation.
React escapes untrusted text; no raw HTML rendering is used. Downloads use server
generated names and a browser digest/length comparison before Blob saving. This is
additional defense, not a replacement for pre-release server byte verification.
Overview counts and tree views expose only authorized metadata; public mode remains
closed. The API serves the built app from the same origin. Every response carries an
enforced Content-Security-Policy (`default-src 'none'`, `script-src 'self'`, `style-src 'self'`,
no `'unsafe-inline'`), locally and hosted; the interface has no inline scripts or inline
style attributes.

## Phase 05 staging agent boundary

The agent ([staging-spec](staging-spec.md)) is a separate, standard-library client of the controlled gateway. It adds no
release path and no decision logic; it enforces the gateway's outcome on one directory. Trusted: the operator-owned
state/quarantine/outbound directories, the gateway and the host OS. Untrusted: everything an employee can put in the
staging directory (bytes, names, links, timing) and the network path to the gateway.

| Abuse | Implemented control / test | Residual limitation |
|---|---|---|
| Copy a protected file under another name | Server-side exact/block match, quarantine, no release (`test_c2_…`) | Names are never trusted either way |
| Partial copy of protected content | Block threshold applies (`test_c3_…`: two aligned blocks and a single aligned block blocked) | Below-threshold copies are allowed by policy |
| Shifted copy, or copy with an inserted line | Blocked and quarantined when the gateway's active policy uses rule set `rs-policy-v2` (`test_profiles.py`). Under `rs-policy-v1`, the default of a fresh gateway and of the agent's test gateway, not detected; **asserted as known misses** (`test_c3_…`) | The agent has no detection of its own; the outcome is the gateway policy's |
| CRLF, UTF-16, compressed or archived copy | The historical fixed-policy staging tests assert known misses. The gateway can inspect supported forms if v6 is active | The agent uses the gateway verdict and has no separate decoder |
| Symlink, junction, hardlink, FIFO or device placed in staging | Classified by `lstat`, rejected and never read (`test_c5_…`, `test_fsutil_cli.py`); symlink swapped after observation is not followed (POSIX `O_NOFOLLOW`) | Windows has no `dir_fd`: a small check-to-use window remains against a hostile writer who can replace operator-owned parents |
| Nested folder to smuggle content | Nonrecursive; nested files are never read and never delivered | They stay in staging unscanned |
| File still being written | Stability polling; `.ready` hint (`test_c4_…`) | A paused writer looks finished; a partial file may be delivered, then the whole file later |
| File edited after it was scanned | Delivered bytes are the released, digest-verified bytes; the source is deleted only if unchanged (`test_file_edited_after_…`) | The edit is processed as a new file |
| Gateway down, throttled, timing out, or answering with errors | Fail closed; same-key replay so no duplicate transfer; bounded backoff (`test_pipeline_faults.py`) | Delivery can be delayed indefinitely |
| Tampered or truncated release body | Length and SHA-256 must equal the local digest; mismatch is never delivered | The single use is spent and a fresh evaluation is needed |
| Crash at any step | fsync'd journal, `RELEASING` journaled before the single-use call, recovery table (`test_c7_…`, `test_c9_…`) | A crash between release and write spends the release; it stays visible in the audit trail |
| Registry or policy changed after ALLOW | Gateway returns STALE; nothing delivered; fresh transfer rescans (`test_c8_…`) | Changes are checked at release, not continuously |
| Credential disclosure | No password option or environment variable; private file or hidden prompt; allowlisted journal fields; no secrets in logs, reports or errors (`test_no_credentials_…`) | **Windows file ACL is not verified by the agent**; path rules only |
| Over-privileged agent account | Aborts unless the account role is EMPLOYEE | A compromised agent account can do what that employee can |
| Producer writes straight to outbound | Operator permission separation | Not enforceable on a one-user Windows machine; shown on hosted Linux CI with a second uid (run 42268818788) |
| Other channels (USB, e-mail, cloud sync, clipboard, other apps, direct copy) | **No claim** | Entirely outside the agent |

The journal and quarantine directories hold original file names and, for blocked files, the blocked content. They are
operator-private and are not secured against a host administrator or the agent's own account. Power loss on Windows is
handled by re-verifying disk state during recovery, not by directory fsync, which Windows does not offer.


## Hosted presenter-demo surface (Phase 06A)

Scope: one free-tier container (the gateway, the built frontend and `bootstrap`) in front of a free PostgreSQL service, reached over
https through the host's reverse proxy. **No anonymous or visitor access exists**; every account is created by the operator.
It is deployed; the measurements are in the [Phase 06A evidence](evidence/phase-06a.md). The staging agent stays local and
independent of this surface.

| Threat | Control (test) | Residual risk |
|---|---|---|
| Unauthenticated use of the API | Every `/api/v1` route except sign-in and the session check answers 401 (the session check answers 204 and reveals nothing); a test iterates all routes and fails if an unexpected route appears (`test_every_anonymous_api_route_is_denied_...`) | Sign-in itself is open to guessing within the existing limits (5 per user, 15 per client and 30 overall per minute) |
| `public_demo` weakened | Unchanged: every API route stays denied (`test_public_demo_still_denies_every_api_route`) | None added |
| Forged `Host` or `Origin` | Exact Host allow-list (origin plus explicit extra hosts, no wildcards) and exact Origin on every non-GET, also for static files (`test_host_and_origin_checks_...`) | A misconfigured origin makes the site return 400 until fixed |
| Spoofed client address evades the per-client login limit | Header mode (`ROOTSENTINEL_CLIENT_IP_HEADER=True-Client-IP` on the hosted demo): the key is the one address in that header; a missing, repeated or invalid value goes to one shared `unidentified` bucket; `X-Forwarded-For` is ignored; startup refuses the header together with nonzero hops (`test_client_ip.py`). Hop-count mode remains available and is tested (`test_login_throttle_keys_on_the_trusted_forwarded_address_...`) | Relies on Cloudflare overwriting `True-Client-IP` in front of Render; re-verify after any edge change. A classroom NAT shares one bucket |
| Path traversal or secret exposure through static files | Only GET and HEAD; the resolved path must stay inside the frontend directory; dot-files and backslashes refused; unknown file-like paths are 404, not HTML (`test_static_serving_cannot_leave_...`) | A symlink test is skipped on Windows (runs on Linux CI) |
| API documentation reveals the surface | Interactive docs and `/openapi.json` are off for hosted and `public_demo`; the schema is public in the repository anyway | None meaningful |
| Transport and browser hardening | Enforced CSP on every response (no `'unsafe-inline'`); HSTS when hosted (no preload, no subdomains); `X-Frame-Options: DENY`; `no-store`; nosniff (`test_hosted.py`; the browser acceptance job fails on any CSP violation) | The CSP does not stop a malicious same-origin script that the build itself contains |
| Secrets in the repository, image or logs | Key file and account hashes arrive as platform secret files; hashes only, never passwords; `bootstrap` and the entrypoint print counts and generic errors; access logging is off; CI uses throwaway secrets (`test_bootstrap_*`, publication audit) | The platform operator and anyone with the dashboard can read the key and the database URL; host compromise is out of scope |
| Privilege on the host | The server runs as uid 10001; root is used only to copy two files (the CI `container` job, a required check, verifies the server uid) | A container escape or a malicious dependency is not addressed |
| Audit stream filled or fail-closed | Hosted per-account transfer limit (10 per minute in `render.yaml`; the code default is 30), 1 MiB upload cap, the smoke test prints the sequence number; the audit still fails closed at 20000 events | Only authenticated accounts can add events, but a leaked class password can still exhaust the stream; recovery means a new database |
| Free-tier restarts and sleep | Restart recovery marks interrupted transfers `ERROR` or `DELIVERY_UNKNOWN`; a vanished snapshot makes release fail closed | In-flight demonstrations can be lost; retained snapshots and checkpoints are not durable |
| Audit rewrite after a restart | The HMAC chain and the key held only by the app host; signed tree heads stored in the database: at startup the tree is rebuilt and must match the latest head, or every audited action is refused (`test_transparency_log.py`) | Truncation or rollback **that also removes the stored heads** is not detected by the gateway itself; it is detected by any party that kept an earlier head outside the database (browser tab, `scripts/witness.py`, an exported bundle). Not forensic evidence. |
| Uploaded content | Authenticated accounts only; 1 MiB by default and on the hosted demo (2 MiB at most); never executed or decompressed; removed on BLOCK, release or expiry; the interface asks for synthetic data | The reminder is not a control: a user can still upload real data, and chunk hashes and the label persist in the database |
| Supply chain | Locked Python and Node dependencies; every Python pin carries SHA-256 hashes, so pip refuses a changed file or an unlisted package; base images pinned by tag | Hashes are those published by the package index at lock time, not an attestation of the source; no image digests |

Gateway invariants are re-asserted in the hosted configuration (`test_hosted_*`): a scan ALLOW is not a release credential, release
is single use and owner-only, a BLOCK never delivers, and a broken audit chain stops the release.

## Audit transparency log (delta)

What the signed tree heads add to the audit chain, and what they do not. Encodings and key handling are in the
[cryptographic specification](cryptographic-spec.md#audit-transparency-log-tree-and-signed-tree-heads); behaviour is
in the [audit protocol](audit-spec.md#transparency-log-signed-tree-heads-over-the-chain).

| Threat | Control (test) | Residual risk |
|---|---|---|
| Stored events edited, removed or reordered under a signed head | The head's root no longer matches: refused at startup, by full verify, and by any holder of that head (`test_a_stored_event_altered_before_the_last_head_fails_closed_at_restart`, `test_an_edit_under_a_signed_head_is_caught_by_full_verify_and_at_restart`) | Between restarts a release reads again only the events after the latest head; an edit under it is caught at the next restart or full verify, not by that release |
| Events after the latest head edited | Read again and checked before every release (`test_only_the_events_after_the_last_head_are_read_again_at_release`) | None added |
| Database truncated or rolled back | With heads left in place: refused at startup. Under a running process: `AUDIT_LOG_ROLLBACK`. Against a head kept outside the database: the consistency proof fails or the log is smaller (`test_truncating_...`, `test_a_database_rolled_back_under_a_running_process_is_refused`, `test_the_witness_detects_a_rollback_and_keeps_its_saved_head`) | **A party with no earlier head cannot detect a rollback** that also removes the heads; the gateway after a restart is such a party (`test_a_rollback_that_also_removes_the_heads_is_detected_only_with_a_head_kept_outside`) |
| Stored head edited, replaced or forged | Append-only triggers; one head per size; every use verifies the Ed25519 signature and the root (`test_stored_heads_cannot_be_updated_or_deleted`, `test_an_altered_stored_head_fails_closed_at_restart`) | A database owner can drop the triggers and **delete** heads; they cannot forge one without the signing key |
| Forked log (two histories shown to different parties) | One head per size in the database; a witness rejects two roots at one size and any head that does not extend its saved one (`test_a_fork_another_log_and_a_tampered_state_are_rejected`) | Two parties that never compare heads can be shown different logs by whoever holds the signing key |
| Release without a recorded, signed head | Submission and release refuse without the signing key; the release transaction fails unless a head covering `RELEASE_STARTED` is signed and verifies; a failed signing leaves no event and no head (`test_release_is_refused_when_signing_fails_and_nothing_is_left_half_done`) | None added |
| Signing key stolen | Separate private file, permission checks, never printed, never sent to the browser (`test_the_key_route_shows_public_keys_only`, `test_the_tool_creates_a_private_key_file_...`) | The key lives on the application host: host compromise or the hosting dashboard exposes it, and its holder can sign any head. Heads saved by a witness before the theft keep their meaning |
| Export altered after download | The bundle's events, proofs and head are checked offline against a pinned key (`test_an_exported_bundle_verifies_offline_and_every_change_is_caught`) | Only the transparency section is covered; the incident text around it is not signed |
| Proof endpoints used to exhaust the service | Role-gated like the audit events; every parameter bounded; proofs come from memory (`test_every_parameter_is_bounded`) | Each proof request takes the audit head lock briefly |

The log shows that events were recorded and not later changed. It does not show that every action was recorded, and
it says nothing about what happened outside the gateway.

## Visitor mode surface (delta)

| Threat | Control | Residual risk |
|---|---|---|
| A visitor reaches an administrative route | default deny in the shared dependency; a test fails for an unclassified route | a new route written without the dependency is public by construction; the route enumeration test covers it |
| A visitor reads real data or other visitors' data | own-rows scoping by sandbox id; visitor scans match `assets.synthetic` only; dedicated `/visitor/` audit routes; foreign identifiers answer 404 | none known beyond the shared audit chain itself, which carries only identifiers, digests and sizes |
| Visitors exhaust the shared audit chain and lock out real users | audit ceiling 14,000 (entry, submissions and release attempts refused), per session and daily caps, release attempt cap | a leaked or shared client address can use the daily cap; the ceiling then protects the chain |
| Session abuse (fixation, role change) | server issued tokens, no role change route, kill switch ends live sessions | none beyond the normal session model |
| Flood of entries | per address and global caps, 429 before any database work for the per address limit | the per address limit is in memory and resets on restart; the database caps do not |
| Idle cost | no timer; cleanup is lazy and bounded; an idle process makes no database call | none |

## Canary tokens (delta)

What canary tokens (rule set `rs-policy-v3`) add to the gateway, and what they do not. Behaviour is in
[canary tokens](canary-tokens.md) and the [policy specification](policy-spec.md#rs-policy-v3).

| Threat | Control (test) | Residual risk |
|---|---|---|
| A decoy's content leaves through the gateway | Any registered, active token in the whole content blocks, whatever the thresholds or the partial matching switch (`test_a_registered_token_blocks_wherever_it_sits`, `test_the_canary_rule_ignores_block_enabled_and_keeps_the_meaning_of_qualifying_versions`) | Only plain text is found, and only when the policy is `rs-policy-v3` |
| A token is split across a chunk boundary to avoid detection | The whole content is searched, not chunks (`test_a_token_that_straddles_a_content_defined_chunk_boundary_is_found`) | None for contiguous text |
| The service leaks the token | Only a domain separated SHA-256 is stored; the token is shown once; no table, audit payload, log line or scan evidence holds it (`test_create_shows_the_token_once_and_never_returns_it_again`, `test_the_decoy_itself_blocks_and_the_evidence_holds_no_token_and_no_hash`) | The operator who creates a canary holds the token and the decoy |
| A token is written into the audit trail through the label | Labels allow `A-Za-z0-9._-` only and refuse `RSC1` in any case (`test_label_rules`, `test_the_token_cannot_reach_an_audit_event_through_the_label`) | None known |
| A visitor learns which tokens are registered | Visitor scans check only the synthetic canary; a real token and an unregistered one give the same answer (`test_a_visitor_matches_only_the_synthetic_canary`) | The synthetic token is public by design |
| A canary block is released or bypassed | The block follows the normal BLOCK path: no release, no role bypass, an incident of severity HIGH (`test_a_canary_block_never_delivers_and_admins_have_no_bypass`) | An administrator can choose an older rule set in a new, audited policy version |
| A canary is edited or removed to hide a hit | Append-only except one revocation: the trigger allows only `revoked_at` NULL to a value with every other column unchanged, and refuses deletes (`test_table_has_no_plaintext_column_and_is_revoke_only`) | A database owner can drop the trigger, as with every append-only table |
| A flood of look-alike strings exhausts the scan | At most 10,000 distinct candidates per upload, then INDETERMINATE (`test_too_many_candidates_fail_closed`); the scan time added is about 0.3 ms per MiB | None added |
| Re-encoding, compression, retyping, screenshots | V4 checks supported Base64. V6 also checks supported normalized text, whole-input encodings and ZIP entries | Unsupported views and altered or split tokens can be missed. See [canary limits](canary-tokens.md#limitations) |

## Base64 decode layer (delta)

What rule set `rs-policy-v4` adds, and what it does not. Behaviour is in the [detection specification](detection-spec.md#base64-decode-layer-rs-policy-v4)
and the [policy specification](policy-spec.md#rs-policy-v4).

| Threat | Control (test) | Residual risk |
|---|---|---|
| A protected file or a canary is base64 encoded to pass the raw byte match | Encoded runs are decoded and every decoded segment is matched like a file (`test_every_encoded_variant_is_allowed_by_v3_and_blocked_by_v4_with_the_right_reason_and_span`) | Other encodings, compression and encryption are not decoded |
| The encoding is varied: URL-safe alphabet, MIME or PEM wrapping, a data URI, a JSON or XML string, nesting, leading junk glued to the run | Each is a run or an alignment variant (`tests/test_rescan_decoder.py`) | Junk inside the run, escapes such as `\/` in JSON, and runs below 32 characters |
| A file is cut into pieces below the threshold, each piece encoded alone | The matches of all runs at one depth are judged together (`test_a_file_split_into_pieces_each_below_threshold_is_blocked_by_the_depth_aggregate`) | Pieces in separate files or fields, or pieces too short to be a run |
| A match is double counted | Each layer is judged on its own, depths are never combined, alignment variants of one run are alternatives, identical segments are counted once per run (`test_thresholds_are_never_summed_between_depths`) | None known |
| Encoding is nested deeper than the decoder looks | Depth 3 is not decoded; the test pins it (`test_depth_three_is_not_decoded_a_documented_limitation`) | Open by design |
| A crafted upload exhausts memory or time | The decoded total is bounded; beyond it the decision is BLOCK `RESCAN_LIMIT_EXCEEDED`, never ALLOW (`test_exceeding_the_decoder_bound_blocks_with_its_own_reason_and_never_allows`). The number of queries does not depend on the number of segments (`test_the_number_of_queries_does_not_depend_on_the_number_of_layers`) | A scan of the largest allowed upload is slow on a small host; see the scan time table |
| Decoded bytes leak into logs, audit events, responses or tables | The decoder logs nothing, evidence holds hashes, offsets and spans only (`test_decoded_bytes_appear_in_no_log_audit_event_response_or_table`) | None known |
| A visitor learns what real assets or canaries exist through decoded content | Decoded segments are matched against synthetic assets and the synthetic canary only (`test_a_visitor_upload_with_an_encoded_real_asset_does_not_match_and_synthetic_encoded_content_does`) | The synthetic set is public by design |
| An encoded copy is released | The block follows the normal BLOCK path: no release, no role bypass (`test_a_v4_block_never_delivers_cannot_be_released_and_admins_have_no_bypass`) | An administrator can choose an older rule set in a new, audited policy version |
| Trimming the evidence hides the reason | The decision is computed on everything and trimmed only afterwards (`test_trimming_the_evidence_never_changes_the_decision`) | A decoded entry that qualified can be among the entries not shown; the omitted count says so |

## Live feed (delta)

What the live feed (`GET /api/v1/feed` upgraded to a WebSocket, [API](api.md#live-feed)) adds, and what it does not. The feed
tells signed-in administrators and analysts that an audit event was committed. It is not the record, takes part in no
decision or release, and is never a credential. Code: `backend/app/feed.py`, `backend/app/feed_api.py`,
`frontend/src/lib/feed.ts`.

| Threat | Control (test) | Residual risk |
|---|---|---|
| Cross-site WebSocket hijacking: a page on another site opens the feed with the analyst's cookie | Before accept, `RequestGuard` requires an Origin exactly equal to `ROOTSENTINEL_ORIGIN`; a missing, `null`, differently cased, longer or other-port Origin is refused before any session lookup (`test_a_wrong_origin_is_refused_before_accept_and_before_any_session_check`, `test_a_missing_origin_is_refused`). The Host check and the public-mode gate apply as for HTTP (`test_a_foreign_host_is_refused`, `test_public_demo_mode_refuses_the_feed`). SameSite=Strict on the cookie is defence in depth | A non-browser client can send any Origin, but it then needs a valid session cookie as well |
| Handshake without a valid session | The session cookie used by REST, checked before accept with one read: no cookie, expired, revoked and disabled accounts are refused and receive no data (`test_no_cookie_is_refused_before_accept`, `test_an_expired_session_is_refused`, `test_a_revoked_session_is_refused`, `test_a_disabled_account_is_refused`). No token or session id is ever put in the URL | The browser sees only a failed handshake; the interface asks `/auth/session` once to tell signed out from refused |
| Wrong role | ADMIN and ANALYST only, the roles that can read `GET /audit/events`; EMPLOYEE and VISITOR are refused before accept; the route is in the authorization matrix and not in the visitor allowlist (`test_websocket_authorization_matrix`, `test_every_websocket_route_has_an_access_rule`, `test_a_visitor_is_refused_and_the_route_is_not_on_the_visitor_allowlist`, `browser_live_feed.py`) | None added |
| Data exposure | One allowlist per event kind: sequence, kind, time, actor kind (ACCOUNT, VISITOR or SYSTEM), resource id, and only `state`, `reason` and `policy_id` where the kind carries them. No digest, size, MAC, actor id, label, scan or incident id, content, token, key material, address, session or CSRF value (`test_the_message_has_exactly_the_allowed_keys`, `test_no_forbidden_field_or_value_reaches_a_message` for all 26 kinds, the canary and release tests, `browser_live_feed.py` checks every frame) | The timing of events is visible to the roles that can already read them |
| The feed is taken as the truth | Messages are sent only after the outermost commit; a rolled-back transaction or savepoint sends nothing; every message carries the audit sequence; the client fills gaps from `GET /audit/events` (`test_a_failed_append_transaction_publishes_nothing`, `test_a_rolled_back_savepoint_publishes_nothing_of_its_own_and_keeps_the_outer_events`, `test_a_gap_from_an_event_the_hub_never_saw_is_filled_by_the_rest_resync`, `feed.test.ts`) | A dropped message delays the panel until the next heartbeat or resync; the audit page is the record |
| A feed fault changes enforcement | Staging is a dict in memory; the hand-off is `call_soon_threadsafe`; no hook can raise into a transaction; a broken publisher, a broken delivery or full queues leave decisions and audit rows identical (`test_feed_faults_change_no_decision_and_no_audit_row`, `test_a_staging_fault_never_fails_the_append`, `test_a_publisher_that_raises_never_fails_the_committed_transaction`, `test_publishing_after_the_loop_closed_is_harmless`) | None known |
| Denial of service on a 512 MB, 0.15 CPU, one-worker host | 32 connections in all, 4 per account, 8 per client address; 20 attempts per address and 60 in all per minute, checked before the session read; 64 queued messages per connection, then closed with 4409 (resync); inbound messages of 256 bytes at most (1 KiB at the server), only `{"type":"ping"}`, 5 per 10 s; 75 s idle limit; protocol ping every 25 s; compression off; refusals write no audit event (`test_caps_refuse_with_try_later`, `test_connection_attempts_are_rate_limited_before_the_session_check`, `test_a_slow_consumer_is_closed_with_resync`, `test_an_oversized_inbound_message_closes`, `test_an_inbound_flood_closes`, `test_a_refusal_writes_no_audit_event`) | All limits are in memory for one worker and reset on restart. The per-address limits key on the same client address as the sign-in limiter; if the edge does not set the client header on WebSocket upgrades, every handshake shares one key, so the per-address limits act as global ones (the global cap still holds) |
| A session that ends keeps receiving events | Sign-out and a replacing sign-in close that session's sockets in process; expiry closes at the session's end time without a database call; every connection is re-authenticated at least every 15 minutes (`test_sign_out_closes_that_sessions_socket_only`, `test_signing_in_again_closes_the_replaced_sessions_socket`, `test_session_expiry_closes_the_socket_without_a_database_call`, `test_the_lifetime_limit_asks_the_client_to_reconnect`) | A password, role or account change made with `app.cli` or the bootstrap runs in another process and cannot notify this one: it takes effect at the next handshake, within 15 minutes (`test_a_role_change_takes_effect_at_the_next_handshake`) |
| Idle cost (Render hours, Neon compute) | Heartbeats, timers and pings stay in process: 8 connected idle clients over a simulated idle hour make no database call (`test_idle_connected_clients_make_no_database_call`). The interface closes the feed when the tab is hidden and after 30 minutes without input, and reconnects only on request (`feed.test.ts`, `LiveFeed.test.tsx`) | Each handshake reads the session once, so an open feed reconnecting every 15 minutes wakes the database that often. Client pings are inbound messages, which keep a free Render instance awake while a feed is open |
| Script injection through event fields | The panel renders text nodes only; the interface has no `innerHTML` or `dangerouslySetInnerHTML`; the CSP stays without `unsafe-inline` and names the exact WebSocket origin in `connect-src` (`LiveFeed.test.tsx`, `test_the_csp_header_names_the_exact_websocket_origin_and_nothing_wider`, `browser_live_feed.py`) | None known |
| A socket outlives the server or a test | Shutdown closes every socket with 1001 before the lifespan ends; a cancelled connection always unregisters; the test suite's leak check fails a module that leaves a lifespan, a socket or a test portal running (`test_shutdown_closes_every_socket_with_going_away_before_the_lifespan_ends`, `test_a_cancelled_connection_still_unregisters_frees_the_caps_and_gets_no_events`, `test_leak_check.py`) | Under uvicorn, a SIGTERM makes the server close open sockets itself (code 1012) before the lifespan runs; the interface reconnects after the restart |

In the server process, a bounded admission ticket spans the session read and socket registration. A session
revocation invalidates overlapping tickets and cuts off matching registered sockets before the database commit.
That cutoff prevents new queue entries and new send permissions for hello, heartbeats and already queued events.
A send that acquired permission before the cutoff may still complete. The cutoff holds even if the asynchronous close
is delayed. A successful revocation closes with 4401. A rolled back revocation can require a reconnect because the
interrupted feed may have missed events. Neither path changes an independent session for the same user. The admission
and delivery guard adds no database calls, and does not coordinate with separate server, CLI or bootstrap processes.

Known limitation found while testing the feed, not changed by it: the audit service's in-memory transparency tree counts a
released savepoint as committed. The application uses no savepoints; if one were added and its outer transaction rolled
back, the next append would be refused with `AUDIT_LOG_ROLLBACK` (fails closed).
