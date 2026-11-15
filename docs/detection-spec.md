# Detection specification

Detection compares the raw bytes of a submitted file with registered protected assets. It has two
profiles. `rs-fixed-sha256-v1` is the Phase 01 cryptographic profile and is unchanged: no hash,
descriptor, tree rule, fixture or public cryptographic function of it changed. `rs-cdc-gear-v1` is a
second, separate profile that cuts a file at positions chosen by its content.

`app.detection.detect(session, fingerprint, registry_revision)` returns the fixed profile's evidence.
`app.profiles.extend(...)` adds the evidence of every other profile the active policy names.
`app.policy.evaluate(...)` returns a separate decision. `app.scans.run_scan(...)` authorizes the actor,
fingerprints frozen input, locks registry state, reads the active policy, detects, evaluates and
persists all records in one transaction. Detection itself has no delivery, forwarding, download or
release capability; release is a separate gateway step ([transfer specification](transfer-spec.md)).

## Profile registry

`backend/app/profiles.py` is a registry in front of `detection.py`. A profile has an id, a version,
published parameters and three functions: fingerprint bytes, store an asset version's fingerprint, and
match an upload's fingerprint against the current versions of the active assets.

| Profile | Version | Fingerprint | Stored rows | Matcher |
|---|---|---|---|---|
| `rs-fixed-sha256-v1` | 1 | `crypto.fingerprint_bytes` (unchanged) | `asset_chunks` (unchanged) | `detection.detect` (unchanged) |
| `rs-cdc-gear-v1` | 1 | `crypto.cdc.cdc_chunks` | `asset_cdc_chunks` | `profiles._match_cdc` |

Rules of the registry:

* A registered profile is never replaced or altered. A new detection method is a new profile with a new
  id, and registering an id twice is an error.
* The fixed profile is registered as it was. Its code path, its outputs, its stored rows and its test
  vectors (`fixtures/manifest.json`, `backend/tests/test_crypto.py`) are byte-identical.
* An unknown profile id fails closed with `UNSUPPORTED_PROFILE` (INDETERMINATE).
* `GET /api/v1/detection/profiles` lists the profiles and their parameters for every signed-in role. The
  list is built from constants and reads no table.

Which profiles a scan evaluates is decided by the active policy's rule set
([policy specification](policy-spec.md)): `rs-policy-v1` evaluates the fixed profile only,
`rs-policy-v2` evaluates both.

## Registry lifecycle

Administrators register bytes; callers cannot supply authoritative digests.
Empty protected registrations are rejected. Each version has a UUID, monotonic
asset-local version number, registration actor/time, revision, manifest and ordered
chunk rows. Labels are unique, case-sensitive ASCII display metadata, never paths.
An identical version within the same asset returns 409; separate labels may register
the same bytes, intentionally retaining shared attribution.

Adding a version requires `expected_version` equal to the asset's current version.
Only the current version of each non-retired asset participates in new scans.
Older versions remain retrievable and referenced by earlier scans. Retirement is
idempotent, increments the registry revision once, and retains all historical rows.
Retired assets cannot receive new versions; register a new asset.

### Which versions carry which profile

A new asset version is fingerprinted with every registered profile at registration, in the same
transaction. The raw bytes of an asset are not stored, so a profile cannot be computed later:

* A version registered before `rs-cdc-gear-v1` existed keeps only its fixed-profile rows. Migration
  `0005` adds no fingerprints. Such a version still matches through the fixed profile and is simply
  absent from content-defined lookups until a new version of the asset is registered.
* The asset details page and `GET /assets/{id}/versions` state this per version
  (`profiles[].fingerprinted`).
* The hosted seed assets are the one exception, because their bytes are constants of
  `backend/app/bootstrap.py`. At every container start bootstrap gives a seed's current version the
  missing content-defined rows when its stored size and SHA-256 equal the seed bytes
  (`registry.add_missing_profiles`). Only rows of the missing profile are inserted. The registry
  revision advances by one (action `PROFILE_ADDED`), so approvals issued before the rows existed become
  stale, and the audit chain records `ASSET_PROFILE_ADDED`. A seed that an administrator replaced with
  other content is left alone.

## Exact and block evidence (rs-fixed-sha256-v1)

Exact lookup uses `(profile_id, file_size, file_sha256)` and returns all matching
active versions, regardless of filename. Block lookup uses `(sha256, length)` with
the version's profile checked in the join. An index supports each lookup. Unique
outbound keys are queried in batches of 200, rather than iterating over the registry
in Python. For U unique outbound keys, detection uses `1 + ceil(U / 200)` SQL queries;
the empty candidate uses only the exact lookup. This excludes orchestration and
evidence persistence queries. Version listing fetches summaries in one query and the
per-version profile counts in a second.

For each matched version, evidence groups a digest/length with its sorted source
indices and outbound indices. It does not expand every source/destination pair.
Each outbound chunk yields the half-open interval `[index * 1024, offset + length)`.
The set of intervals is sorted and counted once per version. Fixed chunks cannot
overlap. Repeated protected source chunks therefore do not inflate matched bytes;
repetition in separate outbound chunks legitimately contributes separate bytes.

Coverage is an exact rational `{numerator: matched_bytes, denominator: file_size}`.
For empty candidates there are no matches. The UI computes a percentage only when
the denominator is nonzero. Multiple assets can explain the same interval; never
sum their matched bytes together to meet a per-asset policy threshold.

## Content-defined chunks (rs-cdc-gear-v1)

Fixed blocks start at multiples of 1,024 bytes, so one byte inserted at the front moves every block and
no block hash survives. This profile cuts where the content says so. A boundary depends on a short
window of bytes before it, so after an insertion or a deletion the boundaries fall on the same content
again and the chunks behind the change keep their hashes.

The algorithm is FastCDC with normalized chunking: Xia et al., "FastCDC: a Fast and Efficient
Content-Defined Chunking Approach for Data Deduplication", USENIX ATC 2016, and the extended version,
"The Design of Fast Content-Defined Chunking for Data Deduplication Based Storage Systems", IEEE TPDS
31(9), 2020 (Algorithm 2). The implementation is `backend/app/crypto/cdc.py`. It takes one byte per
step; the paper's optional two-bytes-per-step variant is not used.

| Parameter | Value |
|---|---|
| Minimum chunk size | 512 bytes |
| Normal (expected average) size | 2,048 bytes |
| Maximum chunk size | 8,192 bytes |
| Normalization level | 2: 13 mask bits before the normal size, 9 after |
| `MASK_S` (before the normal size) | `0x0000d93003530000` |
| `MASK_L` (from the normal size on) | `0x0000d90003500000` |
| Gear table | 256 values of 64 bits, derived from SHA-256 ([cryptographic specification](cryptographic-spec.md#content-defined-profile-rs-cdc-gear-v1)) |
| Chunk identifier | SHA-256 of the chunk bytes, 64 lowercase hex characters |
| Maximum input | 10 MiB, as for the fixed profile |

Cut-point rule for one chunk that starts at offset `start` with `n` bytes left in the file:

1. If `n` is at most 512, the rest of the file is the last chunk.
2. Otherwise limit `n` to 8,192 and set `fp = 0`. For `i` from 512 up to `n - 1`, take the byte at
   `start + i` and update `fp = ((fp << 1) + Gear[byte]) mod 2^64`.
3. After each update test `fp & MASK_S == 0` while `i < 2048`, and `fp & MASK_L == 0` from `i = 2048`
   on. The first `i` that passes is the chunk length: the chunk ends before that byte, which becomes
   the first byte of the next chunk.
4. If no position passes, the chunk length is `n`: 8,192 bytes, or the rest of the file.

Consequences: every chunk except the last is 512 to 8,192 bytes long, the chunks concatenate to the
input, an empty input has no chunk, and the result depends on nothing but the bytes. `MASK_L` is a subset
of `MASK_S`, so a position that passes the stricter test also passes the easier one. The highest mask
bit is bit 47, so a boundary depends on at most the 48 bytes before it. On hash-like data the measured
average chunk is about 2.3 KiB.

### Storage, matching and scoring

`asset_cdc_chunks(version_id, offset, length, sha256)` holds one row per chunk of an asset version, with
an index on `sha256` (migration `0005`). Rows are only inserted; triggers reject UPDATE and DELETE.

To match, the upload is cut with the same rule and its unique chunk hashes are looked up in batches of
500, restricted to the current version of non-retired assets. For C unique upload chunks this is
`ceil(C / 500)` queries. A stored chunk counts only when its length also equals the upload chunk's.

Scoring is the same model as the fixed profile. Per matched asset version, the matched bytes are the
size of the union of the byte intervals of the upload's matched chunks. A protected chunk that occurs
several times in the registry counts once; the same content at two places of the upload counts at both.
Assets are judged one by one and their bytes are never added together.

Every scan reports evidence per profile in `detection.profiles`, one entry per evaluated profile with
the fixed profile first:

| Field | Meaning |
|---|---|
| `profile_id` | `rs-fixed-sha256-v1` or `rs-cdc-gear-v1` |
| `chunk_count` | number of chunks the upload has under that profile |
| `matches[].asset_id`, `version_id` | the protected asset version |
| `matches[].matched_bytes` | size of the union of matched intervals |
| `matches[].matched_chunks` | distinct upload chunks that matched |
| `matches[].coverage` | exact rational `{numerator: matched_bytes, denominator: file_size}`, the share of the file |
| `matches[].intervals` | the matched byte runs of the upload, merged and sorted |

`detection.matches` is still the fixed profile's full evidence, with the same fields and values as
before. The fixed entry of `detection.profiles` is derived from it. A profile the policy did not
evaluate has no entry, which is different from an entry without matches. The content-defined evidence
of a scan is stored with the scan (`scan_evaluations.profiles`), so a recorded decision can always be
explained from its own record.

## Canary tokens (rs-canary-v1)

The canary check is not an asset profile. It has no registry rows, no fingerprints and no asset side: it reads the
upload alone, and only under `rs-policy-v3`. One bytes regular expression `RSC1-[A-Z2-7]{26}` finds candidates in the
whole content, each distinct candidate is hashed once (`SHA-256(b"rootsentinel-canary-v1\x00" + candidate)`), and the hashes
are looked up in one query per 500 candidates among the active registered hashes. An upload with no candidate makes no
query. The rule, the evidence shape and the limits are in the [policy specification](policy-spec.md#rs-policy-v3) and
[canary tokens](canary-tokens.md).

Measured the way the content-defined numbers are (`scripts/benchmark_cdc.py`, median of 7 scans, a disposable local
gateway with SQLite, the same machine, one after the other). The first column is the commit before this change under
`rs-policy-v2`, the last is the same commit measured again to show the run-to-run spread.

| Input | Before (v2) | After (v3) | Before again (v2) |
|---|---|---|---|
| 64 KiB, unrelated | 0.066 s | 0.055 s | 0.051 s |
| 64 KiB, shifted copy | 0.052 s | 0.074 s | 0.052 s |
| 1 MiB, unrelated | 0.407 s | 0.391 s | 0.361 s |
| 1 MiB, shifted copy | 0.379 s | 0.401 s | 0.398 s |

The difference between before and after is inside the difference between two runs of the same code (about 0.04 s). The
canary scan alone, measured in process, takes 0.02 ms for 64 KiB and 0.3 ms for 1 MiB, with or without one token in the
content. These numbers are from one development machine and say nothing about the constrained hosted instance.

## Base64 decode layer (rs-policy-v4)

Rule set `rs-policy-v4` looks inside base64. It adds no profile and no table. The decoder is a pure module
(`backend/app/rescan.py`: no I/O, no logging) that finds encoded runs in the upload and decodes them. Every decoded
segment is then matched like any file, and the rule set judges the results with the `rs-policy-v3` rules.

### What is found and how it is decoded

* **Runs.** A run is a maximal stretch of base64 characters, in the standard alphabet (`A-Z a-z 0-9 + /`) or the
  URL-safe one (`A-Z a-z 0-9 _ -`), never mixed in one run (a stretch that uses both is cut where the second alphabet
  starts), with optional `=` padding. Any other byte ends a run, so JSON string values, XML text and `data:` URIs need no
  special handling: their payload is a run. Lines of equal width joined by LF or CRLF (MIME and PEM wrapping) are one
  run, and a padded line ends the block. The minimum is 32 encoded characters after line breaks are removed, so an encoded
  canary (44 characters) is found.
* **Decoding.** Strict first: a length that is a multiple of four and correct padding give one variant at shift 0. If strict
  decoding fails, the run may be glued to neighbouring alphanumerics, so the leading 0, 1, 2 and 3 characters are tried
  as the alignment, a partial trailing quantum is completed (two or three characters carry one or two bytes) or dropped
  (one character carries none), and every variant that decodes is kept. A run that decodes in no variant is ignored
  without any output.
* **Depth.** Decoded bytes are searched again, up to depth 2 (base64 inside base64). Depth 3 is not decoded, and a test
  pins that as a limitation.
* **Bound.** Decoding shrinks data to three quarters, and four alignment variants per run bound depth 1 at three times
  the input. The total decoded size of one upload is limited to four times its size plus 1 MiB. Exceeding it is never
  skipped silently: the decision is BLOCK with the reason `RESCAN_LIMIT_EXCEEDED`, whatever `block_enabled` says, unless
  another rule already blocked. Honest content stays far below the limit.

### How the layers are matched

For every distinct decoded segment (by SHA-256) the same evidence is built as for an upload: exact match, fixed
blocks, content-defined chunks and canary tokens. The queries do not depend on the number of segments. The keys of all
segments are collected, the matching registry rows are fetched once per kind under the same scope filters (a visitor's
scan sees the synthetic assets and the synthetic canary only), and each segment's matches are then computed in memory.
On PostgreSQL each kind is one query with the keys as one array parameter, so a scan makes the same number of queries
for 3 segments and for 100,000. SQLite limits bound variables, so there the keys go in batches of 900. The upload itself
keeps the unchanged per-layer path. `backend/tests/test_rescan_match.py` compares the in-memory result with the per-layer
matchers on every fixture and every decoded layer.

### The length gate

An upload can hold tens of thousands of decoded segments, most of them a few dozen bytes. Hashing and looking up every
key of every segment is the cost that matters, so a key is built only if the registry holds something of that length.
Equal SHA-256 implies equal length, so a key whose length is not registered cannot match. The gate is applied per key,
never per segment, because a segment of an unregistered total length can still contain a registered chunk:

| Key | Built only if its length is in |
|---|---|
| Exact match (whole decoded content) | the registered exact file sizes |
| Each fixed chunk (a full 1,024 byte chunk or the tail) | the registered fixed chunk lengths |
| Each content-defined chunk | the registered content-defined chunk lengths |

The canary check is not gated: it looks for `RSC1-` in the bytes of every segment. The three length sets come from one
small set of `DISTINCT` queries per scan, under the same scope filters as the matching (a visitor sees the synthetic assets
only). They are not cached between scans, so an asset registered a moment ago counts at once. A segment with no key that
passes and no canary candidate cannot match and is dropped; a segment that holds other segments is kept for them. The
results with the gate on and off are equal: `test_the_gate_on_and_off_give_identical_results_on_every_fixture_and_decoded_layer`,
`test_a_segment_of_an_unregistered_total_length_still_matches_a_registered_fixed_and_cdc_chunk` and a seeded randomized
comparison of 240 random registries and encoded uploads (`test_gate_on_and_off_agree_on_240_seeded_random_registries_and_encoded_segments`).

The gate helps most when the registry is small. A registry that holds chunks of many different lengths lets more keys
through, up to every key when it holds the length of the segments (see the scan time measurements below).

### How thresholds are evaluated across layers

Each layer is judged on its own: the upload, and every single decoded segment, by the `rs-policy-v3` rules. Matched bytes
are never added between the upload and a decoded layer, or between depths, so nothing is counted twice.

One more judgment closes the split attack, a protected file cut into pieces that are each below a threshold and each
encoded on its own. For each depth, the matches of all runs at that depth are combined per protected asset version and the
same v3 rules are applied to the combination. It counts what v3 counts on plain content: the bytes of the submitted data
that matched, where every position at which a protected chunk occurs counts (a chunk that appears ten times counts ten
times) and overlapping content-defined chunks count once. It is not a count of unique protected bytes. The several
decodings of one encoded run (alignment variants) are alternatives, not additions: a run contributes its best variant.
Identical decoded segments are matched once and counted once for every run they appear in, so a snippet repeated and
encoded many times gets the decision v3 gives the same snippet repeated in plain text.

### Decision and evidence

Precedence: a canary in any layer (BLOCK, `CANARY_TOKEN_MATCHED`, whatever the thresholds), then the upload, then any single
segment, then any depth aggregate. The reason code is the inner rule's reason (`EXACT_PROTECTED_FILE`,
`BLOCK_THRESHOLD_MET`, `CDC_THRESHOLD_MET` or `CANARY_TOKEN_MATCHED`); the encoding is visible in the evidence, not in
the reason. `qualifying_versions` is the sorted union over all qualifying layers. The chained decision event records the
decision and the reason as before and nothing about the encoding.

Decoded evidence entries are in `detection.profiles` next to the upload's own entries. They use the existing entry shape
(`profile_id` is the inner profile, `matches` as usual) and carry one more field, `encoding`, which is absent on every
other entry:

| `encoding` field | Meaning |
|---|---|
| `encoding` | `"base64"` |
| `depth` | 1 or 2 |
| `variant`, `shift` | `standard` or `url-safe`, and the alignment shift that decoded (0 to 3). Absent on an aggregate |
| `encoded_span` | Start and end of the encoded text in the submitted file. For depth 2, the span of the outermost run. Absent on an aggregate |
| `decoded_length` | Size of the decoded segment. Absent on an aggregate |
| `occurrences` | Identical decoded segments (same SHA-256) form one entry, with the first span and this count. For an aggregate, the number of runs it combines |
| `aggregate` | True for the per depth combination. Its `intervals` are empty, because the runs have no common coordinate system |
| `omitted_after` | Set on the last decoded entry shown: the number of further decoded entries that are not shown |

`intervals` of a decoded entry are byte ranges inside the decoded segment. Only decoded segments with at least one match
have an entry, aggregates come first, and at most 64 entries are returned: the first 64 in order, with the omitted count on
the last. Trimming happens after the decision, which is computed on everything. Decoded bytes are never in a log, an
audit event, a response or a table.

### Limits of the decode layer

These are properties of the method. They are asserted by tests where a test can show them.

| Evasion | Why it is not caught |
|---|---|
| Hex, base32, uuencode, quoted-printable, UTF-16 and other encodings | Only base64 is decoded |
| Compressed or archived content (zlib, gzip, ZIP) and encrypted content | The decoded bytes are not text of the protected file |
| Base64 split with junk characters inside, or across separate fields or files | A run ends at the first foreign byte, and a piece shorter than 32 characters is not decoded. The combination per depth only helps for pieces that are each a run |
| Base64 inside JSON escapes (`\/` for `/`, `\n` for a line break) | The escapes end a run; they are not unescaped |
| Lines of equal width holding separately encoded, unpadded pieces whose length is not a multiple of four | They are joined as one wrapped run and decode out of alignment |
| Nesting deeper than 2 | Depth 3 is not decoded |
| Runs shorter than 32 characters | Not decoded |
| A glued, unpadded run that happens to have a length of a multiple of four | Only shift 0 is tried after a strict decode succeeds |
| A protected file that is not aligned to a fixed block, in a short decoded piece | As for plain content: the fixed profile needs aligned whole blocks and the content-defined profile needs whole chunks |

## Evidence bounds

At most 1,000 matching versions and 100,000 combined source and outbound references, for each profile.
Query limits are applied before row materialization. Exceeding either bound returns
`EVIDENCE_LIMIT`/503/INDETERMINATE; evidence is not silently truncated into an ALLOW. The workspace
evidence view (`frontend/src/components/Evidence.tsx`) displays at most 20 matching versions, 20
intervals and 8 block groups per match, with 12 source and outbound indices per group, while the
authenticated scan API returns the complete bounded evidence. Under `rs-policy-v4` the same bounds apply to each
decoded segment, and the rows fetched for all segments together are limited to 400,000, with the same
INDETERMINATE answer when exceeded.

## Scan time

Content-defined chunking is a per-byte loop in Python. It runs only under `rs-policy-v2`, inside the
scan transaction. The loop keeps the table and masks in local variables, iterates a `memoryview` of the
input and does no allocation per byte. Measured for one scan request (upload, both fingerprints,
lookups, decision, persistence) against the hosted image with SQLite, limited with
`docker run --cpus 0.15 --memory 512m`:

| Input size | Unrelated bytes, median of 3 (max) | Shifted copy of the source sample plus filler, median of 3 (max) | Chunking alone, in process |
|---|---|---|---|
| 64 KiB | 0.29 s (0.40 s) | 0.21 s (0.27 s) | 0.10 s |
| 256 KiB | 0.50 s (0.51 s) | 0.48 s (0.53 s) | 0.50 s |
| 1 MiB | 1.66 s (1.67 s) | 1.41 s (1.47 s) | 1.11 s |
| 10 MiB | not measured over HTTP | not measured over HTTP | 10.1 s |

Demonstration-sized inputs, up to 64 KiB, stay well under the 3 second budget. One mebibyte, the upload
limit of the hosted demo, takes about 1.7 seconds, of which chunking is about 1.1. A 10 MiB upload, the
code default limit, would spend about 10 seconds in chunking alone on such a host, during which the scan
holds the registry lock; a deployment that accepts files of that size on so little CPU should stay on
`rs-policy-v1` or lower its upload limit. The fixed profile needs 0.2 seconds for 1 MiB under the same
limits. Peak resident memory of the server after these scans was 148 MiB.

The numbers are from one development machine and say nothing about another host or about network
latency to a remote database. `scripts/benchmark_cdc.py` repeats the measurement against any running
gateway.

### Scan time under rs-policy-v4

Measured with `scripts/benchmark_cdc.py --encoded` (median of 7 scans, one request each: upload, fingerprints, the
decode layer, lookups, decision, persistence), on a disposable local gateway, one backend after the other on the same
idle machine. "Before" is `rs-policy-v3`, "after" is `rs-policy-v4`, "before again" repeats v3 to show the spread of the
run. The inputs are synthetic: `base64_full` is one MIME wrapped run of about 1 MiB, `base64_noise` is base64 alphabet
noise cut into 35 character runs (29,127 runs with four alignment variants each, 116,508 decoded segments of about 26
bytes, the worst case per byte for the decoder), and `pieces_1500` is 1,500 distinct encoded pieces.

PostgreSQL 17 in a container, registry of the two seed assets (the hosted demo's registry):

| Input | Before (v3) | After (v4) | Before again (v3) |
|---|---|---|---|
| 64 KiB, unrelated | 0.026 s | 0.040 s | 0.026 s |
| 1 MiB, unrelated | 0.628 s | 0.670 s | 0.618 s |
| 1 MiB, fully base64 | 0.632 s | 1.000 s | 0.643 s |
| 1 MiB, base64 alphabet noise | 0.626 s | 2.226 s | 0.643 s |
| 1 MiB, 1,500 encoded pieces (source sample slices, 7 match) | 0.586 s | 0.713 s | 0.594 s |

The same on PostgreSQL 17 with a registry of 1,702 assets (1,500 of 100 to 690 bytes, 200 of 1 to 60 KiB), where
`pieces_1500` are the 1,500 small assets, each encoded whole, so every piece is a distinct exact match:

| Input | Before (v3) | After (v4) | Before again (v3) |
|---|---|---|---|
| 1 MiB, unrelated | 0.666 s | 0.779 s | 1.055 s |
| 1 MiB, fully base64 | 0.440 s | 1.088 s | 0.897 s |
| 1 MiB, base64 alphabet noise | 0.439 s | 3.287 s | 0.899 s |
| 1 MiB, 1,500 encoded pieces, all matching | 0.637 s | 1.603 s | 0.732 s |

SQLite gave the same picture (1 MiB noise: 2.04 s with the seed registry and 4.03 s with the large one; 1,500 matching
pieces: 1.54 s). The spread between the two v3 runs is up to about 0.4 s on this machine.

Live estimate. The hosted demo ran 1 MiB of unrelated bytes under `rs-policy-v2` in 1.66 s at 0.15 CPU. The same input took
0.668 s (seed registry) and 0.762 s (large registry) in the PostgreSQL setup above, so the estimates scale by 2.49 and
2.18:

| Input, 1 MiB | Seed registry | Large registry |
|---|---|---|
| unrelated | 1.7 s | 1.7 s |
| fully base64 | 2.5 s | 2.4 s |
| base64 alphabet noise, the worst case | 5.5 s | 7.2 s |
| 1,500 encoded pieces | 1.8 s | 3.5 s |

The visitor upload limit is 64 KiB, which bounds a visitor's worst case at about a sixteenth of these figures. The hosted
demo's own upload limit is 1 MiB. A scan holds the registry lock for its whole duration, as chunking always has.

How the noise worst case grows with the registry (in process on the same PostgreSQL, median of 3, decode layer only; the
length sets are the numbers of distinct registered exact sizes, fixed chunk lengths and content-defined chunk lengths):

| Registry | Exact | Fixed | Content-defined | Noise rescan |
|---|---|---|---|---|
| 2 seed assets | 2 | 3 | 5 | 0.63 s |
| plus 50 assets of 1 to 60 KiB | 52 | 51 | 616 | 2.12 s |
| plus 200 such assets | 202 | 179 | 1,609 | 4.18 s |
| 1,702 assets | 739 | 631 | 1,999 | 4.21 s |
| 1,702 assets and four of 24 to 27 bytes | 743 | 634 | 2,002 | 8.14 s |

The gate stops helping once the registry holds the length of the segments. The noise segments here are 24 to 26 bytes, so
a registry that holds an asset of one of those sizes lets every segment through, and the cost returns toward the
ungated level (the last row). A deployment whose registry is large and whose hosting is as small as the demo's should
lower the upload limit, or stay on `rs-policy-v3`. The live registry is the two seed assets, and the worst case there is
the 5.5 s estimate above.

## Testable limitations

Results after registering the synthetic protected input, under each rule set. "Miss" means no matched
byte and ALLOW.

| Input | `rs-policy-v1` (fixed blocks) | `rs-policy-v2` (fixed blocks and chunks) |
|---|---|---|
| Exact or renamed bytes | Exact BLOCK | Exact BLOCK |
| First byte modified (eight-block fixture) | BLOCK, 7,168 matched bytes | BLOCK, same fixed evidence |
| Two aligned copied blocks | BLOCK, 2,048 matched bytes | BLOCK, same fixed evidence |
| Whole file embedded after an aligned 1,024-byte prefix | BLOCK, 8,192 matched bytes | BLOCK, same fixed evidence |
| One-byte prefix, source corpus files | Miss | BLOCK, `CDC_THRESHOLD_MET` |
| A line inserted in the first block, source corpus files | Miss | BLOCK, `CDC_THRESHOLD_MET` |
| One-byte prefix, eight-block fixture | Miss | Miss (see below) |
| CRLF or UTF-16LE transformation | Miss | Miss |
| zlib or ZIP | Miss, no decoding | Miss, no decoding |
| base64 | Miss, no decoding | Miss, no decoding, and the same under `rs-policy-v3`. `rs-policy-v4` decodes it and blocks (see above) |
| Short registered tail copied alone | May match but be below threshold | Same |
| Snippet shorter than one chunk, or cut inside chunks | No sliding window search | Not found unless it contains whole chunks |

Matched bytes for the five protected files of the synthetic source corpus (`scripts/source_corpus.py`),
fixed profile and content-defined profile, asserted in `backend/tests/test_profiles.py`:

| Protected file | Size | One-byte prefix: fixed / chunks | Inserted line: fixed / chunks |
|---|---|---|---|
| `billing/invoice_engine.py` | 9,025 | 0 / 7,379 | 0 / 7,379 |
| `billing/tax_rules.py` | 6,422 | 0 / 3,542 | 0 / 3,542 |
| `pricing/margin_model.py` | 5,607 | 0 / 2,416 | 0 / 2,416 |
| `auth/token_vault.py` | 8,502 | 0 / 7,216 | 0 / 7,216 |
| `ml/ranking_core.py` | 8,438 | 0 / 7,251 | 0 / 7,251 |

The three benign corpus files share no chunk with any protected file and stay ALLOW under both rule
sets.

What the content-defined profile does not do:

* **Repetitive content has no cut point.** The eight-block fixture repeats one line per block and the
  first hosted seed repeats a 20-byte string. Neither contains a position that passes the mask test, so
  each is cut at the maximum size and is a single chunk. Such chunks are position-defined, exactly like
  fixed blocks, and a shifted copy shares none of them. The tests assert this miss.
* **A change costs the chunk it falls in.** The chunk that contains an inserted or removed byte no
  longer matches, and with normalized chunking the next boundary can move as well, so a small file of
  a few chunks can lose most of its match to one edit in the middle. When the unchanged part before the
  edit is at least one aligned block, the fixed profile still finds it; the two profiles are evaluated
  together for this reason.
* **Re-encoding is still open, except base64.** A copy with other line endings, another character encoding or
  compression has other bytes and therefore other chunks. Closing this needs normalisation and a winnowing
  fingerprint, which is a later profile. Base64 is decoded under `rs-policy-v4`, with the limits listed above.
* **Old versions.** A version without content-defined rows is not found by this profile.

These misses are asserted expected behavior, not failed tests. They are not
universal statements about every transformed file: other unchanged aligned blocks
may still match. SHA-256 equality does not prove intent, provenance or exclusive
ownership. Merkle inclusion commits to integrity and ordering, not DLP similarity; the content-defined
chunks are similarity evidence only and are covered by no Merkle root.

The registry is one workspace, not a multi-tenant service. Detection receives no
destination context: the gateway and the staging agent decide where released bytes go.
