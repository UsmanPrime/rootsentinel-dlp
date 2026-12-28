# Versioned policy evaluation

Each policy version is immutable and contains a UUID, unique increasing number,
threshold, enabled flag, rule set, actor and UTC timestamp. The migration creates policy 1
with threshold 1,024, block matching enabled and rule set `rs-policy-v1`; its actor is null
because it is a system migration. Later versions identify the authenticated administrator.

Threshold is a strict integer from 1 through 10,485,760 inclusive. Booleans, strings,
fractions and out-of-range values are rejected. Updating requires the current policy
UUID in `expected_version`; stale updates return 409 without overwriting anything.

## Rule sets

A rule set is a versioned evaluator. It names the detection profiles a scan must evaluate and the
rules that turn their evidence into a decision. Every policy version stores the rule set it was written
for, so an earlier policy is always judged by its own rules.

| Rule set | Profiles evaluated | Policy fields used |
|---|---|---|
| `rs-policy-v1` | `rs-fixed-sha256-v1` | `threshold`, `block_enabled` |
| `rs-policy-v2` | `rs-fixed-sha256-v1` and `rs-cdc-gear-v1` | `threshold`, `block_enabled`, `cdc_threshold` |
| `rs-policy-v3` | `rs-fixed-sha256-v1`, `rs-cdc-gear-v1` and the canary check `rs-canary-v1` | `threshold`, `block_enabled`, `cdc_threshold` |
| `rs-policy-v4` | The same as v3, also on every base64 decoded segment of the upload | `threshold`, `block_enabled`, `cdc_threshold` |
| `rs-policy-v5` | v4 plus Winnowing on the upload and decoded Base64 | v4 parameters and `winnowing_threshold` |
| `rs-policy-v6` | v5 plus bounded text normalization, whole-input decoding and ZIP inspection | Same as v5 |
| `rs-policy-v7` | v6 plus nested archives, more encodings, Base64 inside any view, and repaired canary tokens. Off by default | Same as v5 |
| `rs-policy-v8` | v7 plus comparison of Python source. Off by default | Same as v5 |

`rs-policy-v1` is the evaluation described below as it always was. Its behaviour, its tests and the
cost of a scan under it are unchanged: the content-defined profile is not computed and its table is not
read.

### rs-policy-v1

| Priority | Condition | Result / reason |
|---|---|---|
| 1 | Unauthorized, invalid input, missing registry/policy, infrastructure error, or evidence resource limit | Error HTTP response with INDETERMINATE and `release_authorized: false` |
| 2 | Any exact active protected-file match | BLOCK / `EXACT_PROTECTED_FILE` |
| 3 | Block matching enabled and at least one version meets threshold | BLOCK / `BLOCK_THRESHOLD_MET` |
| 4 | No qualifying evidence | ALLOW / `NO_QUALIFYING_MATCH` |

### rs-policy-v2

| Priority | Condition | Result / reason |
|---|---|---|
| 1 | As above, and also: evidence of a named profile is missing, or `cdc_threshold` is missing or out of range | INDETERMINATE, `release_authorized: false` |
| 2 | Any exact active protected-file match | BLOCK / `EXACT_PROTECTED_FILE` |
| 3 | Block matching enabled and at least one version has fixed-block matched bytes at or above `threshold` | BLOCK / `BLOCK_THRESHOLD_MET` |
| 4 | Block matching enabled and at least one version has content-defined matched bytes at or above `cdc_threshold` | BLOCK / `CDC_THRESHOLD_MET` |
| 5 | No qualifying evidence | ALLOW / `NO_QUALIFYING_MATCH` |

Rules 2 and 3 are the `rs-policy-v1` rules in the same order, so every file blocked under v1 is blocked
under v2 for the same reason. `qualifying_versions` lists the versions that met the rule that decided.
`block_enabled: false` switches off both partial rules; an exact file still blocks. Missing profile
evidence is never read as "no match".

### rs-policy-v3

`rs-policy-v3` is the `rs-policy-v2` rules with one rule in front: the canary token rule. It evaluates the same two
asset profiles, reads `threshold`, `block_enabled` and `cdc_threshold` as v2 does, and also checks the content for
registered canary tokens (see [canary-tokens](#canary-tokens-rs-canary-v1) below).

| Priority | Condition | Result / reason |
|---|---|---|
| 1 | As above, and also: the canary evidence is missing | INDETERMINATE, `release_authorized: false` |
| 2 | At least one registered, active canary token occurs in the content | BLOCK / `CANARY_TOKEN_MATCHED` |
| 3 | The rs-policy-v2 rules, in their own order, decide | As in rs-policy-v2 |

The canary rule ignores `block_enabled` and every threshold. A policy with block matching switched off still blocks a
canary, and no role can bypass it: the same release rules apply as for any BLOCK, so a canary BLOCK never delivers.
`qualifying_versions` keeps its meaning, the protected asset versions that qualified under the v2 rules, and is empty
when none did. The decision does not say which canary fired: the canary ids are in the scan's profile evidence
(profile `rs-canary-v1`), and the chained `DECISION_BLOCKED` event records `reason: CANARY_TOKEN_MATCHED`, so the fact that a canary
fired is covered by the HMAC chain even though the ids are not. Other rules' results stay visible in the existing match
and profile evidence. v1 and v2 decisions are byte for byte what they were, and neither looks at canaries.

### Canary tokens (rs-canary-v1)

A canary token is a unique marker planted in a decoy document. Its format is `RSC1-` followed by 26 characters of
RFC 4648 base32 (uppercase, no padding) of 128 bits from the operating system's secure generator (the `secrets`
module). The service stores only `H = SHA-256(b"rootsentinel-canary-v1\x00" + token)`. The token is shown once, at
creation, together with a plain-text decoy document. It is never stored, logged, audited or returned again.

Detection reads the whole content, not chunks, so no chunk boundary can split a token. One bytes regular
expression finds candidates, each candidate is hashed, and the hashes are looked up among the active (not revoked)
registered hashes. A candidate that is well formed but unregistered, or revoked, does not match. At most 10,000 distinct
candidates are examined in one upload; more makes the scan INDETERMINATE (`EVIDENCE_LIMIT`), never ALLOW. The stored
evidence of a match holds the canary id (in the fields `asset_id` and `version_id` of the existing match shape) and
the byte offsets of up to 100 occurrences, with the true count in `matched_chunks`. It never holds the token or its hash.

Visitor scans check only the synthetic canary (`synthetic: true`), so an upload by a visitor can never reveal whether a
real token is registered: a real token and an unregistered one look the same to a visitor.

### How rs-policy-v3 becomes active

The same two ways as v2. An administrator chooses it in "Create policy version" or through `POST /api/v1/policies`. On
the hosted demo, `python -m app.bootstrap` activates it after v2, once, as the next policy version with the system
identity as its actor and the previous thresholds, and appends `POLICY_CHANGED`. It does so only while the active policy
is policy number 2, written by the bootstrap's own system identity with rule set `rs-policy-v2`. A fresh deployment
therefore ends on policy 3 (the migration's 1, then 2, then 3). The live deployment, which is on policy 2, gains policy 3
and exactly one `POLICY_CHANGED` event. A policy written by an administrator is never overridden. An administrator can
still choose an older rule set in a new policy version; that is an audited, ordinary policy change, and the canary rule
applies only while a v3 policy is active.

### rs-policy-v4

`rs-policy-v4` runs the `rs-policy-v3` rules on the upload exactly as before, and then the same rules on everything
decoded from it as base64 (see [detection](detection-spec.md#base64-decode-layer-rs-policy-v4)). It reads `threshold`,
`block_enabled` and `cdc_threshold` as v3 does.

| Priority | Condition | Result / reason |
|---|---|---|
| 1 | The rescan context is missing | INDETERMINATE, `release_authorized: false`. The rule set never decides on the upload alone |
| 2 | A registered, active canary token occurs in the upload or in any decoded segment | BLOCK / `CANARY_TOKEN_MATCHED`. Ignores `block_enabled` and every threshold |
| 3 | The upload, then a single decoded segment, then a depth aggregate qualifies under the v3 rules | BLOCK, with that layer's v3 reason (`EXACT_PROTECTED_FILE`, `BLOCK_THRESHOLD_MET` or `CDC_THRESHOLD_MET`) |
| 4 | The decoder's size bound was exceeded and nothing blocked | BLOCK / `RESCAN_LIMIT_EXCEEDED`. Ignores `block_enabled`. Never ALLOW for content that was not fully scanned |
| 5 | Otherwise | ALLOW / `NO_QUALIFYING_MATCH` |

Each layer is held to the v3 thresholds on its own. A depth aggregate is the combination of the matches of all runs at one
depth per protected asset version, judged by the same rules; it is how a file split into pieces below a threshold and
encoded piece by piece is caught. Matched bytes are never added between the upload and a decoded layer, or between
depths. The count is the one v3 uses on plain content: the bytes of the submitted data that matched, with repeated
occurrences counted each time. `qualifying_versions` is the sorted union over every qualifying layer. The reason is the
inner rule's, so a decoded exact copy reports `EXACT_PROTECTED_FILE`; the evidence entries with an `encoding` field show
that it was found in base64, where, and how deep. The chained decision event is the same as for plain content, and records
the reason but nothing about the encoding. Visitor scans match decoded segments against the synthetic assets and the
synthetic canary only. v1, v2 and v3 decisions and evidence are byte for byte what they were: none of them decodes
anything, and the new `encoding` field is left out of an entry that does not have it.

### How rs-policy-v4 becomes active

The same two ways as before. On the hosted demo, `python -m app.bootstrap` activates it after v3, once, as the next policy
version with the system identity as its actor and the previous thresholds, and appends `POLICY_CHANGED`. It does so only
while the active policy is policy number 3, written by the bootstrap's own system identity with rule set `rs-policy-v3`. A
fresh deployment therefore ends on policy 4 (the migration's 1, then 2, 3 and 4), and the deployment that is on policy 2
gains policies 3 and 4 in one start, with one `POLICY_CHANGED` event each. A policy written by an administrator is never
overridden. No migration is involved: the rule set is a string of the existing policy table and the evidence is stored in
the existing scan evidence column.

### Thresholds

| Field | Default | Meaning |
|---|---|---|
| `threshold` | 1,024 | Fixed-block matched bytes per asset version. One whole block |
| `cdc_threshold` | 2,048 | Content-defined matched bytes per asset version. Set under `rs-policy-v2`, `rs-policy-v3` and `rs-policy-v4`; null under `rs-policy-v1` |

The default `cdc_threshold` is deliberately conservative: it equals the profile's normal chunk size and
twice the fixed default, so one chunk below the normal size never blocks on its own. With it, every
shifted and inserted copy in the synthetic corpus blocks (the smallest match is 2,416 bytes) and every
benign corpus file is allowed (no shared chunk). Both thresholds are starting values. They are to be
tuned by the detection evaluation on a larger corpus, and an administrator can set either one in a new
policy version at any time.

### How rs-policy-v2 becomes active

* **By an administrator.** `POST /api/v1/policies` accepts `rule_set` and `cdc_threshold`. The Policies
  page offers both in "Create policy version". An omitted `rule_set` keeps the rule set of the policy
  being replaced, so a client that only knows `threshold` cannot move a workspace back to v1 by
  accident. An omitted `cdc_threshold` keeps the previous value or takes the default. A
  `cdc_threshold` together with `rs-policy-v1` is rejected (422). Switching in either direction is an
  ordinary policy change: a new immutable version, a `POLICY_CHANGED` audit event, and every pending
  approval becomes stale.
* **On the hosted demo.** `python -m app.bootstrap` activates `rs-policy-v2` once, as policy version 2
  with the system identity as its actor and with policy 1's threshold and flag, and appends
  `POLICY_CHANGED`. It does so only while the migration's own policy 1 is still the active one. Any
  later policy was written by an administrator or by an earlier start, and bootstrap never overrides
  it.
* **Everywhere else** (a fresh local database, the test suites, the staging agent's disposable gateway)
  the active policy stays the migration's `rs-policy-v1` until an administrator changes it.

A stored policy whose rule set is unknown, or whose `cdc_threshold` does not fit its rule set, makes
the policy unavailable (`POLICY_UNAVAILABLE`, INDETERMINATE): no scan is evaluated against it.

## Common rules

Exact matches still block when block matching is disabled or the threshold is
larger than the file. Source attribution from different assets is never combined
to reach a threshold, and bytes found by different profiles are never added together.
Qualifying version IDs are sorted for deterministic output.
No role has an override. Registry retirement is an explicit administrative change,
not a way to rewrite the outcome of an existing scan.

The pure policy service accepts typed detection and policy values plus an explicit
authorization flag (default true for already-authorized service callers). Missing
values or denied authorization return INDETERMINATE. HTTP input never supplies
trusted evidence or policy definitions directly to this evaluator. The scan unit
of work performs role authorization, reads the policy from the database, and records
the single-workspace actor and file manifest with every evaluation.

All successful evaluations, including ALLOW, have `release_authorized: false`.
This is an evaluation API, not an authorization token for file delivery. Release
reauthorizes the request, verifies the frozen bytes and current revisions, and is
enforced separately ([transfer specification](transfer-spec.md)). A database failure
rolls back the evaluation; the API returns an explicit error, but cannot promise to
persist that failure in an unavailable database. Authenticated audit integrity is
specified in the [audit specification](audit-spec.md).

## Winnowing policy and activation

`rs-policy-v5` applies v4 rules first. A registered canary in the upload
or decoded content retains precedence. If v4 would allow the submission,
winnowing can block when partial matching is enabled. One protected
version must share at least four distinct selected fingerprints and reach
the configured destination coverage threshold, initially 2,048 bytes.
The upload and each distinct decoded segment are checked independently.
Each decode depth also combines disjoint runs. For a protected version,
one interpretation of an encoded run is selected by covered bytes, then
distinct fingerprints, then contributing runs, with discovery order
resolving ties. Nested descendants of competing outer alignments stay
separate when choosing that interpretation. Depth coverage uses the
combined lengths of the chosen contributing runs. Identical bytes in
separate disjoint runs can add destination coverage. A digest is counted
once per protected version and evaluated layer or depth.

A winnowing resource limit yields `INDETERMINATE` with `WINNOWING_LIMIT`
when no existing rule has blocked. An incomplete registry yields
`WINNOWING_BACKFILL_REQUIRED` under the same conditions. A gateway
submission with either decision enters `ERROR` and cannot release.

1. Apply migration `0009`. Inspect the latest version of each active
   protected asset in Protected assets. Record the asset identifier and
   version number for every incomplete profile.
2. As an administrator, backfill each incomplete version with its original
   file. The server verifies the version number, size and SHA-256 before
   writing the immutable records and an audit event in one transaction.
   If original bytes are unavailable, keep v4 active while the asset owner
   resolves that version through the normal registry workflow.
3. Create a policy version selecting `rs-policy-v5`. Review the existing
   thresholds as well as the winnowing threshold. Activation requires all
   current, nonretired versions to be complete. Startup and migration
   leave activation to the administrator.
4. To roll back, create another audited policy version selecting
   `rs-policy-v4` with the intended thresholds. Resubmit pending transfers
   for evaluation. Keep migration `0009` in place to retain policy and
   scan history.

Each version stores at most 32,768 distinct SHA-256 digests. The global
limit of 500,000 also includes retired and superseded versions. Near the
limit, budget roughly 200 to 300 MiB for PostgreSQL digest rows and their two
indexes, depending on page fill and version distribution. This planning
estimate excludes other tables, WAL and backups. Check actual
`pg_total_relation_size` and available Neon storage before increasing the
quota. A quota refusal rolls back the registry mutation. Retirement
does not reclaim immutable fingerprint rows.

## rs-policy-v6

An administrator opts in by creating a new policy version. The v5 registry
readiness requirements apply. V6 retains v5's verdict whenever v5 blocks or
is indeterminate. After a v5 ALLOW, it checks the original upload for text
normalization. It decodes a UTF-16 LE or BE byte order mark using strict
Unicode decoding. It also converts CRLF pairs to LF in valid UTF-8, including
the UTF-8 output of BOM-marked UTF-16. A lone CR is preserved. BOM-less UTF-16
and normalization inside Base64 are outside this rule.

V6 also accepts a whole upload in hexadecimal or RFC 4648 Base32. Hex must
be even length with one letter case. Base32 must use the uppercase standard
alphabet, with exact padding and zero unused bits. Unpadded Base32 is
accepted only for complete groups of eight symbols. Neither format allows
whitespace or prefixes. At least 24 decoded bytes are required. Inputs
with two canonical interpretations are skipped. Malformed or ambiguous
encoded-looking text is still subject to the preceding v5 rules.

Each view uses the registered raw exact, fixed-block, FastCDC and canary rules
independently. They share
registry lookups but never add matching bytes across views or profiles.
Winnowing still applies in the v5 pass. Normalization needs no new registry
profile. Evidence identifies the steps and byte size of the matched view.
The manifest, receipt and release still use the original upload.

The upload cap applies first. Text normalization generates at most two views.
Whole-input decoding generates at most one view. No hex or Base32 output is
transformed again. Both paths share the 2 MiB aggregate view budget, the
25,000-row lookup limit per kind, and a cap of 25,000 matches plus intervals.
Limit exhaustion or invalid BOM-marked UTF-16 makes the scan indeterminate
and prevents release.

After the text and whole-input rules allow a submission, ZIP inspection
accepts single-disk archives with stored or deflated entries.
The archive cap is 1 MiB, the central directory cap is 64 KiB, and at most 16
entries are inspected. Each entry can expand to at most 256 KiB and 32 times
its compressed size, with at most 1 MiB expanded across the archive. Entry
bytes are processed in bounded chunks in memory. Structure, exact lengths
and CRC are checked before release. Each entry is judged independently and
its evidence identifies the entry by index. No entry is extracted to disk.

V6 refuses recognized archives with encryption, streaming data descriptors,
ZIP64, unsupported methods or metadata, unsafe paths, symlinks, overlaps,
or recognized nested archives. Malformed ZIPs and exhausted shared budgets
are indeterminate. ZIP entries receive no further transformations. The
snapshot and any authorized download remain the original archive.

V6 uses the existing policy and evidence columns at schema revision 0009.
Use an audited policy change to revert to v5. Schema downgrade below 0009
after using v6 is unsupported because it removes Winnowing history.

Bootstrap does not select v6. The local activation and rollback verification
does not change the live policy. The
[independent evaluation and resource measurements](security-evaluation.md#independent-v6-pilot)
are scoped to local runs.

## rs-policy-v7 and rs-policy-v8

Both rule sets are off by default. The server offers them only when `ROOTSENTINEL_ENTERPRISE_DETECTION_ENABLED` is
`true`, and an administrator then has to create a policy version that names one. The hosted demo does not set the flag.
`GET /api/v1/policies/options` tells an administrator which rule sets are on offer. If the flag is removed while one of them
is active, every scan and release is refused with `ENTERPRISE_POLICY_DISABLED` until the administrator selects v1 to v6. The
rule sets v1 to v6 behave the same with and without the flag. The database cannot be downgraded below revision 0010 while a
policy version names v7 or v8.

**Change on 2026-12-27.** V7, v8 and the structured inspection `rs-enterprise-structured-v2` had never been enabled in any
installation, so no recorded decision depends on them. They were changed in place one last time on that date: the text of
printed documents, recognized text in pictures, divided canary tokens, source inside other text, the limits and sequences of `rs-python-source-v1`, and
Base64 pieces in the structured inspection. They are frozen from then on. A later change needs a new rule set or profile.

V7 keeps the v6 decision when it blocks or is indeterminate. After an ALLOW it derives views and judges each one with the
exact, fixed-block, content-defined and canary rules. The text of a document is judged with the Winnowing rule of v5 as well.
Matching bytes are never added up across views. The order of the derivation is as follows.

| Content | What happens |
|---|---|
| gzip, tar and ZIP, also inside each other | Each member is a view |
| UTF-16 with or without a byte order mark, CRLF, decomposed accents | The normalized text is a view |
| A whole view in hexadecimal or Base32, on one line or in lines of any equal length. A UTF-8 byte order mark, blanks around the content or around a line, and lower case Base32 are accepted | The decoded bytes are a view |
| A whole view in hexadecimal in lines of different lengths, when the first line has 16 to 256 characters | The decoded bytes are a view |
| A hexadecimal value of at least 48 characters or a Base32 value of at least 39 characters inside other text, for example after a label. It may continue on the next lines, and the padding of Base32 may be missing | The decoded bytes are matched. A value that matches nothing never holds the file. From 256 decoded bytes on, a result that can be opened is a view as well |
| Base64 of at least 32 characters anywhere in a view | The decoded bytes are matched. If they can be opened, for example an archive or UTF-16 text, they are a view as well |
| A canary token that is divided by one space, tab or line break, at any place, also inside or directly after `RSC1-` | The repaired token is checked against the registered tokens |
| The recognized text of a PNG, when a document reader is connected | The same forms as for a PDF are views. The Winnowing rule needs four different fingerprints as elsewhere, but 1,024 matching bytes in place of 2,048, because each wrong letter breaks the fingerprints around it |
| The text of a PDF, when a document reader is connected | The reader's text and up to four forms of it are views: lines without blanks at their ends, wrapped lines joined to paragraphs, and both with a blank line between paragraphs when the printed text has hardly any |
| PDF, Word and PNG | Held with `INSPECTION_UNSUPPORTED`, because this server has no document reader |
| JPEG, GIF, TIFF, WebP, BMP, AVIF and HEIF | Matched by their bytes and allowed. The evidence has an `rs-uninspected-pictures-v1` entry with the number of different pictures in `uninspected_images`, and the interface shows it |

One inspection may use 4 MiB of derived content, a depth of 4, 96 views, 48 MiB of work, 4,096 evidence entries and 4 seconds.
Reaching a limit gives `INSPECTION_EXHAUSTED`, and nothing is released. Hexadecimal or Base32 text that is damaged, or that can
be read as both, is held when its lines have the usual length of 16 to 256 characters. Shorter damaged text and text that
only contains digits is ordinary text. When the content has other characters as well, it is held only if its first line and
more than half of the content or of the lines look like an encoding, so one hash or long number above ordinary text is allowed.

V8 adds the profile `rs-python-source-v1`. It parses Python 3.12 source without running it and compares sequences of 12 tokens.
A name that the source itself gives to something, such as a function, a parameter, a variable or an attribute, counts only by its
place in the sequence, so a copy with other names has the same fingerprints. A string counts by its value, and a comma before
a closing bracket does not count, because a formatter changes both. A match needs six different fingerprints, 32 tokens,
45 percent of the tokens and 45 percent of the different fingerprints of the file.

A file whose name ends in `.py` or `.pyw` has to be readable source as a whole, and is held otherwise. Any other text is searched for
source when it has a line that defines a function or class or imports a name, together with a second kind of source line. It does
not have to be Python as a whole. The statements in it that can be read are compared as if they stood in a file of their own, also
when they carry the markup of a web page. Some of them may be indented, but at least one line that defines something or imports a
name has to start at the left edge. Otherwise the text is not searched for source. The text is held only when at least half of its lines belong to function or class
definitions that cannot be read, or when it has more source than one comparison may have: 128 KiB, 16,384 tokens or 16,384 parts
of the syntax tree. An asset is compared only when an administrator has added its source profile with the original bytes. The
answer to a policy change that selects v8 gives the number of current assets without one in `unindexed_assets`. When the
number is not zero, the request must repeat it in `confirm_unindexed_assets`; otherwise the server answers 409
`SOURCE_UNINDEXED_CONFIRMATION_REQUIRED` and keeps the active policy. The public demonstration assets are not counted.

### Known limits of v7 and v8

| Not found or not checked | Reason |
|---|---|
| A hexadecimal or Base32 value inside other text whose first line has fewer than 16 characters, that is shorter than the limits above, or whose lines have a prefix such as `>` | It looks like ordinary words and numbers |
| A protected file, other than a canary, in a Base32 value with letters or digits directly in front of it, or in a hexadecimal value with two or more | The start of the value is not known. A canary is found at every start |
| A short value that holds UTF-16 text or an archive below 256 bytes | It is matched by its bytes and not opened |
| One damaged value as the whole file, for example Base32 with a letter in front | Held, not blocked |
| Hexadecimal as separate byte pairs, such as `de ad be ef`, or with `0x` in front | Not decoded |
| Base64 shorter than 32 characters, or split by foreign characters | As under v4 |
| An encoded value whose lines are all indented, for example in a YAML file. This is also true for the Base64 of v4 | A value continues only when the next line starts with one of its characters. Each line is then a value of its own and too short. In the blind test of 27 December 2026 none of 40 such files was blocked. Some were held |
| Python source inside other text when every line of it is indented | The search for source starts only at a definition or import at the left edge. In the same test 15 of 15 plain texts of this kind were allowed, while 45 of 45 Markdown, HTML and mail texts were blocked |
| A protected file in Base64 pieces of less than 1,024 decoded bytes, under v4 | v4 adds up whole blocks of 1,024 bytes and content-defined chunks. A shorter piece has no whole block and seldom a whole chunk. From v5 on, Winnowing adds up shorter pieces, but each needs enough text for a fingerprint of 128 bytes |
| Several Base64 pieces of one protected file inside an archive or another encoding | V7 judges each piece on its own there. The combination per depth of v4 applies to the original upload. The structured inspection puts the pieces of one view together at any depth |
| Base85, uuencode, quoted-printable, UTF-32, URL encoding, raw zlib or Brotli data, bzip2, xz, 7z and RAR content | Not decoded. Archives of the last four kinds are held |
| UTF-16 without a byte order mark whose first 128 bytes do not show the pattern of Latin text | The byte order is estimated from the start of the view |
| A PDF or PNG that has other bytes before its header and no matching file name | A format is recognized by its first bytes or by the file name. Such a PNG is neither held nor counted as a picture |
| Text that is visible in a picture, on a server without a document reader | Pictures are counted, not read |
| Text in a PNG that the reader recognizes badly, which is most often the case for ordinary pictures of text | The method accepts a wrong letter here and there. In a set of 60 synthetic pictures where about 8 percent of the words were read wrongly it found only two. Source with indentation and symbols, small or coloured type and photographs are often recognized too badly. A canary with one wrong character is another token. A picture that takes longer than the time limit of the reader is held |
| Content in the extra fields of a ZIP entry that v6 accepts, such as timestamps | The fields are checked for their kind, not searched |
| Encrypted content | Held |
| An ordinary file that is very large or has many members | It can reach a limit and is then held |
| A short random value that begins like gzip or UTF-16 | Below 256 bytes it is treated as gzip only with a valid header and as UTF-16 only if it decodes |
| A renamed copy of a program without a source profile, a program in another language, or one that is a small part of a larger file | v8 needs a profile, supports Python only and requires a share of 45 percent of the tokens and of the different fingerprints |
| A renamed copy of a program that was also rewritten in many places | Each change breaks the sequences of 12 tokens around it. A lower share would match unrelated modules that follow the same pattern |
| Broken definitions between enough lines of ordinary text | A text that is not declared as source is held only when at least half of its lines are definitions that cannot be read |
| Printed text whose layout changes the words, such as columns, tables, page headers in the middle of a paragraph, or a different hyphenation | The forms of a printed text only undo spaces, wrapped lines, hyphens at line ends and lost blank lines. Enough unchanged text elsewhere in the file is still found |

### Native content-defined chunking

The content-defined profile has a Python implementation, which is the default, and an optional native one that must give the
same chunks. Tests compare both on fixed vectors and on random input, and the service compares them on a small sample when it
starts with the native one. During a scan the server checks only that the cuts of the native module have legal sizes and cover
the file. A module that returned wrong but legal cuts would not be noticed at run time. The native module must therefore be built from the source in
`native/cdc` and pass the tests on the machine type that uses it.

### Document reader

The reader for PDF, Word and PNG files runs in an isolated container and is not connected to the gateway. Its rules matter for a
service that connects it. It accepts a file only when every byte is accounted for.

| Held | Remark |
|---|---|
| Content after the last end marker of a PDF, between its objects, or after the end of a compressed stream | Readable comments are reported as text |
| A PDF with pictures, forms, scripts, attachments, earlier versions, unmapped fonts, or a filter other than Flate, ASCII85 and ASCIIHex | An older file that uses LZW is also held |
| A PDF page without text on which something is drawn, or a PDF without any text | A page that shows nothing is accepted when another page has text. The blank of an empty paragraph shows nothing |
| A PNG with bytes after its end, text, camera data, a colour profile or an unknown part | Some screenshot tools add these. Saving the picture again without them helps |
| A PNG whose palette, histogram or transparency has a wrong size or place, or a palette in a picture that does not use one | Such parts could carry other content. Data can still be hidden in the pixels |
| A Word file with pictures, objects, macros, linked content, or data in a directory entry | |

The names, attributes and text of the parts that describe a Word file are reported with the additional text. Text recognition
returns only the words it recognizes, and letters drawn as shapes in a PDF are not text. Readable characters inside a font
program or a colour profile are reported, but data that is compressed inside one is not opened. The extra fields and
timestamps of the ZIP container and the eight digit revision numbers of Word are not reported.
