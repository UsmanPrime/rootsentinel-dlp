# Database schema and migrations

SQLAlchemy 2.0 maps 50 application tables: 18 in `backend/app/models.py`, 7 in `backend/app/gateway_models.py`
and 25 for the organization services in other modules. Alembic adds its version table. This page describes the
gateway tables up to migration `0008`.
Identifiers are UUID strings except the singleton registry state's fixed key.
UTC timestamps are timezone-aware in Python/PostgreSQL; SQLite stores UTC values
and the type adapter restores timezone information on reads.

| Table | Purpose / constraints |
|---|---|
| users | Unique username, Argon2id hash, checked role, enabled state |
| sessions | Unique token digest, CSRF digest, user FK, expiry and revocation |
| assets | Unique label, current version number, retirement flag |
| asset_versions | Immutable manifest fields; unique asset/version and asset/content; actor and revision FKs |
| asset_chunks | Version/index composite primary key, bounded index/length, digest index |
| asset_cdc_chunks | Content-defined chunks of a version: version/offset composite primary key, bounded offset/length, digest index (migration 0005) |
| registry_revisions | Append-only number, asset, actor, action and timestamp |
| registry_state | Singleton revision counter and active policy FK |
| policy_versions | Immutable sequence, validated threshold, rule set and content-defined threshold |
| scan_evaluations | Actor, candidate manifest, snapshot identity, registry revision, policy FK and the evidence of profiles other than the fixed one |
| matching_evidence | One row per scan/version, grouped references and exact rational coverage in JSON |
| policy_decisions | One immutable decision per scan, reason and sorted qualifying versions |

```mermaid
erDiagram
    users ||--o{ sessions : owns
    users ||--o{ asset_versions : registers
    assets ||--o{ asset_versions : versions
    assets ||--o{ registry_revisions : changes
    asset_versions ||--o{ asset_chunks : contains
    asset_versions ||--o{ asset_cdc_chunks : contains
    policy_versions ||--o{ scan_evaluations : governs
    users ||--o{ scan_evaluations : requests
    scan_evaluations ||--o{ matching_evidence : explains
    asset_versions ||--o{ matching_evidence : identifies
    scan_evaluations ||--|| policy_decisions : evaluates
    policy_versions ||--|| registry_state : active
```

Migration `0001` contains explicit table/index creation and seed state; application
startup never calls `create_all`. Database triggers reject UPDATE and DELETE on
versions, chunks, revisions, scans, matching evidence and decisions. These protect
application history from accidental changes, not from a database owner who can drop
triggers or alter storage. Scan revision zero represents the initial empty registry;
it is a scalar revision snapshot rather than an FK to a synthetic actor/event row.

Registry/policy mutations and scans first issue a no-op UPDATE against the singleton
state. SQLite takes its writer lock; PostgreSQL takes a row lock. All relevant writes
use this protocol, so active versions and policy stay stable throughout detection
and persistence. Each unit of work owns its SQLAlchemy session and transaction.
An exception rolls back the whole operation, including revision increments.

SQLite has a 15-second busy timeout and foreign-key enforcement on every connection.
The current design serializes evaluation transactions and registry writes; it favors
correctness and bounded local demos over high throughput. Two HTTP intake/processing
slots bound simultaneous payload work. Read-only metadata uses independent sessions.

The connection pool is small on purpose (`backend/app/db.py`): two idle connections, at most
four open (`pool_size=2`, `max_overflow=2`), each replaced after 280 seconds (`pool_recycle`)
and checked when it is taken from the pool (`pool_pre_ping`). Both checks act only when a
request or a due maintenance pass takes a connection. An idle process makes no database
call: `/health` reads no data, and the maintenance loop asks the database only when a
transfer expiry is due or snapshot files exist (see [transfer protocol](transfer-spec.md)).

## Reproduction

After configuring external storage and installing the locked dependencies, run from
`backend`: `python -m alembic upgrade head`, then `python -m alembic current`.
Repeated upgrade is safe. Back up existing metadata and review migration SQL before
future upgrades. Do not use `downgrade base` on a working registry: it removes data.
Automated tests exercise downgrade/re-upgrade only on disposable test databases.

PostgreSQL uses `postgresql+psycopg`. Deployment must use a privately supplied URL,
verified TLS, a restricted runtime role, and a separate migration role. CI's trust
authentication is solely for its disposable service and is not a deployment recipe.
When `ROOTSENTINEL_TEST_POSTGRES_URL` is supplied, the test fixture creates a fresh
random `rs_test_...` schema per test and drops only that schema afterward. Use a
dedicated test database and role with schema-creation permissions. The same tests
run on SQLite and PostgreSQL; without that variable only SQLite executes. See the
Phase 02 evidence for what was actually run. SQL compilation alone is not parity.

## Migration 0002: controlled transfer evidence

Adds `transfers`, `release_attempts`, `incidents`, `incident_history`, `audit_heads`,
`audit_events`. Snapshot identity/digest/length/expiry live on transfers; payload bytes live
only in private temporary storage. No redundant snapshot table is needed. Unique actor +
idempotency key, snapshot ID, transfer scan ID, single release attempt per transfer,
incident per transfer, history revision and audit sequence constrain contradictory records.
Foreign keys bind actors/scans/transfers and stream heads. Indexed actor/state/expiry and
incident status support bounded queries. UTC conversion is shared with Phase 02.

An initial random stream UUID is seeded once. Immutable triggers cover audit_events and
incident_history in both SQLite and PostgreSQL. Existing Phase 02 immutability triggers
remain. State transitions are enforced by the orchestration service; DB administrators
are not assumed constrained by application triggers. Independent HMAC verification catches
covered evidence modification. Checkpoints are retained independently, not merely copied
into the same database. Migration tests include clean schema, downgrade/re-upgrade on
isolated data and preservation of Phase 02 asset fingerprints during upgrade.

## Migration 0004: signed tree heads

Adds `transparency_heads`: primary key `tree_size` (one head per size, at least 1), `log_id` (foreign key to the
audit stream id), `root_hash`, `timestamp`, `key_id` and `signature`. Triggers reject UPDATE and DELETE on SQLite
and PostgreSQL, as for audit events. The migration follows `0002` directly; no revision `0003` exists. It adds no
data: the first head is signed at the next startup, release or 64th event. Downgrade drops the table and with it
every stored head, so use it only on disposable databases. See the
[audit protocol](audit-spec.md#transparency-log-signed-tree-heads-over-the-chain).

## Migration 0005: content-defined chunks, policy rule set, per-profile evidence

Follows `0004`. It creates one table and adds three columns. It changes no existing row and no column,
index, constraint or trigger of an earlier table.

| Change | Definition |
|---|---|
| Table `asset_cdc_chunks` | `version_id` (foreign key to `asset_versions.id`), `offset`, `length`, `sha256`; primary key `(version_id, offset)`; check `offset` from 0 to 10,485,759 and `length` from 1 to 8,192 |
| Index `ix_cdc_match` | on `asset_cdc_chunks(sha256)`, the lookup key of a content-defined match |
| Triggers | UPDATE and DELETE on `asset_cdc_chunks` are rejected on SQLite and PostgreSQL, as for `asset_chunks`. Rows are only inserted |
| `policy_versions.rule_set` | `VARCHAR(16) NOT NULL`, default `rs-policy-v1`. Every existing policy keeps the rule set it was written for |
| `policy_versions.cdc_threshold` | nullable integer. Set only for `rs-policy-v2` |
| `scan_evaluations.profiles` | nullable JSON: the evidence of evaluated profiles other than `rs-fixed-sha256-v1`. NULL for every scan under `rs-policy-v1`, which includes every scan made before this migration |

The migration computes nothing. Raw asset bytes are not stored, so existing asset versions get no
content-defined rows: they keep only the fixed profile until a new version of the asset is registered.
New versions are fingerprinted with every registered profile at registration. The hosted seed assets
are completed by bootstrap from their constant bytes, not by the migration
([detection specification](detection-spec.md#which-versions-carry-which-profile)).

The rule set and the content-defined threshold have no database check constraint, because SQLite cannot
add one to an existing table. `policy.active_policy` validates both on every read and fails closed
(`POLICY_UNAVAILABLE`). The fixed profile's check on `asset_versions.profile_id` is unchanged: a
version's manifest is always `rs-fixed-sha256-v1`, and the content-defined rows hang off the version.

Lookups cost one query per 500 unique upload chunks and only under `rs-policy-v2`. Nothing reads the
table outside a scan, a registration or a version listing, so an idle process still makes no database
call (`test_idle.py`). Downgrade drops the table and the three columns, and with them every
content-defined fingerprint, rule set and stored chunk evidence; use it only on disposable databases.

## Migration 0006: visitor sandbox

Follows `0005`. Forward only in operation; the downgrade exists for disposable test databases and refuses to run
when a visitor account exists.

| Change | Definition |
|---|---|
| `users.role` check | `ck_user_role` also allows `VISITOR`. SQLite cannot alter a check, so the table is rebuilt from its own stored definition: the table, index and trigger statements are read from `sqlite_master` and reused, foreign keys are off for the swap and `PRAGMA foreign_key_check` must be empty afterwards. PostgreSQL drops and re-adds the constraint. To allow this, `migrations/env.py` runs each SQLite migration in its own transaction |
| `sessions.last_seen_at` | nullable; written for visitor sessions at most once per 60 s |
| Table `visitor_sessions` | `session_id` (primary key, not a foreign key), `user_id` (foreign key, unique), `created_at` (indexed), `expires_at`, `submissions_used`, `release_attempts_used`, `ended_at` |
| `assets.synthetic` | boolean, default false. The two seed labels are set by the migration and by bootstrap |
| `audit_events.actor_id` | nullable, indexed. Equal to the actor inside the payload, null only when the payload has none. Migration 0007 filled it for older events and added the binding `ck_audit_actor_bound` (a CHECK on PostgreSQL, triggers on SQLite). It is outside the HMAC'd bytes. See the actor binding section of [audit-spec.md](audit-spec.md) |

A test upgrades a populated 0005 database and asserts that every foreign key, every index and every trigger, the
append-only UPDATE and DELETE triggers included, is still present, that `UNIQUE(username)` survives and that rows are
unchanged.

## Migration 0007: audit actor binding

Follows `0006`. It changes no existing row except to fill `audit_events.actor_id` where it is NULL, and it adds one
constraint. The column is in neither the MAC input nor a transparency leaf, so no MAC, leaf, root or proof changes.

| Step | Definition |
|---|---|
| Read | Every row's payload is read with a parser inside the migration file (`json.loads`, a dict with an `actor_id` key whose value is null or a lowercase canonical UUID). The migration imports no application code |
| Refuse | A payload that cannot be read, or a row whose column already names a different actor, stops the upgrade with the event sequence number. Nothing is overwritten or guessed |
| Fill | Only rows with a NULL column, only from their payload. The append-only trigger is disabled by name for that one statement and enabled again before the commit (PostgreSQL: `ALTER TABLE ... DISABLE TRIGGER immutable_audit_events`, never `ALL`; SQLite: the update trigger is dropped and recreated from its stored definition) |
| Bind | PostgreSQL: CHECK `ck_audit_actor_bound` (`actor_id IS NOT DISTINCT FROM (canonical::jsonb ->> 'actor_id')`). SQLite: triggers `ck_audit_actor_bound_insert` and `ck_audit_actor_bound_update` that compare with `IS NOT` |
| Downgrade | Drops the binding only and keeps the filled values |

Tests cover the backfill, an unsound row aborting the upgrade with the table unchanged, the database refusing a
mismatched or NULL actor in both directions, the append-only triggers still holding, a downgrade and upgrade round trip,
an empty database, and byte equality of the stored heads, the root and every inclusion proof before and after.

## Migration 0008: canary tokens

Follows `0007`. One table and its guard. No existing table changes: the evidence of a match is stored in
`scan_evaluations.profiles`, and `policy_versions` already carries `rule_set` and `cdc_threshold`.

| Change | Definition |
|---|---|
| Table `canary_tokens` | `id` (primary key), `label` (up to 64 characters), `token_hash` (64 hex characters, unique), `synthetic` (boolean, default false), `created_by` (foreign key to `users.id`), `created_at`, `revoked_at` (nullable). There is no plaintext column |
| Guard | An UPDATE is allowed only when `revoked_at` goes from NULL to a value and every other column is unchanged. Any other UPDATE and every DELETE is rejected. PostgreSQL: function and trigger `canary_tokens_guard`. SQLite: triggers `canary_tokens_revoke_only` and `canary_tokens_no_delete` |
| Check | `ck_canary_hash_length`: `length(token_hash) = 64` |

The downgrade drops the table and with it the registered hashes, so it is for disposable test databases.
