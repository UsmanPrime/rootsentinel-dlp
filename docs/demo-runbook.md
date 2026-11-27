# Demo runbook: the grading window

## Prepare policy v5 and receipts

1. Verify the release commit and that database migration `0009` has applied.
   Inspect each current protected version for complete Winnowing evidence.
2. For each incomplete version, backfill from the original file through
   Protected Assets. Confirm the version and digest match. Keep the existing
   policy active if an asset owner cannot provide the original bytes.
3. In Policies, create a version explicitly selecting `rs-policy-v5`.
   Confirm the fixed, FastCDC and Winnowing thresholds and partial-block
   setting before saving. Verify the active rule set and resubmit a synthetic
   transfer to demonstrate it. To revert, create an audited v4 policy with
   the intended settings and re-evaluate pending transfers.
4. The owner provisions an independent receipt HMAC keyring. From `backend`
   invoke `python -m app.audit_keys init-receipts <absolute-private-path>`
   with the project environment. Keep the file outside the checkout with
   operator and service-account access only. Set
   `ROOTSENTINEL_RECEIPT_KEY_FILE` locally or provision the private hosted
   secret file `receipt-keys.json` and restart the worker.
5. On a synthetic transfer, exercise receipt download and verification.
   Keep a protected backup. For rotation use `rotate-receipts` with the same
   private keyring and retain older keys while issued receipts must verify.
   See the [receipt key lifecycle](transfer-spec.md#receipt-key-operations).

Open Evaluation to compare policies and profiles, then show the separate
audit tamper check. To show the ECS projection, sign in as ADMIN and open
the Integrity Explorer's Audit log tab. Download one page and point out the
projected fields and the sequence watermark. Keep release, receipt, and
audit permissions visible in the walkthrough.

Graders may open the hosted application at any time from 29 November to 20 December. This page is the short list of what
keeps it reachable in that time. The reasons and the numbers are in [deployment](deployment.md#hosting-budget).

## Keep the service awake

From 28 November until 20 December an external job at cron-job.org requests `https://rootsentinel-dlp.onrender.com/health`
every 10 minutes. Render's free instance sleeps after 15 minutes without traffic, so a request every 10 minutes keeps it awake.

* The job requests `/health` only. That route makes no database call, so the Neon database stays suspended while nobody uses
  the application. Any other URL would wake the database on every request.
* Create the job on 28 November and delete it on 21 December. The job needs no account of ours and no secret: it is a plain
  GET with no headers.
* A failed request in the job's history means the service was restarting or asleep. One failure is normal after a deploy;
  several in a row need a look at the Render log.

## Check the budget every few days

| Where | Read | Act when | Action |
|---|---|---|---|
| Render dashboard, workspace billing page | Free instance hours used this month | Above 650 h | Suspend the other free services in the workspace until the month ends. If that is not enough, pause the keep-alive job at night |
| Neon console, project dashboard or billing page | Compute CU-hours used this month | Above 70 CU-h | Confirm the compute size is pinned to 0.25 CU and that the keep-alive job requests `/health` only. Look in the Render log for traffic that is not ours |

Expected values: about 72 h of Render time in November and about 480 h in December; Neon use that grows only on days when
someone signs in.

## No deploys during the window

Every push to `main` deploys, restarts the service, loses the audit checkpoints and turns an in-flight transfer into
`DELIVERY_UNKNOWN`. From 29 November to 20 December `main` does not move, except for an urgent fix. An urgent fix goes through
the full checks first, and the smoke test runs after the deploy. Finished work waits on the `integration` branch.

## Before a deploy that carries a migration

Migrations run at container start, before the bootstrap and the server (`docker/entrypoint.sh`). Before the deploy that
moves `main` to a commit with a new migration (0007 and 0008 in the freeze deploy):

1. In the Neon console, create a branch of the production branch. A branch is a snapshot of the data at that moment, and it
   costs nothing while it is idle. Name it after the migration, for example `before-0007`. Do not delete it until the
   deploy is verified.
2. Deploy. A migration that raises stops the container with a non-zero exit status, so the new deploy never goes live and
   the previous version keeps serving. Migration 0007 raises, naming the event sequence number, when an audit payload cannot
   be read or a stored actor column disagrees with its payload. Do not edit audit rows to get past it. Restore from the
   snapshot branch only if the database itself has to be put back.
3. Continue with the checks below.

## Verify every deploy

A push to `main` starts a deploy only after the checks pass (the service uses the check-gated auto-deploy trigger). A started
deploy can still fail, and the old version keeps serving while it does. After every move of `main`:

1. Open the service in the Render dashboard and read Events and Deploys. Confirm there is a deploy for the new commit and that it
   reached "Your service is live".
2. Request `/health` and compare `commit` with the commit that was pushed. The old commit id after a push means the new deploy
   did not go live.
3. If no deploy was started, use Manual Deploy, then Deploy latest commit, once.

Secret files apply only to deploys that start after they are saved. The 06B milestone showed this. Auto-deploy fired for the
new commit, but the container exited with status 1 because the transparency signing key had been added as an environment
variable instead of a secret file. The startup check refused to start without the key, which is the intended behaviour, and
the previous version stayed live. Saving the key as the secret file `transparency-key.json` started a new deploy that went
live. Secret files and the environment variables below are different settings, so check the right list.

## Visitor mode

Visitor mode lets a grader enter without an account and scan synthetic fixtures only. It is off unless
`ROOTSENTINEL_VISITOR_MODE_ENABLED` is exactly `true`. `/health` reports `visitor_mode` and `visitor_upload_bytes`.

| Variable | Default | Allowed range | Limits |
|---|---|---|---|
| `ROOTSENTINEL_VISITOR_ENTRIES_PER_IP_HOUR` | 6 | 1 to 60 | Visitor entries per client address per hour |
| `ROOTSENTINEL_VISITOR_MAX_CONCURRENT` | 10 | 1 to 50 | Visitor sessions open at once |
| `ROOTSENTINEL_VISITOR_SESSIONS_PER_DAY` | 30 | 1 to 200 | Visitor sessions started per day |
| `ROOTSENTINEL_VISITOR_SCANS_PER_SESSION` | 3 | 1 to 10 | Scans in one visitor session |
| `ROOTSENTINEL_VISITOR_UPLOAD_BYTES` | 65536 | 1024 to 262144 | Size of one visitor upload |
| `ROOTSENTINEL_VISITOR_AUDIT_CEILING` | 14000 | 1000 to 18000 | Audit sequence at which new visitor sessions stop |

A visitor session ends 30 minutes after entry and after 10 minutes without a request. A value outside its range stops the
service at startup.

**Audit ceiling.** The audit stream holds at most 20000 events. At 14000 new visitor sessions and visitor scans are refused
with `VISITOR_AUDIT_BUDGET` (429), so that real accounts keep the last 6000. The smoke test prints the audit sequence for an
analyst account. The tree head size on the visitor audit page can be lower, because the head is signed after the events it
covers. To raise the ceiling, change `ROOTSENTINEL_VISITOR_AUDIT_CEILING` in the service environment, keep it below 18000 and
save, which restarts the service. Check the sequence again afterwards.

**Turning visitor mode off.** Set `ROOTSENTINEL_VISITOR_MODE_ENABLED` to `false` (or remove it) and save. The service restarts,
visitor entry answers 404 and requests from existing visitor sessions answer 401.

**Known limitation.** A visitor's most recent events can be newer than the signed tree head, so a few of them have no
inclusion proof until the next head is signed. This is expected and not an error.

## Live feed

The Activity and audit page shows new audit events without a refresh, for analysts and administrators. It is a
notification only; the event chain on the same page is the record.

**Verify at the freeze build.** After the deploy is live:

1. Sign in as the presenter analyst in one browser and open Activity and audit. The Live feed panel must say **Live** within
   a few seconds. In the browser's developer tools, Network, filter WS: one connection to `wss://rootsentinel-dlp.onrender.com/api/v1/feed`
   with status 101.
2. In a second browser (or a private window), enter as a visitor and evaluate the benign fixture on the Transfer gateway. The
   analyst's panel must show `TRANSFER SUBMITTED`, `SCAN COMPLETED` and `DECISION ALLOWED` within 5 s, labelled visitor,
   without a reload.
3. Sign out in the analyst browser. The WS connection closes and no new one starts.
4. In the Render log, confirm there is no `live feed:` warning. A line `live feed: connection refused` is expected only for
   refused handshakes.
5. Client identification for the per-address limits: open the feed from two different networks at once (two phones on
   mobile data are enough). If both connect, nothing to do. If the second is refused while the first stays open, the edge
   does not pass the client header on WebSocket upgrades and the per-address limits act as global ones; note it, it does
   not affect enforcement.

**Render and WebSockets.** Render has no maximum WebSocket duration. On a deploy or restart the instance gets SIGTERM and
30 s to stop; the server closes open feeds and the page reconnects on its own once the new version is live. The free
instance sleeps after 15 minutes without an inbound HTTP request or an inbound WebSocket message. An open feed pings every 25
seconds, so it keeps the service awake while someone is watching it. The page closes the feed when its tab is hidden and
after 30 minutes without input, and shows **Paused** with a Resume button, so a forgotten tab does not keep the service or
the database awake. Each reconnect reads the session once (one database read); an open feed reconnects at least every 15
minutes.

## Before a live demo

1. Open `https://rootsentinel-dlp.onrender.com` in a browser and wait for the sign-in page.
2. Run the smoke test from the repository root (hidden password prompt; it signs in as the analyst):
   ```powershell
   python -B scripts\smoke_public.py --base-url https://rootsentinel-dlp.onrender.com --username presenter-analyst
   ```
3. Do not run the login-throttle probe. It uses up the sign-in limit for about a minute.

## If the hosted service is not available

**Local Docker.** The same image runs on the presenter's machine and passes the same smoke test, exactly as the CI `container`
job does it. The image refuses to start without an https origin, so the smoke test connects to the loopback port and sends that
origin with `--origin`. Both scripts ask for the password with a hidden prompt. Run in Windows PowerShell from the repository
root with Docker Desktop running:

```powershell
$S = Join-Path $env:LOCALAPPDATA 'RootSentinel\local-demo-secrets'
Set-Location backend
python -B -m app.audit_keys init "$S\audit-keys.json"
Set-Location ..
python -B scripts\make_account_hashes.py --out "$S\accounts.json" --account demo-analyst:ANALYST
docker build -t rootsentinel-hosted:local .
docker run -d --name rootsentinel -p 127.0.0.1:8000:10000 -e ROOTSENTINEL_ORIGIN=https://rootsentinel-local.example -v "${S}:/etc/secrets:ro" rootsentinel-hosted:local
python -B scripts\smoke_public.py --base-url http://127.0.0.1:8000 --origin https://rootsentinel-local.example --username demo-analyst --warmup-seconds 120
docker rm -f rootsentinel
```

The container uses a throwaway SQLite database inside itself, so nothing from the hosted demo is needed and nothing survives
`docker rm`. This proves the gateway end to end from the command line. A browser cannot sign in to this container, because its
origin is not the loopback address the browser uses. To show the interface in a browser, start the gateway locally as described
in [deployment](deployment.md#local-operation).

**Recorded walkthrough.** Keep a screen recording of the complete flow (sign in, an allowed transfer and its single release, a
blocked transfer and its incident, audit verification) on the presenter's machine and on a second device. Record it against
the hosted service before 28 November and again after any urgent fix, so the recording shows the version being graded.
