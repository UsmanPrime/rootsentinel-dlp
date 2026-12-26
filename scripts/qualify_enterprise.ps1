[CmdletBinding()]
param(
    [string]$RunRoot = (Join-Path $(if ($env:ROOTSENTINEL_PRIVATE_ROOT) { $env:ROOTSENTINEL_PRIVATE_ROOT } else { Join-Path $env:LOCALAPPDATA 'RootSentinel' }) 'qualification'),
    [string]$Python = (Join-Path $env:LOCALAPPDATA 'RootSentinel\venvs\enterprise\Scripts\python.exe'),
    [switch]$Resume,
    [switch]$Plan,
    [switch]$Postgres,
    [switch]$Redis,
    [switch]$FrozenHoldout,
    [switch]$Benchmarks,
    [switch]$Compose,
    [switch]$MeasureIdle,
    [switch]$RestoreFrontend,
    [switch]$DisposablePostgres,
    [switch]$CleanupPassed,
    [ValidateRange(2,32)][double]$MinFreeGiB = 2.5
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$resolvedRoot = [IO.Path]::GetFullPath($RunRoot)
$privateRoot = [IO.Path]::GetFullPath($(if ($env:ROOTSENTINEL_PRIVATE_ROOT) { $env:ROOTSENTINEL_PRIVATE_ROOT } else { Join-Path $env:LOCALAPPDATA 'RootSentinel' })).TrimEnd('\') + '\'
if (!$resolvedRoot.StartsWith($privateRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use a run directory below ROOTSENTINEL_PRIVATE_ROOT or %LOCALAPPDATA%\RootSentinel'
}

$manual = @(
    'Live PostgreSQL backup, restore, trusted heads and runtime grants'
    'Distributed API and worker pilot, two instances, 100 release races and 30 NAT sign-ins'
    'Independent signer, MAC custody and witness rotation, recovery and p95'
    'Linux digest-pinned parser isolation, real PDF/DOCX and offline OCR'
    'Attended enrolled Chromium, Windows service, SMTP and Azure connector matrices'
    'Authenticated browser and accessibility qualification'
    'Linux gateway performance under 0.15 CPU and 512 MiB'
    'One real hour of idle SQL observation'
    'Dependency, secret, image and static security review, SBOM and provenance'
    'Enterprise image build, Compose smoke, full 24-hour soak and recovery targets'
)

# These gates fail when a test listed for them in scripts/required_tests.py was skipped or not collected.
$requiredGates = @('backend','postgres','redis','native-parity')

$steps = [ordered]@{}
$steps['publication-scan'] = @{ enabled = $true; run = { Invoke-Tool $Python @('-B','scripts/audit_publication.py') } }
$steps['contracts'] = @{ enabled = $true; run = { Invoke-Tool $Python @('-B','scripts/frontend_contracts.py','--check') } }
$steps['backend'] = @{ enabled = $true; run = { Test-Python 'backend' @() } }
$steps['agent'] = @{ enabled = $true; run = { Test-Python 'agent' @() } }
$steps['frontend-lock'] = @{ enabled = $RestoreFrontend; run = {
    Push-Location frontend
    try { Invoke-Tool npm.cmd @('ci','--ignore-scripts','--no-audit','--no-fund') }
    finally { Pop-Location }
} }
$steps['frontend'] = @{ enabled = $true; run = {
    Push-Location frontend
    try {
        Invoke-Tool npm.cmd @('run','typecheck')
        Invoke-Tool npm.cmd @('test','--','--maxWorkers=1')
        Invoke-Tool npm.cmd @('run','format:check')
    } finally { Pop-Location }
} }
$steps['postgres'] = @{ enabled = $Postgres; run = {
    if ($DisposablePostgres -and !$script:postgresContainer) { Start-DisposablePostgres }
    $env:ROOTSENTINEL_TEST_POSTGRES_URL = $postgresUrl
    if ($DisposablePostgres) { $env:ROOTSENTINEL_TEST_POSTGRES_URL = $script:disposableUrl }
    try { Test-Python 'backend' @(
        'tests/test_database.py','tests/test_tenant_api.py','tests/test_tenant_release.py',
        'tests/test_tenant_snapshots.py','tests/test_connector_delivery.py',
        'tests/test_document_transport.py','tests/test_enterprise_jobs.py',
        'tests/test_enterprise_identity.py','tests/test_checkpoint_trust.py',
        'tests/test_checkpoint_http.py','tests/test_snapshot_connections.py',
        'tests/test_managed_connectors.py','tests/test_rate_order.py',
        'tests/test_transfer_slots.py','tests/test_scan_process.py','tests/test_time_limits.py',
        'tests/test_release_frontier.py','tests/test_tenant_matrix.py','tests/test_listing.py',
        'tests/test_quarantine_and_mac.py','tests/test_embedded_pictures.py',
        'tests/test_tenant_encodings.py','tests/test_tenant_admin_actions.py',
        'tests/test_tenant_admission.py','tests/test_admin_review.py','tests/test_row_security.py',
        'tests/test_pending_jobs.py','tests/test_release_evidence.py',
        'tests/test_mail_outside_lock.py','tests/test_review_seen.py','tests/test_member_limits.py',
        'tests/test_release_mac_start.py','tests/test_legacy_registry_import.py',
        'tests/test_scan_concurrency.py') }
    finally { Remove-Item Env:ROOTSENTINEL_TEST_POSTGRES_URL -ErrorAction SilentlyContinue }
} }
$steps['redis'] = @{ enabled = $Redis; run = {
    if ($DisposablePostgres -and !$script:postgresContainer) { Start-DisposablePostgres }
    $env:ROOTSENTINEL_TEST_POSTGRES_URL = $postgresUrl
    if ($DisposablePostgres) { $env:ROOTSENTINEL_TEST_POSTGRES_URL = $script:disposableUrl }
    $env:ROOTSENTINEL_TEST_REDIS_CONFIG = $redisConfig
    try { Test-Python 'backend' @('tests/test_stream_wake.py') }
    finally {
        Remove-Item Env:ROOTSENTINEL_TEST_POSTGRES_URL,Env:ROOTSENTINEL_TEST_REDIS_CONFIG -ErrorAction SilentlyContinue
    }
} }
$steps['native-parity'] = @{ enabled = $Benchmarks; run = {
    Push-Location backend
    try { Invoke-Tool $Python @('-B','-c','import _rootsentinel_cdc') } finally { Pop-Location }
    Test-Python 'backend' @('tests/test_cdc_native.py','tests/test_cdc.py','tests/test_delivery_disconnect.py')
} }
$steps['academic-evaluation'] = @{ enabled = $true; run = {
    $evaluation = Join-Path $resolvedRoot "academic-$attempt"
    New-Item -ItemType Directory -Path $evaluation | Out-Null
    Invoke-Tool $Python @('-B','scripts/evaluate_security.py','--work-dir',$evaluation,'--output',
                         (Join-Path $resolvedRoot "academic-$attempt.json"))
    Invoke-Tool $Python @('-B','scripts/evaluate_v6_pilot.py',(Join-Path $resolvedRoot "v6-$attempt"))
} }
$steps['frozen-evaluation'] = @{ enabled = $FrozenHoldout; run = {
    foreach ($policy in 'rs-policy-v7','rs-policy-v8') {
        Invoke-Tool $Python @('-B','scripts/evaluate_enterprise_campaign.py',$resolvedRoot,'--split','held_out',
                             '--policy',$policy,'--frozen-commit',$head)
    }
} }
$steps['compose-config'] = @{ enabled = $Compose; run = {
    Invoke-Tool docker @('compose','-f','compose.enterprise.yaml','--profile','distributed','config','--quiet')
} }
$steps['idle-hour'] = @{ enabled = $MeasureIdle; run = {
    $before = Read-IdleCounter
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds 3600
    $after = Read-IdleCounter
    "elapsed_seconds=$([int]$watch.Elapsed.TotalSeconds) before=$before after=$after" | Add-Content -LiteralPath $log
    if ($watch.Elapsed.TotalSeconds -lt 3600 -or $before -ne $after) {
        throw 'Idle database activity or statistics reset detected'
    }
} }

if ($Plan) {
    foreach ($name in $steps.Keys) { '{0} {1}' -f $name, $(if ($steps[$name].enabled) { 'scheduled' } else { 'opt-in' }) }
    foreach ($gate in $manual) { "attended $gate" }
    exit 0
}

function Invoke-Tool($Executable, [string[]]$Arguments) {
    if (!(Get-Command $Executable -ErrorAction SilentlyContinue)) { throw 'Required executable is unavailable' }
    $ErrorActionPreference = 'Continue'
    & $Executable @Arguments *>> $log
    if ($LASTEXITCODE -ne 0) { throw 'Command failed. Review the private gate log.' }
}

function Test-Python($Directory, [string[]]$Targets) {
    $base = Join-Path $resolvedRoot "pytest-$name-$attempt"
    $report = "$base.xml"
    Push-Location $Directory
    try { Invoke-Tool $Python (@('-B','-m','pytest','-q','-ra','-p','no:cacheprovider','--basetemp',$base,'--junitxml',$report) + $Targets) }
    finally { Pop-Location }
    if ($requiredGates -contains $name) { Invoke-Tool $Python @('-B','scripts/required_tests.py',$name,$report) }
    if ($CleanupPassed -and (Test-Path -LiteralPath $base)) {
        $item = Get-Item -LiteralPath $base -Force
        if ($item.FullName -ne $base -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-ChildItem -LiteralPath $base -Recurse -Force -Attributes ReparsePoint)) {
            throw 'Unsafe disposable path. Test files retained.'
        }
        Remove-Item -LiteralPath $base -Recurse -Force
    }
}

function Start-DisposablePostgres {
    if ($env:DOCKER_HOST -or $env:DOCKER_CONTEXT) { throw 'Use the approved local Docker context without overrides' }
    $endpoint = & docker context inspect --format '{{.Endpoints.docker.Host}}'
    if ($LASTEXITCODE -or $endpoint -notmatch '^npipe:') { throw 'The disposable service requires the local Windows Docker engine' }
    $image = 'postgres:17@sha256:0d938e975177bef9f1f61f3f9dbcf2e0aa0a139568f66d3415ed8892eb97f6ac'
    $container = "rootsentinel-qualify-$attempt"
    & docker image inspect $image *> $null
    if ($LASTEXITCODE) { throw 'Approved disposable PostgreSQL image must already be present' }
    $launch = @('run','--pull','never','--detach','--rm','--name',$container,'--memory','640m',
                '--publish','127.0.0.1::5432','--tmpfs','/var/lib/postgresql/data:rw,size=256m',
                '--env','POSTGRES_HOST_AUTH_METHOD=trust','--env','POSTGRES_DB=rootsentinel_test',$image)
    $identity = & docker @launch 2>> $log
    if ($LASTEXITCODE -or $identity -notmatch '^[a-f0-9]{64}$') { throw 'Disposable PostgreSQL did not start' }
    $script:postgresContainer = $identity
    for ($tries = 0; $tries -lt 15; $tries++) {
        & docker exec $identity pg_isready -h 127.0.0.1 -U postgres -d rootsentinel_test *> $null
        if (!$LASTEXITCODE) {
            $published = & docker port $identity 5432/tcp
            if ($LASTEXITCODE -or $published -notmatch '^127\.0\.0\.1:([0-9]+)$') { throw 'Unexpected database listener' }
            $script:disposableUrl = "postgresql+psycopg://postgres@127.0.0.1:$($Matches[1])/rootsentinel_test"
            return
        }
        Start-Sleep -Seconds 2
    }
    throw 'Disposable PostgreSQL readiness timeout'
}

function Read-IdleCounter {
    # The observer connects to a distinct management database.
    $sql = "SELECT d.datid || '|' || d.xact_commit || '|' || d.xact_rollback || '|' || COALESCE(d.stats_reset::text,'none') FROM pg_stat_database d WHERE datname = '$env:RS_IDLE_TEST_DATABASE' AND datname <> current_database()"
    $counter = @(& psql --no-psqlrc --tuples-only --no-align --set ON_ERROR_STOP=1 "--dbname=service=$env:RS_IDLE_MONITOR_SERVICE" --command $sql 2>> $log)
    if ($LASTEXITCODE -ne 0 -or $counter.Count -ne 1 -or $counter[0] -notmatch '^\d+\|\d+\|\d+\|.+$') {
        throw 'The monitoring database must observe exactly one distinct disposable target'
    }
    return $counter[0]
}

$postgresUrl = $env:ROOTSENTINEL_TEST_POSTGRES_URL
$redisConfig = $env:ROOTSENTINEL_TEST_REDIS_CONFIG
if ($DisposablePostgres -and !$Postgres) { throw 'Enable the PostgreSQL gate with its disposable service' }
$blocked = @{
    postgres = !$postgresUrl -and !$DisposablePostgres
    redis = !$Postgres -or !$redisConfig
    'idle-hour' = $env:RS_IDLE_MONITOR_SERVICE -notmatch '^[a-zA-Z0-9_-]+$' -or
        $env:RS_IDLE_TEST_DATABASE -notmatch '^rs_[a-zA-Z0-9_]+$'
}
if (!(Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'The approved native Python environment is unavailable' }
if (!(Test-Path -LiteralPath $privateRoot)) { New-Item -ItemType Directory -Path $privateRoot | Out-Null }
$exists = Test-Path -LiteralPath $resolvedRoot
$existing = if ($exists) { $resolvedRoot } else { Split-Path -Parent $resolvedRoot }
$folder = Get-Item -LiteralPath $existing -Force
for ($ancestor = $folder; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
    if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use a private local run directory' }
}
if (!$exists) { New-Item -ItemType Directory -Path $resolvedRoot | Out-Null }
$env:TEMP = $resolvedRoot
$env:TMP = $resolvedRoot
Remove-Item Env:ROOTSENTINEL_TEST_POSTGRES_URL,Env:ROOTSENTINEL_TEST_REDIS_CONFIG -ErrorAction SilentlyContinue
$env:npm_config_cache = Join-Path $privateRoot 'npm-cache'

Push-Location $repo
try {
    $head = git rev-parse HEAD
    if ($LASTEXITCODE) { throw 'Cannot identify candidate revision' }
    if ($FrozenHoldout -and (git status --short)) { throw 'Frozen evaluation requires an owner-reviewed clean revision' }
    $paths = @(git -c core.quotepath=false ls-files --cached --others --exclude-standard | Sort-Object -Unique)
    if ($LASTEXITCODE) { throw 'Cannot identify candidate files' }
    $inventory = @($head) + @(foreach ($path in $paths) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { "$((Get-FileHash -LiteralPath $path).Hash) $path" }
        else { "deleted $path" }
    })
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $candidate = [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($inventory -join "`n"))).Replace('-','')
    } finally { $hash.Dispose() }
    $attempt = [guid]::NewGuid().ToString('N').Substring(0,12)
    $ledgerPath = Join-Path $resolvedRoot 'gates.jsonl'
    $completed = @{}
    if ($Resume -and (Test-Path -LiteralPath $ledgerPath)) {
        foreach ($line in Get-Content -LiteralPath $ledgerPath) {
            try { $row = $line | ConvertFrom-Json } catch { continue }
            if ($row.candidate -eq $candidate) { $completed[$row.gate] = $row.status }
        }
    }
    $failed = $false
    foreach ($name in $steps.Keys) {
        if (!$steps[$name].enabled) { Write-Output "NOT RUN $name"; continue }
        if ($completed[$name] -eq 'PASS') { Write-Output "REUSED $name"; continue }
        $log = Join-Path $resolvedRoot "$name-$attempt.log"
        $start = [DateTimeOffset]::UtcNow
        $status = 'PASS'
        $ram = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).FreePhysicalMemory / 1MB
        $dependency = switch ($name) {
            'frontend' { if ($RestoreFrontend) { 'frontend-lock' } }
            'redis' { 'postgres' }
        }
        if ($ram -lt $MinFreeGiB -or $blocked[$name] -or ($dependency -and $completed[$dependency] -ne 'PASS')) {
            $status = 'BLOCKED'
            'Configuration, dependency, or RAM prerequisite unavailable.' | Set-Content -LiteralPath $log
        } else {
            try { & $steps[$name].run } catch {
                $status = 'FAIL'
                'Gate did not complete. Check command output above and the disposable fixtures.' | Add-Content -LiteralPath $log
            }
        }
        if ($status -ne 'PASS') { $failed = $true }
        $completed[$name] = $status
        [ordered]@{ candidate = $candidate; gate = $name; status = $status; log = (Split-Path -Leaf $log);
                    free_gib = [Math]::Round($ram, 2); seconds = [int]([DateTimeOffset]::UtcNow - $start).TotalSeconds } |
            ConvertTo-Json -Compress | Add-Content -LiteralPath $ledgerPath -Encoding UTF8
        Write-Output "$status $name"
    }
    foreach ($gate in $manual) { Write-Output "BLOCKED owner-attended: $gate" }
    if ($failed) { exit 1 }
} finally {
    if ($script:postgresContainer -match '^[a-f0-9]{64}$') {
        & docker stop --time 10 $script:postgresContainer | Out-Null
        if ($LASTEXITCODE) { Write-Warning 'Disposable service cleanup requires attention' }
    }
    Pop-Location
}
