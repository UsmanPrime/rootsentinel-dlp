[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Backup','Verify','Restore')][string]$Action,
    [Parameter(Mandatory)][string]$Destination,
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Service,
    [ValidatePattern('^rs_[A-Za-z0-9_]+$')][string]$RestoreDatabase,
    [switch]$Held
)

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($Destination)
$privateRoot = [IO.Path]::GetFullPath($(if ($env:ROOTSENTINEL_PRIVATE_ROOT) { $env:ROOTSENTINEL_PRIVATE_ROOT } else { Join-Path $env:LOCALAPPDATA 'RootSentinel' })).TrimEnd('\') + '\'
if (!$root.StartsWith($privateRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Use a backup directory below ROOTSENTINEL_PRIVATE_ROOT or %LOCALAPPDATA%\RootSentinel'
}
if ($Action -eq 'Backup' -and (Test-Path -LiteralPath $root)) { throw 'Use a new backup directory' }
$existing = if ($Action -eq 'Backup') { Split-Path -Parent $root } else { $root }
for ($entry = Get-Item -LiteralPath $existing -Force; $null -ne $entry; $entry = $entry.Parent) {
    if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use a local backup directory without links' }
}
if ($Action -eq 'Backup') { New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null }
$dump = Join-Path $root 'enterprise.dump'
$record = Join-Path $root 'manifest.json'
foreach ($path in @($dump, $record)) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Backup files must be regular files'
    }
}
function Run-Pg($Tool, [string[]]$Arguments) {
    & $Tool @Arguments
    if ($LASTEXITCODE) { throw 'PostgreSQL operation failed' }
}
if ($Action -eq 'Backup') {
    if (!$Service) { throw 'Provide the approved private libpq service name' }
    Run-Pg pg_dump @("--dbname=service=$Service",'--format=custom','--no-owner','--no-acl',"--file=$dump")
    Run-Pg pg_restore @('--list',$dump) | Out-Null
    @{ format = 1; sha256 = (Get-FileHash -LiteralPath $dump).Hash; size = (Get-Item -LiteralPath $dump).Length;
       utc = [DateTimeOffset]::UtcNow.ToString('o') } | ConvertTo-Json | Set-Content -LiteralPath $record -Encoding UTF8
} else {
    $manifest = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
    if ($manifest.format -ne 1 -or $manifest.sha256 -ne (Get-FileHash -LiteralPath $dump).Hash -or
        $manifest.size -ne (Get-Item -LiteralPath $dump).Length) { throw 'Backup manifest mismatch' }
    Run-Pg pg_restore @('--list',$dump) | Out-Null
    if ($Action -eq 'Restore') {
        if (!$Held -or !$Service -or !$RestoreDatabase) { throw 'Hold delivery and specify an isolated empty restore database' }
        $check = "SELECT current_database() || '|' || (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_%' AND c.relkind IN ('r','p','v','m','S','f'))"
        $target = @(Run-Pg psql @("--dbname=service=$Service",'--no-psqlrc','--no-align','--tuples-only',
                                 '--set','ON_ERROR_STOP=1','--command',$check))
        if ($target.Count -ne 1 -or $target[0] -ne "$RestoreDatabase|0") { throw 'Restore target must be the named empty database' }
        Run-Pg pg_restore @("--dbname=service=$Service",'--single-transaction','--exit-on-error','--no-owner','--no-acl',$dump)
    }
}
Write-Output "$Action completed. Keep delivery held until storage and witness reconciliation pass."
