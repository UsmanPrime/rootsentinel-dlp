[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ImageArchive,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')][string]$Repository,
    [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Commit,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSha256
)

$ErrorActionPreference = 'Stop'
$archive = Get-Item -LiteralPath $ImageArchive -Force
if ($archive.PSIsContainer -or ($archive.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The image must be a regular local archive'
}
if ((Get-FileHash -LiteralPath $archive.FullName).Hash -ne $ExpectedSha256) { throw 'Image archive digest mismatch' }
$verification = @('attestation','verify',$archive.FullName,'--repo',$Repository,
                  '--signer-workflow',"$Repository/.github/workflows/enterprise.yml",'--source-digest',$Commit)
& gh @verification
if ($LASTEXITCODE) { throw 'Signed build provenance verification failed' }
& gh @verification --predicate-type 'https://spdx.dev/Document/v2.3'
if ($LASTEXITCODE) { throw 'Signed SBOM attestation verification failed' }
Write-Output "Verified image archive for $Commit."
