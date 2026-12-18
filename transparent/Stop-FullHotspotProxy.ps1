#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$logDir = [IO.Path]::GetFullPath((Join-Path $repoRoot 'logs'))
$statePath = Join-Path $logDir 'full-session.json'
if (-not (Test-Path -LiteralPath $statePath)) { Write-Host 'No full session receipt.'; exit 0 }
$state=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
$stopPath=[IO.Path]::GetFullPath([string]$state.StopFile)
if (-not $stopPath.StartsWith($logDir+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) `
    -or [IO.Path]::GetFileName($stopPath) -ne "stop-$($state.SessionId).flag") {
    throw 'Invalid stop path in session receipt; refusing to write outside this session.'
}
New-Item -ItemType File -Path $stopPath -Force | Out-Null
$deadline=(Get-Date).AddSeconds(25)
while ((Test-Path -LiteralPath $statePath) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
if (Test-Path -LiteralPath $statePath) {
    throw "Stop requested but cleanup did not finish within 25 seconds. Inspect $($state.LogFile) and firewall receipts."
}
Write-Host 'Full session stopped; launcher cleanup completed.'
