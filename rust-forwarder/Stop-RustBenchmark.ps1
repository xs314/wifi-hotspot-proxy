#Requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$logs=[IO.Path]::GetFullPath((Join-Path $root 'logs'))
$statePath=Join-Path $logs 'rust-bench-session.json'
if(-not(Test-Path -LiteralPath $statePath)){Write-Host 'No Rust benchmark session.';exit 0}
$state=Get-Content -LiteralPath $statePath -Raw|ConvertFrom-Json
$stop=[IO.Path]::GetFullPath([string]$state.StopFile)
if(-not $stop.StartsWith($logs+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -or
    [IO.Path]::GetFileName($stop) -ne "rust-stop-$($state.SessionId).flag"){throw 'Invalid stop path in session receipt.'}
New-Item -ItemType File -Path $stop -Force|Out-Null
$deadline=(Get-Date).AddSeconds(35)
while((Test-Path -LiteralPath $statePath) -and (Get-Date) -lt $deadline){Start-Sleep -Milliseconds 200}
if(Test-Path -LiteralPath $statePath){throw "Rust stop/cleanup incomplete; inspect $($state.LogFile) and $($state.FirewallReceipt)."}
if(Test-Path -LiteralPath $state.FirewallReceipt){throw 'Firewall receipt remains after stop.'}
Write-Host 'Rust benchmark stopped; owned processes and temporary firewall rules cleaned.'
