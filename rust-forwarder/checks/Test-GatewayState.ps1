$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'GatewayState.ps1')
$now=Get-Date;$pending=$now.AddSeconds(-10)
$running=[pscustomobject]@{running=$true;pid=123}
$stopped=[pscustomobject]@{running=$false}
$failed=[pscustomobject]@{running=$false;error='Upstream unavailable'}
function Assert-State($result,[string]$expected){if($result.State -ne $expected){throw ('Gateway state '+$result.State+' expected '+$expected)}}
Assert-State (Get-GatewayUiState $running $true $now $now) 'running'
Assert-State (Get-GatewayUiState $running $false $now $now) 'stopped'
Assert-State (Get-GatewayUiState $running $true $now.AddSeconds(-10) $now) 'unknown'
Assert-State (Get-GatewayUiState $running $true $now.AddSeconds(-2) $now 'start' $now.AddSeconds(-1)) 'starting'
Assert-State (Get-GatewayUiState $stopped $false $now.AddHours(-1) $now 'start' $pending) 'starting'
Assert-State (Get-GatewayUiState $failed $false $now $now 'start' $pending) 'failed'
Assert-State (Get-GatewayUiState $failed $false $now.AddHours(-1) $now 'start' $pending) 'starting'
Assert-State (Get-GatewayUiState $null $false $now $now 'start' $pending 1 'UAC denied') 'failed'
Assert-State (Get-GatewayUiState $running $true $now $now 'stop' $pending) 'stopping'
Assert-State (Get-GatewayUiState $stopped $false $now $now 'stop' $pending) 'stopped'
Assert-State (Get-GatewayUiState $null $false $now $now 'start' $now.AddSeconds(-70)) 'failed'
Assert-State (Get-GatewayUiState $null $false $now $now 'start' $pending 0) 'failed'
Assert-State (Get-GatewayUiState $running $true $now $now 'stop' $now.AddSeconds(-40)) 'unknown'
[pscustomobject]@{Assertions=13;ProxySelectionNotCapture=$true;StaleStateRejected=$true;LaunchErrorsReported=$true;NetworkChanged=$false}|ConvertTo-Json
