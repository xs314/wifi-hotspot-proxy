# Run a disposable copy with the network operations replaced by local test doubles.
$ErrorActionPreference='Stop'
$root=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('rollback-test-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($scratch)
$scriptPath=Join-Path $scratch 'Stop-HotspotProxy.ps1'
$statePath=Join-Path $scratch '.hotspot-proxy-state.json'
$trace=Join-Path $scratch 'trace.txt'
try{
    $text=[IO.File]::ReadAllText((Join-Path $root 'Stop-HotspotProxy.ps1'))
    $mocks=@'
function Get-NetFirewallRule($Name,$DisplayName,$ErrorAction) {
    [pscustomobject]@{Name=$Name;DisplayName='HotspotProxy-TCP-7890'}
}
function Remove-NetFirewallRule($Name,$DisplayName,$ErrorAction) {
    [IO.File]::AppendAllText((Join-Path $PSScriptRoot 'trace.txt'),"remove=$Name")
}
function Invoke-TestNetsh { throw 'Portproxy must not be invoked' }
'@
    $text=$text.Replace('$did = 0',$mocks+[Environment]::NewLine+'$did = 0')
    $text=$text.Replace('& $netsh','Invoke-TestNetsh')
    $text=$text.Replace('$op = $tm.StopTetheringAsync()', 'throw "Unexpected hotspot stop"')
    $text=$text.Replace('Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop',
        '[IO.File]::AppendAllText((Join-Path $PSScriptRoot "trace.txt"),"hotspot"); throw "Unexpected hotspot access"')
    [IO.File]::WriteAllText($scriptPath,$text,[Text.Encoding]::UTF8)
    $id='HotspotProxy-'+[guid]::NewGuid().ToString('N')
    $state=@{FirewallRuleCreated=$true;FirewallRuleName='HotspotProxy-TCP-7890';FirewallRuleId=$id;TetheringStartedByUs=$true}
    $state|ConvertTo-Json|Set-Content -LiteralPath $statePath -Encoding UTF8
    $output=& $scriptPath -Force -WhatIf 6>&1 | Out-String
    if((Test-Path -LiteralPath $trace) -or $output -notmatch 'StopTetheringAsync' -or $output -notmatch 'Remove-NetFirewallRule'){throw 'Dry run did not preview both actions'}
    $state.TetheringStartedByUs=$false
    $state|ConvertTo-Json|Set-Content -LiteralPath $statePath -Encoding UTF8
    $null=& $scriptPath -Force 6>&1
    if([IO.File]::ReadAllText($trace) -ne "remove=$id"){throw 'Rollback must select the recorded rule by ID'}
    $state.Remove('FirewallRuleId')
    $state|ConvertTo-Json|Set-Content -LiteralPath $statePath -Encoding UTF8
    $null=& $scriptPath -Force 6>&1
    if([IO.File]::ReadAllText($trace) -ne "remove=$id"){throw 'Display name alone must not trigger removal'}
    [pscustomobject]@{Assertions=3;Host=$PSVersionTable.PSEdition;NetworkChanged=$false}|ConvertTo-Json
}finally{
    foreach($file in @($scriptPath,$statePath,$trace)){[IO.File]::Delete($file)}
    [IO.Directory]::Delete($scratch)
}
