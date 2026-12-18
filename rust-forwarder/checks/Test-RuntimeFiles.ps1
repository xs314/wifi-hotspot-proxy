$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'RuntimeFiles.ps1')
$script:attempts=0
$id=[guid]::NewGuid().ToString('N')
function Remove-NetFirewallRule($Name,$ErrorAction){
    $script:attempts++
    if($Name -ne "HotspotDirect-$id" -or $ErrorAction -ne 'Stop'){throw 'Wrong rule or error handling'}
    if($script:attempts -ne 2){throw 'Simulated firewall failure'}
}
Remove-GatewaySessionRule $id
if($script:attempts -ne 2){throw 'Transient rule failure not retried'}
$failed=$false
try{Remove-GatewaySessionRule $id}catch{$failed=$true}
if(-not $failed -or $script:attempts -ne 5){throw 'Persistent failure not reported'}
$failed=$false
try{Remove-GatewaySessionRule '*'}catch{$failed=$true}
if(-not $failed -or $script:attempts -ne 5){throw 'Invalid session ID reached firewall'}
$root=Join-Path ([IO.Path]::GetTempPath()) ('hotspot-logs-test-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($root)|Out-Null
$handles=@();$paths=@()
try{
    foreach($name in @('service-old.log','dns-probe-old.json','service-retained.log','service-locked.log','service-recent.log','settings.json','gateway-status.json')){
        $path=Join-Path $root $name;$paths+=$path;[IO.File]::WriteAllText($path,'data')
        (Get-Item -LiteralPath $path).LastWriteTime=(Get-Date).AddDays(-8)
    }
    (Get-Item (Join-Path $root 'service-retained.log')).LastWriteTime=(Get-Date).AddHours(-1)
    (Get-Item (Join-Path $root 'service-recent.log')).LastWriteTime=Get-Date
    $handles+=,[IO.File]::Open((Join-Path $root 'service-locked.log'),'Open','Read','Read')
    Remove-HistoricalRuntimeFiles -Directory $root -BudgetBytes 4
    foreach($name in @('service-old.log','dns-probe-old.json')){if(Test-Path (Join-Path $root $name)){throw ('Old runtime file retained: '+$name)}}
    foreach($name in @('service-retained.log','service-locked.log','service-recent.log','settings.json','gateway-status.json')){if(-not(Test-Path (Join-Path $root $name))){throw ('Protected file removed: '+$name)}}
    [pscustomobject]@{HistoricalFilesRemoved=$true;BudgetApplied=$true;ActiveFilesPreserved=$true;RecentFilesPreserved=$true;SettingsAndCurrentStatusPreserved=$true}|ConvertTo-Json
}finally{
    foreach($handle in $handles){$handle.Dispose()}
    foreach($path in $paths){if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path}}
    [IO.Directory]::Delete($root)
}
