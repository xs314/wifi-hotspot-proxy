param([string]$Action='Status',[switch]$IncludeDevices,[switch]$IncludeTraffic)
$ErrorActionPreference='Stop'
$statePath=$PSCommandPath+'.state'
if(-not(Test-Path $statePath)){[IO.File]::WriteAllText($statePath,'On')}
$state=[IO.File]::ReadAllText($statePath);Start-Sleep -Milliseconds 450
if($state -eq 'fail'){throw 'Simulated hotspot query failure'}
if($state -eq 'external-off'){$state='Off'}
if($Action -in @('On','Off')){$state=$Action;[IO.File]::WriteAllText($statePath,$state)}
$gateway=$null;$devices=@()
if($state -eq 'On'){
    $gateway='10.42.0.2'
    $devices=@([pscustomobject]@{MacAddress='02:00:00:00:00:01';HostNames=@('Test phone','192.168.137.47','10.42.0.1')})
}
# Simulate a Windows release without the optional band and authentication properties.
[pscustomobject]@{After=$state;Ssid='UI Test Hotspot';Gateway=$gateway;ClientCount=$devices.Count;Devices=$devices}|ConvertTo-Json -Depth 5 -Compress
