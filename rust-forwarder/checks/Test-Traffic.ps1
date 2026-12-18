$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'Traffic.ps1')
$previous=[pscustomobject]@{InterfaceGuid='A';ReceivedBytes=1000;SentBytes=3000;SampledAt='2026-11-13T12:00:00+08:00'}
$current=[pscustomobject]@{InterfaceGuid='A';ReceivedBytes=3048;SentBytes=7096;SampledAt='2026-11-13T12:00:02+08:00'}
$rate=Measure-HotspotTraffic $previous $current
if($rate -notmatch '1 KiB/s' -or $rate -notmatch '2 KiB/s'){throw 'Rate calculation or client traffic direction failed'}
$missing=Measure-HotspotTraffic $previous $null
if($missing -match '0 KiB/s'){throw 'Missing sample was represented as zero'}
$current.ReceivedBytes=0
$reset=Measure-HotspotTraffic $previous $current
if($reset -match '-[0-9]'){throw 'Counter reset produced a negative rate'}
[pscustomobject]@{DirectionAndRatesPassed=$true;MissingNotZero=$true;CounterResetPassed=$true;Rate=$rate}|ConvertTo-Json
