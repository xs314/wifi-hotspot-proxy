#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Status','HotspotOn','HotspotOff','Capabilities','Devices','Settings','SetProxy','ProbeProxy','StopTest','Health')][string]$Action='Status',
    [ValidateSet('none','direct','socks5','http')][string]$Mode,
    [string]$Endpoint,
    [Nullable[bool]]$BlockQuic,
    [string]$Target='1.1.1.1:443'
)
$ErrorActionPreference='Stop'
$exe=Join-Path $PSScriptRoot 'target\release\hotspot-forwarder.exe'
if($Action -eq 'Health'){
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Test-Health.ps1')
    exit $LASTEXITCODE
}
if($Action -in @('Status','HotspotOn','HotspotOff','Capabilities','Devices')){
    $hotspotAction=switch($Action){'Status'{'Status'} 'HotspotOn'{'On'} 'HotspotOff'{'Off'} 'Capabilities'{'Capabilities'} 'Devices'{'Devices'}}
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Set-MobileHotspot.ps1') -Action $hotspotAction
    exit $LASTEXITCODE
}
if($Action -eq 'StopTest'){
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Stop-RustBenchmark.ps1')
    exit $LASTEXITCODE
}
if(-not(Test-Path -LiteralPath $exe)){throw 'Build rust-forwarder release first.'}
switch($Action){
    'Settings'{$arguments=@('config','show')}
    'SetProxy'{
        if(-not $PSBoundParameters.ContainsKey('Mode') -and -not $PSBoundParameters.ContainsKey('Endpoint') -and -not $PSBoundParameters.ContainsKey('BlockQuic')){throw 'Specify Mode, Endpoint or BlockQuic.'}
        $arguments=@('config','set')
        if($PSBoundParameters.ContainsKey('Mode')){$arguments+=@('--mode',$Mode)}
        if($PSBoundParameters.ContainsKey('Endpoint')){$arguments+=@('--endpoint',$Endpoint)}
        if($PSBoundParameters.ContainsKey('BlockQuic')){$arguments+=@('--block-quic',$BlockQuic.ToString().ToLowerInvariant())}
    }
    'ProbeProxy'{$arguments=@('proxy-probe','--target',$Target)}
}
& $exe @arguments
exit $LASTEXITCODE
