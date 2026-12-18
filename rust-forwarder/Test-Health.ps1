#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$Probe,
    [switch]$Json,
    [string]$CorePath,
    [string]$ProbeTarget,
    [string]$ReportPath
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'HotspotNetwork.ps1')
$ProgressPreference='SilentlyContinue'
$workspaceRoot=Split-Path -Parent $PSScriptRoot
$exe=Join-Path $PSScriptRoot 'hotspot-forwarder.exe'
if(-not(Test-Path -LiteralPath $exe)){$exe=Join-Path $PSScriptRoot 'target\release\hotspot-forwarder.exe'}
if($CorePath){$exe=[IO.Path]::GetFullPath($CorePath)}
$appDirectory=Join-Path $env:LOCALAPPDATA 'HotspotProxy'
$checks=New-Object 'System.Collections.Generic.List[object]'
function Add-Check([string]$Name,[string]$Status,[string]$Detail){
    $checks.Add([pscustomobject]@{Name=$Name;Status=$Status;Detail=$Detail})
}
function Read-Hotspot([string]$Action){
    $text=& "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Set-MobileHotspot.ps1') -Action $Action
    if($LASTEXITCODE -ne 0){throw "Hotspot $Action query failed."}
    $text|ConvertFrom-Json
}

$settings=$null;$hotspot=$null;$capabilities=$null
try{
    if(-not(Test-Path -LiteralPath $exe)){throw 'Rust release executable is missing.'}
    $text=& $exe config show
    if($LASTEXITCODE -ne 0){throw 'Application settings query failed.'}
    $settings=$text|ConvertFrom-Json
    Add-Check 'ApplicationSettings' 'Pass' 'Settings read; no capture activated.'
}catch{Add-Check 'ApplicationSettings' 'Error' $_.Exception.Message}
try{
    $hotspot=Read-Hotspot 'Status'
    $capabilities=Read-Hotspot 'Capabilities'
    Add-Check 'Hotspot' 'Info' ("State={0}; clients={1}/{2}" -f $hotspot.After,$hotspot.ClientCount,$capabilities.MaxClientCount)
}catch{Add-Check 'Hotspot' 'Error' $_.Exception.Message}

$adapters=@();$routes=@();$hotspotAddress=@();$hotspotIpv6=@()
try{
    $adapters=@(Get-NetAdapter -Physical|Select-Object Name,InterfaceDescription,Status,ifIndex,InterfaceGuid,LinkSpeed)
    $ipInterfaces=@(Get-NetIPInterface)
    $routes=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue|ForEach-Object{
        $route=$_
        $ipInterface=$ipInterfaces|Where-Object{$_.InterfaceIndex -eq $route.InterfaceIndex -and $_.AddressFamily -eq $route.AddressFamily}|Select-Object -First 1
        [pscustomobject]@{Family=$route.AddressFamily.ToString();InterfaceIndex=$route.InterfaceIndex;InterfaceAlias=$route.InterfaceAlias;NextHop=$route.NextHop;RouteMetric=$route.RouteMetric;InterfaceMetric=$ipInterface.InterfaceMetric}
    })
    Add-Check 'DefaultRoutes' $(if($routes.Count){'Pass'}else{'Info'}) ("Observed {0} default routes; destination-specific routes may differ." -f $routes.Count)
    if($hotspot.After -eq 'On'){
        $hotspotAddress=@(Get-HotspotNetwork)
        if($hotspotAddress.Count -eq 1){
            $hotspotIpv6=@(Get-NetIPAddress -AddressFamily IPv6 -InterfaceIndex $hotspotAddress[0].InterfaceIndex -ErrorAction SilentlyContinue|Select-Object IPAddress,PrefixLength)
        }
        if($hotspotAddress.Count -eq 1){Add-Check 'HotspotGateway' 'Pass' ("Wi-Fi Direct gateway {0}/24" -f $hotspotAddress[0].IPAddress)}
        else{Add-Check 'HotspotGateway' 'Review' 'Cannot confirm a unique private /24 Wi-Fi Direct network.'}
    }
}catch{Add-Check 'NetworkDiscovery' 'Error' $_.Exception.Message}

$receipts=@(@('logs\full-session.json','logs\rust-bench-session.json'|ForEach-Object{Join-Path $workspaceRoot $_})+(Join-Path $appDirectory 'gateway-session.json')|Where-Object{Test-Path -LiteralPath $_})
$gatewayState=$null
if(Test-Path -LiteralPath (Join-Path $appDirectory 'gateway-status.json')){try{$gatewayState=Get-Content (Join-Path $appDirectory 'gateway-status.json') -Raw -Encoding UTF8|ConvertFrom-Json}catch{}}
$workers=@(Get-Process -Name 'hotspot-forwarder' -ErrorAction SilentlyContinue|Where-Object{$_.Path -eq $exe}|ForEach-Object{
    [pscustomobject]@{Id=$_.Id;WorkingSetMiB=[Math]::Round($_.WorkingSet64/1MB,2);PrivateMiB=[Math]::Round($_.PrivateMemorySize64/1MB,2);Handles=$_.HandleCount;Threads=$_.Threads.Count}
})
$testListeners=@();$testRules=@();$proxyListeners=@();$localListeners=@()
try{
    $allListeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
    $testListeners=@($allListeners|Where-Object{$_.LocalPort -in @($settings.settings.relay_port,18080)}|Select-Object LocalAddress,LocalPort,OwningProcess)
    if($settings){
        # IPEndPoint.Parse is unavailable on the Windows PowerShell 5.1 runtime.
        $endpointPort=[int]([regex]::Match([string]$settings.settings.proxy_endpoint,':(\d+)$').Groups[1].Value)
        $proxyListeners=@($allListeners|Where-Object{$_.LocalPort -eq $endpointPort}|Select-Object LocalAddress,LocalPort,OwningProcess)
        $localPort=[int]([regex]::Match([string]$settings.settings.local_proxy_listen,':(\d+)$').Groups[1].Value)
        $localListeners=@($allListeners|Where-Object{$_.LocalPort -eq $localPort}|Select-Object LocalAddress,LocalPort,OwningProcess)
    }
    $testRules=@(Get-NetFirewallRule -ErrorAction Stop|Where-Object{$_.Name -like 'HotspotTransparent-*' -or $_.Name -like 'HotspotRust-*' -or $_.Name -like 'HotspotDirect-*'}|Select-Object Name,Enabled)
    if(-not $receipts.Count -and ($testListeners.Count -or $testRules.Count)){
        Add-Check 'SessionResources' 'Review' 'Test ports/rules exist without a receipt; inspect ownership. Nothing was stopped or removed.'
    }else{
        Add-Check 'SessionResources' 'Info' ("Receipts={0}; matching workers={1}; capture/test listeners={2}; owned rules={3}; local proxy listeners={4}." -f $receipts.Count,$workers.Count,$testListeners.Count,$testRules.Count,$localListeners.Count)
    }
}catch{Add-Check 'SessionResources' 'Error' $_.Exception.Message}

$driverFiles=@()
foreach($spec in @(
    @{Name='WinDivert.dll';Hash='C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'},
    @{Name='WinDivert64.sys';Hash='8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'}
)){
    $path=Join-Path $workspaceRoot ("vendor\WinDivert-2.2.2-A\x64\{0}" -f $spec.Name)
    $matches=$false
    if(Test-Path -LiteralPath $path){$matches=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -eq $spec.Hash}
    $driverFiles+=[pscustomobject]@{Name=$spec.Name;Present=(Test-Path -LiteralPath $path);ExpectedHash=$matches}
    Add-Check $spec.Name $(if($matches){'Pass'}else{'Review'}) 'File hash only; driver was not opened.'
}

$probes=@()
    if($Probe -and $settings){
    if(-not $ProbeTarget){$ProbeTarget=if($settings.settings.proxy_mode -in @('none','direct')){'223.5.5.5:443'}else{'1.1.1.1:443'}}
    foreach($spec in @(
        @{Name='BuiltinDirectIPv6';Args=@('direct-probe','--host','ipv6.icanhazip.com','--port','443')},
        @{Name='ConfiguredTcpEgress';Args=@('proxy-probe','--target',$ProbeTarget)}
    )){
        $arguments=$spec.Args
        $previousPreference=$ErrorActionPreference
        $ErrorActionPreference='Continue'
        try{
            $text=@(& $exe @arguments 2>&1)
            $exitCode=$LASTEXITCODE
        }finally{$ErrorActionPreference=$previousPreference}
        if($exitCode -eq 0){
            $probes+=[pscustomobject]@{Name=$spec.Name;Passed=$true;Result=($text -join "`n"|ConvertFrom-Json)}
            Add-Check $spec.Name 'Pass' 'TCP/handshake only; no phone or application payload verification.'
        }else{
            $probes+=[pscustomobject]@{Name=$spec.Name;Passed=$false;Error=($text -join "`n")}
            Add-Check $spec.Name 'Review' 'Connection probe failed. No fallback or network settings change.'
        }
    }
}
if($settings){
    Add-Check 'TrafficPolicy' 'Info' ("Configured/default mode={0}; local proxy and phone capture are independent. Compatibility-mode phone IPv6 has a single-phone sample; public full capture remains unvalidated." -f $settings.settings.proxy_mode)
}
$report=[pscustomobject]@{
    At=(Get-Date -Format o)
    ReadOnlyNetworkCheck=$true
    ExternalTcpProbesRequested=[bool]$Probe
    ConfiguredEgressProbeTarget=$ProbeTarget
    ApplicationSettingsFilePresent=($settings -and (Test-Path -LiteralPath $settings.path))
    FullGatewayValidated=$false
    Checks=@($checks.ToArray())
    Hotspot=$hotspot
    Capabilities=$capabilities
    Settings=$settings
    PhysicalAdapters=$adapters
    ObservedDefaultRoutes=$routes
    HotspotIPv4=$hotspotAddress
    HotspotIPv6=$hotspotIpv6
    SessionReceipts=$receipts
    GatewaySnapshot=$gatewayState
    ForwarderWorkers=$workers
    TestListeners=$testListeners
    TestFirewallRules=$testRules
    ProxyPortListeners=$proxyListeners
    LocalProxyListeners=$localListeners
    DriverFiles=$driverFiles
    Probes=$probes
    PhoneApplicationTestsPerformed=$false
}
if(-not $ReportPath){$ReportPath=Join-Path $workspaceRoot ("logs\health-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss-ffff'))}
if(-not [IO.Path]::IsPathRooted($ReportPath)){$ReportPath=Join-Path (Get-Location).Path $ReportPath}
$ReportPath=[IO.Path]::GetFullPath($ReportPath)
$reportDirectory=Split-Path -Parent $ReportPath
New-Item -ItemType Directory -Path $reportDirectory -Force|Out-Null
$report|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $ReportPath -Encoding UTF8
if($Json){$report|ConvertTo-Json -Depth 10}else{
    $checks.ToArray()|Format-Table Name,Status,Detail -AutoSize
    Write-Host "Report: $ReportPath"
    Write-Host 'No hotspot, proxy, routes, firewall or driver runtime settings were changed.'
}
