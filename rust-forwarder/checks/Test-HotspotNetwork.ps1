$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'HotspotNetwork.ps1')
$script:count=0
function Assert-Network([bool]$Result,[string]$Message){
    if(-not $Result){throw $Message}
    $script:count++
}
function New-TestAddress([string]$IP,[int]$Index=7,[int]$Prefix=24,[string]$State='Preferred'){
    [pscustomobject]@{IPAddress=$IP;InterfaceIndex=$Index;InterfaceAlias='Local Area Connection* 9';PrefixLength=$Prefix;AddressState=$State}
}
$ap=[pscustomobject]@{ifIndex=7;InterfaceDescription='Microsoft Wi-Fi Direct Virtual Adapter #3';Status='Up';InterfaceGuid='test-id'}
$other=[pscustomobject]@{ifIndex=8;InterfaceDescription='Ethernet';Status='Up'}
$second=[pscustomobject]@{ifIndex=9;InterfaceDescription='Wi-Fi Direct';Status='Up'}
$adapters=@($ap,$other)
foreach($ip in @('192.168.137.1','10.42.0.2','172.31.9.254')){
    $result=Resolve-HotspotNetwork $adapters @((New-TestAddress $ip),(New-TestAddress '192.168.0.1' 8))
    Assert-Network ($result.IPAddress -eq $ip -and $result.InterfaceGuid -eq 'test-id') "Failed to select $ip"
}
$address=New-TestAddress '10.42.0.2'
Assert-Network (-not (Resolve-HotspotNetwork @($ap,$second) $address)) 'Two active adapters'
Assert-Network (-not (Resolve-HotspotNetwork $other $address)) 'Wrong adapter type'
# Both ports of the MT7925 can have the same description, with no Wi-Fi Direct label.
$wireless=@(foreach($idx in 18,12){
    [pscustomobject]@{ifIndex=$idx;InterfaceType=71;InterfaceDescription='MediaTek Wi-Fi 7 MT7925 Wireless LAN Card';Status='Up';InterfaceGuid="port-$idx"}
})
$shared=New-TestAddress '192.168.137.1' 12
$shared | Add-Member NoteProperty PrefixOrigin Manual
$ips=@((New-TestAddress '10.0.0.23' 18),$shared)
$sharing=[pscustomobject]@{ScopeAddress=$shared.IPAddress;Downlinks=@(12)}
$result=Resolve-HotspotNetwork $wireless $ips $sharing
Assert-Network ($result.IPAddress -eq $shared.IPAddress -and $result.InterfaceIndex -eq 12 -and $result.InterfaceGuid -eq 'port-12') 'Vendor-named hotspot'
Assert-Network (-not (Resolve-HotspotNetwork $wireless $ips)) 'Never infer ICS from a familiar address'
Assert-Network (-not (Resolve-HotspotNetwork $wireless ($ips+@(New-TestAddress '192.168.136.2' 9 23)) $sharing)) 'ICS overlap'
Assert-Network (-not (Resolve-HotspotNetwork $wireless ($ips+@(New-TestAddress '192.168.137.1' 9)) $sharing)) 'Duplicate ICS scope'
Assert-Network (-not (Resolve-HotspotNetwork ($wireless+@($ap,$second)) $ips $sharing)) 'Do not override ambiguous Direct ports'
Assert-Network (-not (Resolve-HotspotNetwork ($wireless+@($ap)) $ips $sharing)) 'Do not override a Direct port between addresses'
$wireless[1].InterfaceType=6
Assert-Network (-not (Resolve-HotspotNetwork $wireless $ips $sharing)) 'Ethernet sharing'
$wireless[1].InterfaceType=71
$wireless[1].Status='Down'
Assert-Network (-not (Resolve-HotspotNetwork $wireless $ips $sharing)) 'Disconnected hotspot'
$wireless[1].Status='Up'
$sharing.Downlinks=@(18)
Assert-Network (-not (Resolve-HotspotNetwork $wireless $ips $sharing)) 'Scope on an uplink'
$sharing.Downlinks=@(12)
$shared.PrefixOrigin='Dhcp'
Assert-Network (-not (Resolve-HotspotNetwork $wireless $ips $sharing)) 'DHCP client'
$shared.PrefixOrigin='Manual'
$shared.PrefixLength=16
Assert-Network (-not (Resolve-HotspotNetwork $wireless ($ips+@(New-TestAddress '10.42.0.1' 12)) $sharing)) 'Do not substitute a different address for the scope'
$shared.PrefixLength=24
$shared.IPAddress='10.42.0.1'
Assert-Network (-not (Resolve-HotspotNetwork $wireless $ips $sharing)) 'Stale scope'
$sharing.ScopeAddress=$shared.IPAddress
Assert-Network ((Resolve-HotspotNetwork $wireless $ips $sharing).IPAddress -eq '10.42.0.1') 'Custom ICS subnet'
& {
    function Get-NetAdapter {param([switch]$IncludeHidden) $wireless}
    function Get-NetIPAddress {$ips}
    function Get-ItemPropertyValue {$shared.IPAddress}
    function Get-NetRoute {[pscustomobject]@{InterfaceIndex=$defaultIndex;DestinationPrefix='0.0.0.0/0'}}
    function Get-NetIPInterface {$link}
    $link=[pscustomobject]@{InterfaceIndex=12;Dhcp='Disabled';Forwarding='Enabled';ConnectionState='Connected'}
    $defaultIndex=18
    Assert-Network ((Get-HotspotNetwork).InterfaceIndex -eq 12) 'ICS discovery'
    $defaultIndex=12
    Assert-Network (-not (Get-HotspotNetwork)) 'Never select the default route'
    $defaultIndex=18
    $link.Dhcp='Enabled'
    Assert-Network (-not (Get-HotspotNetwork)) 'DHCP enabled'
    $link.Dhcp='Disabled'
    $link.Forwarding='Disabled'
    Assert-Network (-not (Get-HotspotNetwork)) 'Forwarding disabled'
    $link.Forwarding='Enabled'
    $link.ConnectionState='Disconnected'
    Assert-Network (-not (Get-HotspotNetwork)) 'IP interface disconnected'
}
Assert-Network (-not (Resolve-HotspotNetwork $adapters @($address,(New-TestAddress '10.42.0.5' 8)))) 'Overlapping adapter'
Assert-Network (-not (Resolve-HotspotNetwork $adapters @($address,(New-TestAddress '10.42.1.7' 8 23)))) 'Adjacent /23 overlaps'
Assert-Network (-not (Resolve-HotspotNetwork $adapters @($address,(New-TestAddress '10.42.55.1' 8 16)))) 'Wider /16 overlaps'
Assert-Network (-not (Resolve-HotspotNetwork $adapters @($address,(New-TestAddress '10.42.0.240' 8 28)))) 'Smaller /28 overlaps'
Assert-Network ([bool](Resolve-HotspotNetwork $adapters @($address,(New-TestAddress '10.42.2.1' 8 23)))) 'Separate /23'
Assert-Network (-not (Resolve-HotspotNetwork $adapters @($address,(New-TestAddress '10.21.0.1')))) 'Ambiguous gateway'
Assert-Network (-not (Resolve-HotspotNetwork $adapters (New-TestAddress '10.42.0.1' 7 16))) 'Unsupported prefix'
Assert-Network (-not (Resolve-HotspotNetwork $adapters (New-TestAddress '10.42.0.1' 7 24 'Tentative'))) 'Address not ready'
foreach($ip in @('169.254.5.1','172.32.0.1','192.168.0.0','10.0.0.255')){
    Assert-Network (-not (Resolve-HotspotNetwork $adapters (New-TestAddress $ip))) "Invalid gateway $ip"
}
Assert-Network (Test-HotspotClient '10.42.0.1' $address.IPAddress) 'Host .1 should be usable'
foreach($ip in @('10.42.0.0','10.42.0.2','10.42.0.255','10.42.0.256','10.42.0.01','192.168.137.2','::1','phone')){
    Assert-Network (-not (Test-HotspotClient $ip $address.IPAddress)) "Invalid client $ip"
}
Assert-Network ($null -eq (Get-OptionalHotspotSetting ([pscustomobject]@{}) 'AuthenticationKind')) 'Missing WinRT property'
Assert-Network ((Get-OptionalHotspotSetting ([pscustomobject]@{Band='Auto'}) 'Band') -eq 'Auto') 'Present WinRT property'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path (Split-Path $PSScriptRoot) 'Start-Gateway.ps1') -RequestingSid S-1-0-0 -AllClients
Assert-Network ($LASTEXITCODE -eq 42) 'Different elevation account should be rejected'
[pscustomobject]@{Assertions=$script:count;NetworkChanged=$false}|ConvertTo-Json
