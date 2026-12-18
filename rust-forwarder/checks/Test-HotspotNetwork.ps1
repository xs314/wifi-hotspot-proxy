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
