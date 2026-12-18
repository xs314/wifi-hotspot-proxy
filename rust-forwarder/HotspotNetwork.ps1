# Shared by the status provider, desktop, health check and elevated launcher.
function Get-OptionalHotspotSetting($Config,[string]$Name) {
    try {
        $value=$Config.$Name
        if($null -ne $value){return $value.ToString()}
    } catch {}
    return $null
}

function Test-HotspotClient([string]$ClientIp,[string]$Gateway) {
    $ip=$null
    if(-not $Gateway -or -not [Net.IPAddress]::TryParse($ClientIp,[ref]$ip)){return $false}
    if($ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -ne $ClientIp){return $false}
    $prefix=$Gateway.Substring(0,$Gateway.LastIndexOf('.')+1)
    return $ClientIp.StartsWith($prefix) -and $ClientIp -ne $Gateway -and $ip.GetAddressBytes()[3] -notin @(0,255)
}

function Get-DirectAdapters($Adapters) {
    $Adapters|Where-Object{$_.Status -eq 'Up' -and $_.InterfaceDescription -like '*Wi-Fi Direct*'}
}

function Resolve-HotspotNetwork($Adapters,$Addresses,$Sharing=$null) {
    $aps=@(Get-DirectAdapters $Adapters)
    $preferred=@($Addresses|Where-Object{$_.AddressState -eq 'Preferred'})
    $expectedGateway=$null
    # Some drivers expose the hotspot and the uplink under the same vendor
    # description. Never use a subnet or adapter name alone to pick a WLAN.
    if($aps.Count -eq 0 -and $Sharing -and $Sharing.ScopeAddress){
        $expectedGateway=$Sharing.ScopeAddress
        $scope=@($preferred|Where-Object{$_.IPAddress -eq $expectedGateway})
        if($scope.Count -ne 1 -or $scope[0].PrefixOrigin -ne 'Manual'){return}
        $index=$scope[0].InterfaceIndex
        if($index -notin $Sharing.Downlinks){return}
        $aps=@($Adapters|Where-Object{
            $_.Status -eq 'Up' -and $_.InterfaceType -eq 71 -and $_.ifIndex -eq $index
        })
    }
    if($aps.Count -ne 1){return}
    $candidates=@($preferred|Where-Object{
        $_.InterfaceIndex -eq $aps[0].ifIndex -and $_.PrefixLength -eq 24 -and
        $_.IPAddress -match '^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)' -and
        $_.IPAddress -notmatch '\.(0|255)$'
    })
    if($candidates.Count -ne 1){return}
    $nic=$candidates[0]
    if($expectedGateway -and $nic.IPAddress -ne $expectedGateway){return}
    # Capture filters use the entire /24. Do not guess on overlapping adapters.
    # A /16 or /23 can include the hotspot even with a different third octet.
    $gatewayBytes=([Net.IPAddress]::Parse($nic.IPAddress)).GetAddressBytes()
    foreach($other in $preferred){
        if([object]::ReferenceEquals($other,$nic)){continue}
        $bytes=([Net.IPAddress]::Parse($other.IPAddress)).GetAddressBytes()
        if($bytes.Length -ne 4){continue}
        $bits=[Math]::Min(24,[int]$other.PrefixLength)
        $overlap=$true
        for($i=0;$bits -gt 0;$i++){
            $shift=8-[Math]::Min(8,$bits)
            if(($gatewayBytes[$i] -shr $shift) -ne ($bytes[$i] -shr $shift)){
                $overlap=$false
                break
            }
            $bits-=8
        }
        if($overlap){return}
    }
    return [pscustomobject]@{
        IPAddress=$nic.IPAddress;InterfaceIndex=$nic.InterfaceIndex
        InterfaceAlias=$nic.InterfaceAlias;InterfaceGuid=[string]$aps[0].InterfaceGuid
    }
}

function Get-HotspotSharing {
    $scope=Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters' -Name ScopeAddress -ErrorAction Stop
    $uplinks=@(Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object DestinationPrefix -eq '0.0.0.0/0' | Select-Object -ExpandProperty InterfaceIndex)
    $downlinks=@(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction Stop | Where-Object{
        $_.ConnectionState -eq 'Connected' -and $_.Forwarding -eq 'Enabled' -and
        $_.Dhcp -eq 'Disabled' -and $_.InterfaceIndex -notin $uplinks
    } | Select-Object -ExpandProperty InterfaceIndex)
    [pscustomobject]@{ScopeAddress=$scope;Downlinks=$downlinks}
}

# Call only after Windows reports the mobile hotspot is on.
function Get-HotspotNetwork {
    $adapters=@(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    $addresses=@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)
    $sharing=$null
    if(@(Get-DirectAdapters $adapters).Count -eq 0){
        $sharing=Get-HotspotSharing
    }
    Resolve-HotspotNetwork $adapters $addresses $sharing
}
