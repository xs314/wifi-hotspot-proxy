#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true)]
param(
    [ValidateSet('Status','On','Off','Capabilities','Devices','Configure','Credentials','Uplinks')][string]$Action='Status',
    [string]$Ssid,
    [string]$Passphrase,
    [ValidateSet('Auto','2.4GHz','5GHz','6GHz')][string]$Band,
    [ValidateSet('Wpa2','Wpa3TransitionMode','Wpa3')][string]$Authentication,
    [switch]$IncludeDevices,
    [switch]$IncludeTraffic,
    [string]$UplinkAdapterId,
    [switch]$ConfigureFromStdin,
    [switch]$WinRtHost
)
$ErrorActionPreference='Stop'
if($ConfigureFromStdin){
    if($Action -ne 'Configure'){throw 'ConfigureFromStdin requires Configure action.'}
    $reader=New-Object IO.StreamReader([Console]::OpenStandardInput(),[Text.Encoding]::UTF8)
    $inputSettings=$reader.ReadToEnd()|ConvertFrom-Json
    foreach($property in $inputSettings.PSObject.Properties){
        if($property.Name -notin @('Ssid','Passphrase','Band','Authentication')){throw 'Unsupported hotspot setting.'}
        Set-Variable -Name $property.Name -Value ([string]$property.Value) -WhatIf:$false
        $PSBoundParameters[$property.Name]=[string]$property.Value
    }
}
if($PSVersionTable.PSEdition -ne 'Desktop'){
    if($WinRtHost){throw 'WinRT hotspot control requires Windows PowerShell 5.1.'}
    $forwardParameters=@{WinRtHost=$true;Action=$Action}
    foreach($setting in @('Ssid','Passphrase','Band','Authentication')){
        if($PSBoundParameters.ContainsKey($setting)){$forwardParameters[$setting]=$PSBoundParameters[$setting]}
    }
    if($WhatIfPreference){$forwardParameters.WhatIf=$true}
    if($IncludeDevices){$forwardParameters.IncludeDevices=$true}
    if($IncludeTraffic){$forwardParameters.IncludeTraffic=$true}
    if($UplinkAdapterId){$forwardParameters.UplinkAdapterId=$UplinkAdapterId}
    if($PSBoundParameters.ContainsKey('Confirm')){$forwardParameters.Confirm=[bool]$PSBoundParameters.Confirm}
    # Transport UTF-8 settings through stdin, including non-ASCII SSIDs and
    # passwords. EncodedCommand contains only the bootstrap, never settings.
    $payload=@{ScriptPath=$PSCommandPath;Parameters=$forwardParameters}|ConvertTo-Json -Depth 4 -Compress
    $inputData=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
    $bootstrap=@'
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$payload=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))|ConvertFrom-Json
$parameters=@{}
foreach($property in $payload.Parameters.PSObject.Properties){$parameters[$property.Name]=$property.Value}
& $payload.ScriptPath @parameters
if(-not $?){exit 1}
'@
    $encoded=[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($bootstrap))
    $inputData | & "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand $encoded
    exit $LASTEXITCODE
}
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
. (Join-Path $PSScriptRoot 'HotspotNetwork.ps1')
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$connectionType=[Windows.Networking.Connectivity.ConnectionProfile,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
$networkType=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
if($Action -eq 'Uplinks'){
    $default=$networkType::GetInternetConnectionProfile()
    $items=@($networkType::GetConnectionProfiles()|Where-Object{$_.NetworkAdapter -and $_.GetNetworkConnectivityLevel().ToString() -ne 'None'}|Group-Object {$_.NetworkAdapter.NetworkAdapterId.ToString()}|ForEach-Object{$_.Group|Sort-Object {if($_.GetNetworkConnectivityLevel().ToString() -eq 'InternetAccess'){0}else{1}}|Select-Object -First 1}|ForEach-Object{
        [pscustomobject]@{Id=$_.NetworkAdapter.NetworkAdapterId.ToString();Name=$_.ProfileName;Connectivity=$_.GetNetworkConnectivityLevel().ToString();IsDefault=($default -and $_.NetworkAdapter.NetworkAdapterId -eq $default.NetworkAdapter.NetworkAdapterId)}
    })
    [pscustomobject]@{Profiles=$items}|ConvertTo-Json -Depth 4 -Compress;exit 0
}
$managerType=[type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime',$true)
$manager=$null
$current=$managerType.GetMethod('GetTetheringManagerForCurrentApp',[type[]]@())
if($current -and -not $UplinkAdapterId){try{$manager=$current.Invoke($null,@())}catch{}}
if(-not $manager){
    $profile=$networkType::GetInternetConnectionProfile()
    if($UplinkAdapterId){
        $requested=[guid]::Parse($UplinkAdapterId)
        $profile=$networkType::GetConnectionProfiles()|Where-Object{$_.NetworkAdapter -and $_.NetworkAdapter.NetworkAdapterId -eq $requested -and $_.GetNetworkConnectivityLevel().ToString() -ne 'None'}|Sort-Object {if($_.GetNetworkConnectivityLevel().ToString() -eq 'InternetAccess'){0}else{1}}|Select-Object -First 1
        if(-not $profile){throw 'Selected sharing source is no longer available.'}
    }
    if(-not $profile){throw 'No Internet connection profile is available for hotspot control.'}
    $create=$managerType.GetMethod('CreateFromConnectionProfile',[type[]]@($connectionType))
    if(-not $create){throw 'Compatible tethering manager API is not available.'}
    $manager=$create.Invoke($null,@($profile.PSObject.BaseObject))
}
$before=$manager.TetheringOperationalState.ToString()
$config=$manager.GetCurrentAccessPointConfiguration()
if($Action -eq 'Credentials'){
    [Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
    [pscustomobject]@{ssid=$config.Ssid;password=$config.Passphrase}|ConvertTo-Json -Compress;exit 0
}
$configType=[type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringAccessPointConfiguration, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime',$true)
if($Action -eq 'Capabilities'){
    $values=@()
    foreach($property in @('Band','AuthenticationKind')){
        $member=$configType.GetProperty($property)
        if(-not $member){continue}
        $enumType=$member.PropertyType
        $method=if($property -eq 'Band'){'IsBandSupported'}else{'IsAuthenticationKindSupported'}
        $probe=$configType.GetMethod($method,[type[]]@($enumType))
        if(-not $probe){continue}
        foreach($name in [Enum]::GetNames($enumType)){
            $value=[Enum]::Parse($enumType,$name)
            try{$supported=$probe.Invoke($config,@($value))}catch{continue}
            $values+=[pscustomobject]@{Setting=$property;Value=$name;Supported=[bool]$supported}
        }
    }
    [pscustomobject]@{State=$before;Values=$values;MaxClientCount=$manager.MaxClientCount;ClientCount=$manager.ClientCount;IndividualKickApi=$false;OpenAuthenticationApi=$false;SimultaneousDualBandApi=$false}|ConvertTo-Json -Depth 5 -Compress
    exit 0
}
if($Action -eq 'Devices'){
    $adapters=@(Get-NetAdapter -IncludeHidden|Where-Object{$_.InterfaceDescription -like '*Wi-Fi Direct*'})
    $neighbors=@(foreach($adapter in $adapters){Get-NetNeighbor -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue})
    $devices=@($manager.GetTetheringClients()|ForEach-Object{
        $mac=[string]$_.MacAddress
        $normalized=$mac.Replace(':','').Replace('-','').ToUpperInvariant()
        $addresses=@($neighbors|Where-Object{([string]$_.LinkLayerAddress).Replace(':','').Replace('-','').ToUpperInvariant() -eq $normalized}|Select-Object -ExpandProperty IPAddress -Unique)
        [pscustomobject]@{MacAddress=$mac;HostNames=@($_.HostNames|ForEach-Object{$_.CanonicalName});NeighborAddresses=$addresses}
    })
    [pscustomobject]@{State=$before;ClientCount=$manager.ClientCount;Devices=$devices;AddressSource='Wi-Fi Direct neighbor cache; may be stale'}|ConvertTo-Json -Depth 6 -Compress
    exit 0
}
$changed=$false
$status=$null
if($Action -eq 'Configure'){
    $changes=@();$desiredValues=@{}
    if(-not $PSBoundParameters.ContainsKey('Passphrase') -and ([string]$config.Passphrase).Length -lt 8){throw 'No valid saved password exists. Set a new 8..63 character password first.'}
    if($PSBoundParameters.ContainsKey('Ssid')){
        $length=[Text.Encoding]::UTF8.GetByteCount($Ssid)
        if($length -lt 1 -or $length -gt 32 -or $Ssid.Contains([char]0)){throw 'SSID must contain 1..32 UTF-8 bytes without NUL.'}
        $changes+='SSID'
    }
    if($PSBoundParameters.ContainsKey('Passphrase')){
        if($Passphrase.Length -lt 8 -or $Passphrase.Length -gt 63 -or $Passphrase -match '[^\x20-\x7e]'){throw 'Use a compatible 8..63 character ASCII hotspot password.'}
        $changes+='Passphrase (value hidden)'
    }
    foreach($setting in @('Band','Authentication')){
        if(-not $PSBoundParameters.ContainsKey($setting)){continue}
        $property=if($setting -eq 'Band'){'Band'}else{'AuthenticationKind'}
        $valueName=if($setting -eq 'Band'){switch($Band){'Auto'{'Auto'} '2.4GHz'{'TwoPointFourGigahertz'} '5GHz'{'FiveGigahertz'} '6GHz'{'SixGigahertz'}}}else{$Authentication}
        $member=$configType.GetProperty($property)
        if(-not $member){throw "This Windows version cannot configure $setting."}
        $enumType=$member.PropertyType
        if(-not [Enum]::IsDefined($enumType,$valueName)){throw "This Windows version does not support $valueName."}
        $value=[Enum]::Parse($enumType,$valueName)
        $method=if($setting -eq 'Band'){'IsBandSupported'}else{'IsAuthenticationKindSupported'}
        $probe=$configType.GetMethod($method,[type[]]@($enumType))
        if(-not $probe -or -not $probe.Invoke($config,@($value))){throw "Requested $setting is not supported by the current adapter/driver."}
        $desiredValues[$property]=$value
        $changes+="$setting=$valueName"
    }
    if(-not $changes.Count){throw 'Specify SSID, password, band or authentication.'}
    if($PSCmdlet.ShouldProcess('Windows Mobile Hotspot',($changes -join ', '))){
        $root=Split-Path -Parent $PSScriptRoot
        if(Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'HotspotProxy\gateway-session.json')){throw 'Stop phone capture before configuring hotspot.'}
        foreach($receipt in @('full-session.json','rust-bench-session.json')){
            if(Test-Path -LiteralPath (Join-Path $root "logs\$receipt")){throw 'Stop the running forwarding test before configuring hotspot.'}
        }
        if($PSBoundParameters.ContainsKey('Ssid')){$config.Ssid=$Ssid}
        if($PSBoundParameters.ContainsKey('Passphrase')){$config.Passphrase=$Passphrase}
        foreach($property in $desiredValues.Keys){$config.$property=$desiredValues[$property]}
        $async=$manager.ConfigureAccessPointAsync($config)
        $bridge=[System.WindowsRuntimeSystemExtensions].GetMethods()|Where-Object{
            $_.Name -eq 'AsTask' -and -not $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.FullName -eq 'Windows.Foundation.IAsyncAction'
        }|Select-Object -First 1
        $task=$bridge.Invoke($null,@($async))
        if(-not $task.Wait(20000)){throw 'Hotspot configuration is still pending after 20 seconds; inspect status before retrying.'}
        $changed=$true;$status='Configured'
    }
}
if($Action -in @('On','Off')){
    $desired=if($Action -eq 'On'){'On'}else{'Off'}
    if($before -ne $desired -and $PSCmdlet.ShouldProcess('Windows Mobile Hotspot',"Set state to $desired")){
        $repoRoot=Split-Path -Parent $PSScriptRoot
        if(Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'HotspotProxy\gateway-session.json')){throw 'Stop phone capture before changing hotspot state.'}
        foreach($receipt in @('full-session.json','rust-bench-session.json')){
            if(Test-Path -LiteralPath (Join-Path $repoRoot "logs\$receipt")){throw 'Stop the running forwarding test before changing hotspot state.'}
        }
        $method=if($Action -eq 'On'){'StartTetheringAsync'}else{'StopTetheringAsync'}
        $async=$manager.$method()
        $bridge=[System.WindowsRuntimeSystemExtensions].GetMethods()|Where-Object{
            $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and
            $_.GetParameters()[0].ParameterType.IsGenericType -and
            $_.GetParameters()[0].ParameterType.GetGenericTypeDefinition().FullName -eq 'Windows.Foundation.IAsyncOperation`1'
        }|Select-Object -First 1
        if(-not $bridge){throw 'Cannot adapt the WinRT operation to a task.'}
        $resultType=[type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime',$true)
        $task=$bridge.MakeGenericMethod($resultType).Invoke($null,@($async))
        if(-not $task.Wait(20000)){throw 'Hotspot operation has not completed within 20 seconds; check current state before retrying.'}
        $status=$task.Result.Status.ToString()
        if($status -ne 'Success'){throw "Hotspot operation returned $status"}
        $changed=$true
    }
}
$deviceSnapshot=@()
if($IncludeDevices){
    try{$deviceSnapshot=@($manager.GetTetheringClients()|ForEach-Object{[pscustomobject]@{MacAddress=[string]$_.MacAddress;HostNames=@($_.HostNames|ForEach-Object{$_.CanonicalName})}})}catch{}
}
$currentConfig=$manager.GetCurrentAccessPointConfiguration()
$after=$manager.TetheringOperationalState.ToString()
$gateway=$null
$traffic=$null
if($after -eq 'On' -and $IncludeTraffic){
    try{
        $nic=Get-HotspotNetwork
        if($nic){
            $gateway=$nic.IPAddress
            $stats=Get-NetAdapterStatistics -Name $nic.InterfaceAlias -IncludeHidden|Where-Object{$_.Name -eq $nic.InterfaceAlias}|Select-Object -First 1
            if($stats){$traffic=[pscustomobject]@{InterfaceIndex=$nic.InterfaceIndex;InterfaceGuid=$nic.InterfaceGuid;ReceivedBytes=[long]$stats.ReceivedBytes;SentBytes=[long]$stats.SentBytes;SampledAt=[DateTimeOffset]::Now.ToString('o');Scope='Hotspot adapter total, including local traffic'}}
        }
    }catch{} # Missing/ambiguous counters are reported as unavailable, never as zero.
}
[pscustomobject]@{
    Action=$Action;Before=$before;After=$after;Changed=$changed;OperationStatus=$status
    Ssid=$currentConfig.Ssid;Band=Get-OptionalHotspotSetting $currentConfig 'Band'
    Authentication=Get-OptionalHotspotSetting $currentConfig 'AuthenticationKind'
    PasswordChanged=($changed -and $PSBoundParameters.ContainsKey('Passphrase'))
    ClientCount=$manager.ClientCount;Devices=$deviceSnapshot;Traffic=$traffic;Gateway=$gateway
    ObservedAt=[DateTimeOffset]::Now.ToString('o');ProxySettingsChanged=$false
}|ConvertTo-Json -Depth 6 -Compress
