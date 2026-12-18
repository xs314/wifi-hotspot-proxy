# Local device annotations only; no network policy is implied by a label.
function Get-DeviceKey([string]$Mac){
    $key=$Mac.Replace(':','').Replace('-','').ToLowerInvariant()
    if($key -notmatch '^[0-9a-f]{12}$'){throw 'Invalid device MAC address.'};return $key
}
function Read-DeviceAliasFile([string]$Path){
    if((Get-Item -LiteralPath $Path).Length -gt 65536){throw 'Device annotation file exceeds limit.'}
    $data=Get-Content -LiteralPath $Path -Raw -Encoding UTF8|ConvertFrom-Json
    if($data.Version -ne 1 -or $null -eq $data.Aliases){throw 'Unknown device annotation format.'}
    $aliases=@{}
    foreach($property in $data.Aliases.PSObject.Properties){
        $key=Get-DeviceKey $property.Name;$value=[string]$property.Value
        if($value.Length -gt 64 -or $value -match '[\x00-\x1f]') {throw 'Invalid device annotation.'}
        $aliases[$key]=$value
    }
    if($aliases.Count -gt 512){throw 'Too many device annotations.'};return $aliases
}
function Read-DeviceAliases([string]$Path){
    if(-not(Test-Path -LiteralPath $Path)){return @{}}
    try{return Read-DeviceAliasFile $Path}catch{if(Test-Path -LiteralPath ($Path+'.bak')){return Read-DeviceAliasFile ($Path+'.bak')};throw}
}
function Save-DeviceAliases([string]$Path,[hashtable]$Aliases){
    if($Aliases.Count -gt 512){throw 'Too many device annotations.'}
    foreach($key in $Aliases.Keys){$null=Get-DeviceKey $key;if(([string]$Aliases[$key]).Length -gt 64 -or [string]$Aliases[$key] -match '[\x00-\x1f]'){throw 'Invalid device annotation.'}}
    $json=[pscustomobject]@{Version=1;Aliases=$Aliases}|ConvertTo-Json -Depth 4
    if([Text.Encoding]::UTF8.GetByteCount($json) -gt 65536){throw 'Device annotations exceed file limit.'}
    [IO.Directory]::CreateDirectory((Split-Path -Parent $Path))|Out-Null
    if(Test-Path -LiteralPath $Path){try{$null=Read-DeviceAliasFile $Path;[IO.File]::Copy($Path,($Path+'.bak'),$true)}catch{}}
    [IO.File]::WriteAllText($Path,$json,(New-Object Text.UTF8Encoding($true)))
}
function Get-DeviceRows([object[]]$Devices,[hashtable]$Aliases,[hashtable]$Seen){
    $online=@{}
    foreach($device in $Devices){
        if(-not $device -or [string]::IsNullOrWhiteSpace([string]$device.MacAddress)){continue};$key=Get-DeviceKey ([string]$device.MacAddress);$online[$key]=$true
        if(-not $Seen.ContainsKey($key)){$Seen[$key]=Get-Date}
        $ips=@();$hosts=@()
        foreach($name in @($device.HostNames)){
            [Net.IPAddress]$ip=$null
            if([Net.IPAddress]::TryParse([string]$name,[ref]$ip)){$ips+=$ip.ToString()}else{$hosts+=[string]$name}
        }
        [pscustomobject]@{Key=$key;Mac=[string]$device.MacAddress;Alias=[string]$Aliases[$key];Ips=($ips -join ', ');Host=($hosts -join ', ');ObservedSince=$Seen[$key].ToString('HH:mm:ss')}
    }
    foreach($key in @($Seen.Keys)){if(-not $online.ContainsKey($key)){$Seen.Remove($key)}}
}
