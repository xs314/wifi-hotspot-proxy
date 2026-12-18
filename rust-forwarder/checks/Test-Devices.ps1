$ErrorActionPreference='Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'DeviceStore.ps1')
$root=Join-Path ([IO.Path]::GetTempPath()) ('hotspot-device-test-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($root)|Out-Null
$path=Join-Path $root 'devices.json'
try{
 $aliases=@{};$key=Get-DeviceKey '02:ab:cd:00:00:01';$aliases[$key]='Test phone';Save-DeviceAliases $path $aliases
 if((Read-DeviceAliases $path)[$key] -ne 'Test phone'){throw 'Alias persistence failed'}
 $aliases[$key]='Updated';Save-DeviceAliases $path $aliases;[IO.File]::WriteAllText($path,'corrupt')
 if((Read-DeviceAliases $path)[$key] -ne 'Test phone'){throw 'Backup recovery failed'}
 $seen=@{};$rows=@(Get-DeviceRows @([pscustomobject]@{MacAddress='02:ab:cd:00:00:01';HostNames=@('my-phone','192.168.137.47')}) $aliases $seen)
 if($rows.Count -ne 1 -or $rows[0].Ips -ne '192.168.137.47' -or $rows[0].Host -ne 'my-phone' -or $rows[0].Alias -ne 'Updated'){throw 'Device columns were mixed'}
 $first=$seen[$key];$null=Get-DeviceRows @([pscustomobject]@{MacAddress='02:ab:cd:00:00:01';HostNames=@()}) $aliases $seen
 if($seen[$key] -ne $first){throw 'Observation time resets on refresh'}
 $null=Get-DeviceRows @() $aliases $seen;if($seen.Count){throw 'Disconnected device state was retained'}
 if(@(Get-DeviceRows @([pscustomobject]@{}) $aliases $seen).Count){throw 'An empty device record was shown as a device'}
 $rejected=$false;try{$null=Get-DeviceKey 'not a MAC'}catch{$rejected=$true};if(-not $rejected){throw 'Invalid MAC accepted'}
 $tooLong=@{};$tooLong[$key]='x'*65;$rejected=$false;try{Save-DeviceAliases $path $tooLong}catch{$rejected=$true};if(-not $rejected){throw 'Oversize label accepted'}
 [pscustomobject]@{Persistence=$true;BackupRecovery=$true;SeparateIpAndHost=$true;StableObservation=$true;DisconnectCleanup=$true;InvalidMacRejected=$true;LabelLimit=$true}|ConvertTo-Json
}finally{foreach($file in @($path,($path+'.bak'))){if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}};[IO.Directory]::Delete($root)}
