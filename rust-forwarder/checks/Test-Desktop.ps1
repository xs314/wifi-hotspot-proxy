param([string]$CorePath,[string]$ReportPath)
$ErrorActionPreference='Stop'
$source=Split-Path -Parent $PSScriptRoot
if(-not $CorePath){$CorePath=Join-Path $source 'target\release\hotspot-forwarder.exe'}
if(-not(Test-Path -LiteralPath $CorePath)){throw 'Build Release first, or specify CorePath.'}
$root=Split-Path -Parent $source
if(-not $ReportPath){$ReportPath=Join-Path $root 'logs\desktop-regression.json'}
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ReportPath)))|Out-Null
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('hotspot-ui-fixture-'+[guid]::NewGuid().ToString('N'));[IO.Directory]::CreateDirectory($scratch)|Out-Null
$mock=Join-Path $scratch 'Mock-Hotspot.ps1';Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Mock-Hotspot.ps1') -Destination $mock
$originalProfile=$env:LOCALAPPDATA
try{
 $env:LOCALAPPDATA=Join-Path $scratch ('test '+[char]0x7528+[char]0x6237+' [1]')
 $listener=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
 $listener.Start()
 try{$port=$listener.LocalEndpoint.Port}finally{$listener.Stop()}
 $null=& $CorePath config set --listen "127.0.0.1:$port"
 if($LASTEXITCODE -ne 0){throw 'Cannot configure the test profile.'}
 & powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File (Join-Path $source 'Start-Desktop.ps1') -UiTest -TestProvider $mock -SmokeReport $ReportPath -CorePath $CorePath
 if($LASTEXITCODE -ne 0){throw 'Desktop regression failed.'}
 $result=Get-Content -LiteralPath $ReportPath -Raw -Encoding UTF8|ConvertFrom-Json
 [pscustomobject]@{Assertions=$result.Results.Count;RealHotspotChanged=$false;Report=$ReportPath}|ConvertTo-Json
}finally{
 $env:LOCALAPPDATA=$originalProfile
 $tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
 if([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($scratch)) -eq $tempRoot.TrimEnd('\') -and
    [IO.Path]::GetFileName($scratch) -match '^hotspot-ui-fixture-[0-9a-f]{32}$'){
     Remove-Item -LiteralPath $scratch -Recurse -Force
 }
}
