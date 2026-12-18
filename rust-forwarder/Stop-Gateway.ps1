#Requires -Version 5.1
$ErrorActionPreference='Stop'
$profile=Join-Path $env:LOCALAPPDATA 'HotspotProxy';$receipt=Join-Path $profile 'gateway-session.json'
if(-not(Test-Path -LiteralPath $receipt)){Write-Output 'No gateway session.';exit 0}
$state=Get-Content -LiteralPath $receipt -Raw -Encoding UTF8|ConvertFrom-Json
$stop=[IO.Path]::GetFullPath($state.StopFile)
if(-not $stop.StartsWith(($profile+'\gateway-stop-'),[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid session stop path.'}
[IO.File]::WriteAllText($stop,'stop')
Write-Output 'Gateway stop requested; the owning administrator launcher will clean its rule.'
