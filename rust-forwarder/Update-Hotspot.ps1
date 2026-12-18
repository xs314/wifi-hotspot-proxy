#Requires -Version 5.1
param([int]$DesktopPid)
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object Text.UTF8Encoding($false)
. (Join-Path $PSScriptRoot 'WifiChange.ps1')
$reader=New-Object IO.StreamReader([Console]::OpenStandardInput(),[Text.Encoding]::UTF8)
$inputJson=$reader.ReadToEnd()
$null=$inputJson|ConvertFrom-Json
$profile=Join-Path $env:LOCALAPPDATA 'HotspotProxy'
$receipt=Join-Path $profile 'gateway-session.json'
function Invoke-HotspotStep([string]$Action,[bool]$Preview=$false){
    $info=New-Object Diagnostics.ProcessStartInfo;$info.FileName="$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe";$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $PSScriptRoot 'Set-MobileHotspot.ps1')+'" -Action '+$Action
    if($Action -eq 'Configure'){$info.Arguments+=' -ConfigureFromStdin'}
    if($Preview){$info.Arguments+=' -WhatIf'}
    $info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $p=New-Object Diagnostics.Process;$p.StartInfo=$info;[void]$p.Start()
    $output=$p.StandardOutput.ReadToEndAsync();$errors=$p.StandardError.ReadToEndAsync()
    if($Action -eq 'Configure'){$bytes=[Text.Encoding]::UTF8.GetBytes($inputJson);$p.StandardInput.BaseStream.Write($bytes,0,$bytes.Length)};$p.StandardInput.Close()
    try{
        if(-not $p.WaitForExit(30000)){$p.Kill();throw ('Hotspot '+$Action+' timed out; check Windows state before retrying.')}
        if($p.ExitCode -ne 0){throw ('Hotspot '+$Action+' failed. Check name/password/band and Windows permissions.')}
        if(-not $Preview){$output.Result|ConvertFrom-Json}
    }finally{$p.Dispose()}
}
$result=Invoke-WifiChange -Validate {Invoke-HotspotStep 'Configure' $true} -ReadState {
    $state=Invoke-HotspotStep 'Status'
    if($state.After -notin @('On','Off')){throw 'Hotspot is changing state. Try again after it settles.'}
    [pscustomobject]@{HotspotOn=($state.After -eq 'On');Capture=$(if(Test-Path -LiteralPath $receipt){Get-Content -LiteralPath $receipt -Raw -Encoding UTF8|ConvertFrom-Json}else{$null})}
} -PauseCapture {param($capture)
    $path=[IO.Path]::GetFullPath($capture.StopFile)
    if(-not $path.StartsWith(($profile+'\gateway-stop-'),[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid capture receipt.'}
    [IO.File]::WriteAllText($path,'stop');$deadline=(Get-Date).AddSeconds(20)
    while(Test-Path -LiteralPath $receipt){if((Get-Date) -gt $deadline){throw 'Capture cleanup is still pending; hotspot was not switched off.'};Start-Sleep -Milliseconds 150}
} -TurnOff {
    $state=Invoke-HotspotStep 'Off';if($state.After -ne 'Off'){throw 'Hotspot has not reached Off state.'}
    Start-Sleep -Seconds 10
} -Configure {Invoke-HotspotStep 'Configure'} -TurnOn {
    $state=Invoke-HotspotStep 'On';if($state.After -ne 'On'){throw 'Hotspot did not return to On state.'}
} -ResumeCapture {param($capture)
    $arguments='-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $PSScriptRoot 'Start-Gateway.ps1')+'" -Gateway '+([Net.IPAddress]::Parse($capture.Gateway)).ToString()+' -RequestElevation'
    if($capture.AllClients){$arguments+=' -AllClients'}else{$arguments+=' -ClientIp '+([Net.IPAddress]::Parse($capture.ClientIp)).ToString()}
    if($DesktopPid){$arguments+=' -DesktopPid '+$DesktopPid}
    $p=Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $arguments -WindowStyle Hidden -PassThru;$null=$p.Handle
    $deadline=(Get-Date).AddSeconds(60)
    while((Get-Date) -lt $deadline){
        $stateFile=Join-Path $profile 'gateway-status.json'
        if((Test-Path -LiteralPath $receipt) -and (Test-Path -LiteralPath $stateFile)){
            try{$running=Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8|ConvertFrom-Json;if($running.running -and ((Get-Date)-(Get-Item -LiteralPath $stateFile).LastWriteTime).TotalSeconds -lt 4){return}}catch{}
        }
        if($p.HasExited){throw 'Capture restart failed; hotspot configuration was saved.'}
        Start-Sleep -Milliseconds 200
    }
    throw 'Capture restart has not been confirmed. Hotspot settings were saved; inspect the administrator prompt.'
}
$result|ConvertTo-Json -Compress
