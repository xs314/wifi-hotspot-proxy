#Requires -Version 5.1
[CmdletBinding()]
param([string]$ClientIp,[switch]$AllClients,[string]$Gateway,[ValidateRange(0,3600)][int]$Seconds=0,[switch]$FakeOnly,[switch]$FullCapture,[switch]$RequestElevation,[string]$RequestingSid,[int]$DesktopPid)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'HotspotNetwork.ps1')
. (Join-Path $PSScriptRoot 'RuntimeFiles.ps1')
if($FullCapture -and $FakeOnly){throw 'Choose compatible or full capture, not both.'}
if(-not $FullCapture){$FakeOnly=$true}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if($RequestingSid -and $RequestingSid -ne $identity.User.Value){exit 42}
if($AllClients){$ClientIp=$null}elseif(-not $ClientIp){throw 'Choose AllClients or a client IP.'}
if($Gateway){$Gateway=([Net.IPAddress]::Parse($Gateway)).ToString()}
if($ClientIp){$ClientIp=([Net.IPAddress]::Parse($ClientIp)).ToString()}
$admin=([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $admin){
    if(-not $RequestElevation){throw 'Administrator rights are required for transparent capture.'}
    $arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -RequestingSid '+$identity.User.Value+' -Seconds '+$Seconds
    if($Gateway){$arguments+=' -Gateway '+$Gateway}
    if($DesktopPid){$arguments+=' -DesktopPid '+$DesktopPid}
    if($ClientIp){$arguments+=' -ClientIp '+$ClientIp}
    if($FakeOnly){$arguments+=' -FakeOnly'}
    if($FullCapture){$arguments+=' -FullCapture'}
    if($AllClients){$arguments+=' -AllClients'}
    try{
        $elevated=Start-Process -FilePath "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -WindowStyle Hidden -ArgumentList $arguments -PassThru
        $null=$elevated.Handle
        $elevated.WaitForExit()
    }catch{
        Write-Error 'Administrator confirmation was cancelled or the gateway launcher could not start.'
        exit 1
    }
    if($elevated.ExitCode -eq 42){throw 'Phone capture requires elevation with the same Windows account. No capture was started.'}
    exit $elevated.ExitCode
}
$desktop=$null
if($DesktopPid){
    $desktop=[Diagnostics.Process]::GetProcessById($DesktopPid)
    $null=$desktop.Handle
    if($desktop.HasExited -or $desktop.ProcessName -ne 'powershell'){throw 'Desktop owner is unavailable.'}
}
$profile=Join-Path $env:LOCALAPPDATA 'HotspotProxy';New-Item -ItemType Directory -Path $profile -Force|Out-Null
$receipt=Join-Path $profile 'gateway-session.json'
if(Test-Path -LiteralPath $receipt){throw 'A gateway session receipt exists. Stop or inspect it first.'}
$exe=Join-Path $PSScriptRoot 'hotspot-forwarder.exe';if(-not(Test-Path -LiteralPath $exe)){$exe=Join-Path $PSScriptRoot 'target\release\hotspot-forwarder.exe'}
$dll=Join-Path $PSScriptRoot 'WinDivert.dll';if(-not(Test-Path -LiteralPath $dll)){$dll=Join-Path (Split-Path $PSScriptRoot) 'vendor\WinDivert-2.2.2-A\x64\WinDivert.dll'}
if((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -ne 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'){throw 'WinDivert DLL hash mismatch.'}
if((Get-FileHash -LiteralPath (Join-Path (Split-Path $dll) 'WinDivert64.sys') -Algorithm SHA256).Hash -ne '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'){throw 'WinDivert driver hash mismatch.'}
$hotspot=& (Join-Path $PSScriptRoot 'Set-MobileHotspot.ps1') -Action Status|ConvertFrom-Json
if($hotspot.After -ne 'On'){throw 'Windows Mobile Hotspot is not on.'}
$nic=Get-HotspotNetwork
if(-not $nic -or ($Gateway -and $nic.IPAddress -ne $Gateway)){throw 'Cannot confirm a unique, unchanged private /24 hotspot network.'}
$Gateway=$nic.IPAddress
if(-not $AllClients -and -not (Test-HotspotClient $ClientIp $Gateway)){throw 'Client must be in the hotspot subnet.'}
$settings=& $exe config show|ConvertFrom-Json;if($LASTEXITCODE -ne 0 -or $settings.settings.proxy_mode -notin @('direct','socks5','http')){throw 'Select DIRECT, SOCKS5 or HTTP before starting the gateway.'}
$id=[guid]::NewGuid().ToString('N');$stop=Join-Path $profile "gateway-stop-$id.flag";$status=Join-Path $profile 'gateway-status.json'
$stderr=Join-Path $profile "gateway-$id.err.log";$stdout=Join-Path $profile "gateway-$id.log";$rule='HotspotDirect-'+$id
$state=[pscustomobject]@{SessionId=$id;HostPid=$PID;ClientIp=$ClientIp;AllClients=[bool]$AllClients;Gateway=$Gateway;StopFile=$stop;StatusFile=$status;ErrorLog=$stderr;LogFile=$stdout;Rule=$rule;Started=(Get-Date -Format o);FakeOnly=[bool]$FakeOnly}
$stream=[IO.File]::Open($receipt,'CreateNew','Write','None');try{$writer=New-Object IO.StreamWriter($stream);$writer.Write(($state|ConvertTo-Json));$writer.Dispose()}finally{$stream.Dispose()}
$worker=$null;$ruleCreated=$false
try{
    $remote=if($AllClients){($Gateway.Split('.')[0..2]-join '.')+'.0/24'}else{$ClientIp}
    New-NetFirewallRule -Name $rule -DisplayName $rule -Direction Inbound -Action Allow -Protocol TCP -LocalAddress $Gateway -LocalPort $settings.settings.relay_port -RemoteAddress $remote -InterfaceAlias $nic.InterfaceAlias -Program $exe -Profile Any -EdgeTraversalPolicy Block|Out-Null
    $ruleCreated=$true
    $arguments='gateway --owner-pid '+$PID+' --gateway '+$Gateway+' --if-index '+$nic.InterfaceIndex+' --seconds '+$Seconds+' --dll "'+$dll+'" --stop-file "'+$stop+'" --status-file "'+$status+'"'
    if($FakeOnly){$arguments+=' --fake-only'}
    if($FullCapture){$arguments+=' --full-capture'}
    if($AllClients){$arguments+=' --all-clients'}else{$arguments+=' --client '+$ClientIp}
    $worker=Start-LoggedProcess $exe $arguments $stdout $stderr
    $null=$worker.Handle
    while(-not $worker.WaitForExit(500)){
        if($desktop -and $desktop.HasExited){
            [IO.File]::WriteAllText($stop,'stop')
            if(-not $worker.WaitForExit(10000)){throw 'Desktop exited and capture shutdown timed out.'}
            break
        }
    }
    $worker.WaitForExit()
    if($worker.ExitCode -ne 0){
        $detail=Get-Content -LiteralPath $stderr -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        if($detail -match 'WinDivertOpen failed \((driver blocked|WinDivert64\.sys missing)'){
            throw ("WinDivert64.sys 驱动加载被系统或安全软件拦截/隔离（如火绒「漏洞驱动拦截」）。请在安全软件中添加 SHA1 例外 4C9B9C74529399ABACC2284DE1DEAD5F2332EE9B，或改用手机手动填写本机代理端口。日志：$stderr")
        }
        throw ('Gateway exited with code '+$worker.ExitCode+'. See '+$stderr)
    }
}catch{
    [pscustomobject]@{running=$false;error=$_.Exception.Message}|ConvertTo-Json|Set-Content -LiteralPath $status -Encoding UTF8
    throw
}finally{
    try{
        if($worker -and -not $worker.HasExited){
            [IO.File]::WriteAllText($stop,'stop')
            if(-not $worker.WaitForExit(10000)){$worker.Kill();$worker.WaitForExit()}
        }
    }finally{
        if($ruleCreated){
            try{Remove-GatewaySessionRule $id}catch{
                $failure="Firewall cleanup failed for $rule. Session receipt retained."
                [pscustomobject]@{running=$false;error=$failure}|ConvertTo-Json|Set-Content -LiteralPath $status -Encoding UTF8
                throw $failure
            }
        }
    }
    if(Test-Path -LiteralPath $stop){Remove-Item -LiteralPath $stop}
    if(Test-Path -LiteralPath $receipt){
        $current=Get-Content -LiteralPath $receipt -Raw -Encoding UTF8|ConvertFrom-Json
        if($current.SessionId -eq $id){Remove-Item -LiteralPath $receipt}
    }
}
