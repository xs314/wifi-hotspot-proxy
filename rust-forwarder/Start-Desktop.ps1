#Requires -Version 5.1
[CmdletBinding()]
param([switch]$SmokeTest,[string]$SmokeReport,[switch]$UiTest,[string]$TestProvider,[switch]$ProbeSmoke,[string]$CorePath)
$ErrorActionPreference='Stop'
if($PSVersionTable.PSEdition -ne 'Desktop'){
    $launch=@('-NoProfile','-STA','-ExecutionPolicy','Bypass','-File',$PSCommandPath)
    if($SmokeTest){$launch+='-SmokeTest'};if($UiTest){$launch+='-UiTest'}
    if($ProbeSmoke){$launch+='-ProbeSmoke'}
    if($SmokeReport){$launch+=@('-SmokeReport',$SmokeReport)};if($TestProvider){$launch+=@('-TestProvider',$TestProvider)}
    if($CorePath){$launch+=@('-CorePath',$CorePath)}
    & "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" @launch;exit $LASTEXITCODE
}
if($TestProvider -and -not $UiTest){throw 'TestProvider requires UiTest.'}
if($ProbeSmoke -and -not $SmokeTest){throw 'ProbeSmoke requires SmokeTest.'}
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
. (Join-Path $PSScriptRoot 'Traffic.ps1')
. (Join-Path $PSScriptRoot 'DeviceStore.ps1')
. (Join-Path $PSScriptRoot 'RuntimeFiles.ps1')
. (Join-Path $PSScriptRoot 'GatewayState.ps1')
. (Join-Path $PSScriptRoot 'HotspotNetwork.ps1')
[Windows.Forms.Application]::EnableVisualStyles()
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Windows.Forms;
public class SmoothPanel:Panel { public SmoothPanel(){DoubleBuffered=true;ResizeRedraw=true;} }
public class SmoothGrid:DataGridView { public SmoothGrid(){DoubleBuffered=true;} }
public static class HotspotTaskbarIdentity {
    const string AppId="Xs314.HotspotProxy.Desktop";
    [StructLayout(LayoutKind.Sequential)] struct PropertyKey { public Guid fmtid; public uint pid; }
    [StructLayout(LayoutKind.Explicit,Size=24)] struct PropVariant { [FieldOffset(0)] public ushort vt; [FieldOffset(8)] public IntPtr ptr; }
    [ComImport,Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        [PreserveSig] int GetCount(out uint count);
        [PreserveSig] int GetAt(uint index,out PropertyKey key);
        [PreserveSig] int GetValue(ref PropertyKey key,out PropVariant value);
        [PreserveSig] int SetValue(ref PropertyKey key,ref PropVariant value);
        [PreserveSig] int Commit();
    }
    [DllImport("shell32.dll",CharSet=CharSet.Unicode)]
    static extern int SetCurrentProcessExplicitAppUserModelID(string appId);
    [DllImport("shell32.dll",PreserveSig=false)]
    static extern void SHGetPropertyStoreForWindow(IntPtr hwnd,ref Guid iid,[MarshalAs(UnmanagedType.Interface)] out IPropertyStore store);
    public static int EnableProcessIdentity(){return SetCurrentProcessExplicitAppUserModelID(AppId);}
    public static int ApplyWindow(IntPtr hwnd,string iconPath){
        Guid iid=new Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99");IPropertyStore store;
        SHGetPropertyStoreForWindow(hwnd,ref iid,out store);
        try{
            int hr=SetString(store,5,AppId);if(hr!=0)return hr;
            hr=SetString(store,4,"Hotspot Proxy");if(hr!=0)return hr;
            if(!String.IsNullOrEmpty(iconPath)){hr=SetString(store,3,iconPath);if(hr!=0)return hr;}
            return store.Commit();
        }finally{Marshal.ReleaseComObject(store);}
    }
    static int SetString(IPropertyStore store,uint pid,string value){
        PropertyKey key=new PropertyKey{fmtid=new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"),pid=pid};
        IntPtr text=Marshal.StringToHGlobalUni(value);
        try{PropVariant pv=new PropVariant{vt=31,ptr=text};return store.SetValue(ref key,ref pv);}finally{Marshal.FreeHGlobal(text);}
    }
}
'@ -ReferencedAssemblies System.Windows.Forms,System.Drawing
try{[void][HotspotTaskbarIdentity]::EnableProcessIdentity()}catch{}
$appDirectory=Join-Path $env:LOCALAPPDATA 'HotspotProxy'
New-Item -ItemType Directory -Path $appDirectory -Force|Out-Null
Remove-HistoricalRuntimeFiles -Directory $appDirectory
$script:nextLogCleanup=(Get-Date).AddMinutes(10)
$exe=Join-Path $PSScriptRoot 'hotspot-forwarder.exe'
if(-not(Test-Path -LiteralPath $exe)){$exe=Join-Path $PSScriptRoot 'target\release\hotspot-forwarder.exe'}
if($CorePath){$exe=[IO.Path]::GetFullPath($CorePath)}
$provider=if($TestProvider){$TestProvider}else{Join-Path $PSScriptRoot 'Set-MobileHotspot.ps1'}
$mutexName='Local\HotspotProxy-Desktop'
# A test with its own temporary profile and port can run alongside the user's desktop.
if(($UiTest -or $SmokeTest) -and [IO.Path]::GetFullPath($appDirectory).StartsWith([IO.Path]::GetTempPath(),[StringComparison]::OrdinalIgnoreCase)){
    $mutexName+='-Test'
}
$mutex=New-Object Threading.Mutex($false,$mutexName)
try{$ownsMutex=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$ownsMutex=$true}
if(-not $ownsMutex){
    if($UiTest -or $SmokeTest){throw 'Another Hotspot Proxy desktop instance is already running.'}
    [Windows.Forms.MessageBox]::Show('程序已运行，请从系统托盘打开。','Hotspot Proxy');exit
}
$session=[guid]::NewGuid().ToString('N')
$stopFile=Join-Path $appDirectory "stop-$session.flag";$statusFile=Join-Path $appDirectory "status-$session.json"
$script:worker=$null;$script:phase='stopped';$script:restart=$false;$script:quitting=$false
$script:hotspot=$null;$script:job=$null;$script:nextPoll=[DateTime]::MinValue;$script:lastRefresh=$null
$script:pendingTarget=$null;$script:pendingSince=$null;$script:loading=$true;$script:dirty=$false
$script:cooldownUntil=[DateTime]::MinValue;$script:deviceSignature='';$script:cooldownChecked=$false
$script:quitSince=$null;$script:testStep=0;$script:testStarted=Get-Date;$script:testResults=@();$script:lastError=''
$script:queuedAction=$null;$script:renderKey='';$script:lastTelemetry=[DateTime]::MinValue
$script:trafficSample=$null
$script:trafficObservations=0
$script:gatewayPending=$null;$script:gatewayPendingSince=$null;$script:gatewayStartingProcess=$null;$script:gatewayLive=$false
$script:gatewayLaunchLog=$null;$script:gatewayUiFailure=''
$script:editingWifi=$false
$script:dnsProbeJob=$null;$script:lastDiagnosticStamp=$null
$script:lastDnsProbe=$null;$script:probeSmokeStarted=$false
$script:deviceAliases=@{};$script:deviceSeen=@{};$deviceAliasPath=Join-Path $appDirectory 'device-aliases.json'
try{$script:deviceAliases=Read-DeviceAliases $deviceAliasPath}catch{}
$script:hotspotAfterCaptureStop=$null
$desktopPreferences=Join-Path $appDirectory 'desktop.json';$script:uplinkId=''
if(Test-Path -LiteralPath $desktopPreferences){try{$script:uplinkId=[string](Get-Content -LiteralPath $desktopPreferences -Raw|ConvertFrom-Json).uplinkId}catch{}}
$colors=@{Ink=[Drawing.ColorTranslator]::FromHtml('#18263C');Muted=[Drawing.ColorTranslator]::FromHtml('#63758B');Blue=[Drawing.ColorTranslator]::FromHtml('#2563EB');Green=[Drawing.ColorTranslator]::FromHtml('#16805D');Red=[Drawing.ColorTranslator]::FromHtml('#B42318');Bg=[Drawing.ColorTranslator]::FromHtml('#F2F5FA')}
function Invoke-Core([string[]]$Arguments){$result=& $exe @Arguments;if($LASTEXITCODE -ne 0){throw '设置无效，保存失败；原配置已保留。'};$result|ConvertFrom-Json}
function Log-Event([string]$Message,[bool]$Failure=$false){
    $script:lastError=if($Failure){$Message}else{''}
    $notice.Text=if($Failure -and $Message.Length -gt 100){'操作失败，请重试；详细信息见事件日志。'}else{$Message};$notice.ForeColor=if($Failure){$colors.Red}else{$colors.Muted}
    $eventLog.AppendText(('['+(Get-Date -Format 'HH:mm:ss')+'] '+$Message+"`r`n"))
    if($eventLog.TextLength -gt 60000){$eventLog.Text=$eventLog.Text.Substring($eventLog.TextLength-45000);$eventLog.SelectionStart=$eventLog.TextLength;$eventLog.ScrollToCaret()}
}
function New-Label($Parent,[string]$Text,[int]$X,[int]$Y,[int]$Width=760,[int]$Height=28){
    $c=New-Object Windows.Forms.Label;$c.Text=$Text;$c.SetBounds($X,$Y,$Width,$Height);$c.Tag=$Width;$c.ForeColor=$colors.Ink;$Parent.Controls.Add($c);return $c
}
function New-Button($Parent,[string]$Text,[int]$X,[int]$Y,[int]$Width,[scriptblock]$Click){
    $c=New-Object Windows.Forms.Button;$c.Text=$Text;$c.SetBounds($X,$Y,$Width,36);$c.FlatStyle='Flat';$c.FlatAppearance.BorderColor=[Drawing.Color]::FromArgb(210,219,230);$c.BackColor=[Drawing.Color]::White;$c.Add_Click($Click);$Parent.Controls.Add($c);return $c
}
function Start-LocalService {
    if($script:worker -and -not $script:worker.HasExited){return}
    $settings=(Invoke-Core -Arguments @('config','show')).settings
    if($settings.proxy_mode -eq 'none'){Log-Event '当前选择普通热点模式，本机代理不启动。';return}
    if(Test-Path -LiteralPath $stopFile){Remove-Item -LiteralPath $stopFile}
    if(Test-Path -LiteralPath $statusFile){Remove-Item -LiteralPath $statusFile}
    $script:phaseSince=Get-Date;$script:lastTelemetry=[DateTime]::MinValue
    $stderr=Join-Path $appDirectory "service-$session.err.log"
    $stdout=Join-Path $appDirectory "service-$session.log"
    $script:worker=Start-LoggedProcess $exe ('serve --owner-pid '+$PID+' --stop-file "'+$stopFile+'" --status-file "'+$statusFile+'"') $stdout $stderr
    $null=$script:worker.Handle
    $script:phase='starting'
    Log-Event '正在启动本机代理…'
}
function Stop-LocalService([bool]$Restart=$false){
    $script:restart=$Restart
    if($script:worker -and -not $script:worker.HasExited){
        [IO.File]::WriteAllText($stopFile,'stop');$script:phase='stopping';$script:phaseSince=Get-Date;Log-Event '正在停止，等待现有任务退出…'
    }else{$script:phase='stopped';if($Restart){$script:restart=$false;Start-LocalService}}
}
function Start-HotspotJob([string]$Action='Status'){
    if($script:job){return}
    $id=[guid]::NewGuid().ToString('N');$out=Join-Path $appDirectory "query-$id.json";$err=Join-Path $appDirectory "query-$id.err"
    $arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$provider+'" -Action '+$Action+' -IncludeDevices -IncludeTraffic'
    if($Action -eq 'On' -and $script:uplinkId){$arguments+=' -UplinkAdapterId '+([guid]$script:uplinkId).ToString()}
    $process=Start-LoggedProcess "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" $arguments $out $err
    $null=$process.Handle
    $script:job=[pscustomobject]@{Process=$process;Action=$Action;Out=$out;Err=$err;Started=(Get-Date)}
}
function Toggle-Hotspot {
    if($script:gatewayPending -and -not $UiTest){Log-Event '接管正在切换，请等待完成后再操作热点。';return}
    if(-not $script:hotspot -or $script:pendingTarget -or (Get-Date) -lt $script:cooldownUntil){return}
    $action=if($script:hotspot.After -eq 'On'){'Off'}else{'On'}
    $script:pendingTarget=$action;$script:pendingSince=Get-Date
    if($script:gatewayLive -and -not $UiTest){$script:hotspotAfterCaptureStop=$action;Stop-PhoneGateway;Render-Hotspot;return}
    Log-Event $(if($action -eq 'On'){'正在开启热点…'}else{'正在关闭热点…'})
    if($script:job){$script:queuedAction=$action}else{Start-HotspotJob $action};Render-Hotspot
}
function Render-Hotspot {
    $seconds=if((Get-Date) -lt $script:cooldownUntil){[Math]::Ceiling(($script:cooldownUntil-(Get-Date)).TotalSeconds)}else{0}
    $renderKey=([string]$script:lastRefresh)+'|'+([string]$script:pendingTarget)+'|'+$seconds+'|'+([bool]$script:hotspot)+'|'+$script:lastError
    if($renderKey -eq $script:renderKey){return};$script:renderKey=$renderKey
    if(-not $script:hotspot){
        $hotspotState.Text='状态未知';$hotspotState.ForeColor=$colors.Muted;$hotspotToggle.Enabled=$false;$hotspotToggle.Text='等待状态'
        $hotspotDetail.Text='正在读取 Windows 状态，失败时可手动刷新。';$devicesCount.Text='设备数量未知';$deviceGrid.Rows.Clear();$script:deviceSignature='';$emptyDevices.Text='暂时无法读取设备状态';$emptyDevices.Visible=$true
        $hotspotTraffic.Text='热点流量：状态未知';$script:trafficSample=$null
        $updated.Text=if($script:lastRefresh){'当前状态未确认 · 上次成功同步 '+$script:lastRefresh.ToString('HH:mm:ss')}else{'正在同步热点状态…'};return
    }
    $state=[string]$script:hotspot.After
    $isOn=$state -eq 'On';$isOff=$state -eq 'Off'
    $hotspotState.Text=if($isOn){'已开启'}elseif($isOff){'已关闭'}else{'切换中 · '+$state}
    $hotspotState.ForeColor=if($isOn){$colors.Green}else{$colors.Muted}
    $hotspotToggle.Text=if($script:pendingTarget){if($script:pendingTarget -eq 'On'){'正在开启…'}else{'正在关闭…'}}elseif($isOn){'关闭热点'}else{'开启热点'}
    $hotspotToggle.Enabled=($isOn -or $isOff) -and -not $script:pendingTarget
    if((Get-Date) -lt $script:cooldownUntil -and -not $script:pendingTarget){
        $seconds=[Math]::Ceiling(($script:cooldownUntil-(Get-Date)).TotalSeconds)
        $hotspotToggle.Enabled=$false;$hotspotToggle.Text='等待 '+$seconds+' 秒'
    }
    $band=if($script:hotspot.Band){$script:hotspot.Band}else{'系统管理'}
    $auth=if($script:hotspot.Authentication){$script:hotspot.Authentication}else{'系统管理'}
    $hotspotDetail.Text=if($isOn){$script:hotspot.Ssid+' · '+$band+' · '+$auth}else{'Windows 移动热点'}
    $configurationInfo.Text='Windows 已保存配置：'+$script:hotspot.Ssid+"`r`n频段："+$band+'    安全：'+$auth
    $devicesCount.Text=([string]$script:hotspot.ClientCount)+' 台已连接'
    $updated.Text=if($script:lastRefresh){'热点同步 '+$script:lastRefresh.ToString('HH:mm:ss')}else{'正在读取热点状态…'}
    $signature=@($script:hotspot.Devices)|ConvertTo-Json -Depth 4 -Compress
    if($signature -ne $script:deviceSignature){
        $selectedMac=if($deviceGrid.SelectedRows.Count){[string]$deviceGrid.SelectedRows[0].Cells['Mac'].Value}else{''}
        $deviceGrid.Rows.Clear()
        foreach($device in @(Get-DeviceRows @($script:hotspot.Devices) $script:deviceAliases $script:deviceSeen)){
            $index=$deviceGrid.Rows.Add($device.Alias,$device.Ips,$device.Mac,$device.Host,$device.ObservedSince)
            if($device.Mac -eq $selectedMac){$deviceGrid.Rows[$index].Selected=$true}
        }
        $script:deviceSignature=$signature
    }
    $emptyDevices.Visible=$deviceGrid.Rows.Count -eq 0
    $emptyDevices.Text=if($script:hotspot.ClientCount -gt 0){'Windows 已报告连接，暂未取得设备详情。'}else{'当前没有已连接设备'}
}
function Complete-HotspotJob {
    if(-not $script:job){return}
    $job=$script:job
    if(-not $job.Process.HasExited){
        if(((Get-Date)-$job.Started).TotalSeconds -gt 25){
            $job.Process.Kill();$job.Process.WaitForExit();$job.Process.Dispose()
            $script:job=$null;$script:pendingTarget=$null;$script:queuedAction=$null
            Log-Event '热点操作超时，状态待重新确认。' $true;$script:hotspot=$null
            $script:nextPoll=(Get-Date).AddSeconds(3);Render-Hotspot
        }
        return
    }
    $job.Process.WaitForExit();$script:job=$null
    try{
        if($job.Process.ExitCode -ne 0){$detail=(Get-Content -LiteralPath $job.Err -Raw -Encoding UTF8 -ErrorAction SilentlyContinue);throw ('热点'+$job.Action+'失败：'+$detail)}
        $snapshot=Get-Content -LiteralPath $job.Out -Raw -Encoding UTF8|ConvertFrom-Json
        if($snapshot.After -notin @('On','Off','InTransition','Unknown')){throw '热点返回了无效状态。'}
        if($script:hotspot.Gateway -ne $snapshot.Gateway){$phoneClient.Clear()}
        $script:hotspot=$snapshot;$script:lastRefresh=Get-Date
        if(-not $phoneClient.Focused -and -not $phoneClient.Text -and $snapshot.Gateway){
            $phoneClient.Text=[string]($snapshot.Devices|ForEach-Object{$_.HostNames}|Where-Object{Test-HotspotClient $_ $snapshot.Gateway}|Select-Object -First 1)
        }
        $hotspotTraffic.Text=Measure-HotspotTraffic $script:trafficSample $snapshot.Traffic
        $script:trafficSample=$snapshot.Traffic
        if($snapshot.Traffic){$script:trafficObservations++}
        if($job.Action -in @('On','Off')){$script:cooldownUntil=(Get-Date).AddSeconds(10)}
        if($script:lastError){Log-Event '已恢复热点状态同步。'}
        if($script:pendingTarget -and $snapshot.After -eq $script:pendingTarget){$script:pendingTarget=$null;Log-Event ('热点状态已确认：'+$(if($snapshot.After -eq 'On'){'开启'}else{'关闭'}))}
        if($script:pendingTarget -and -not $script:hotspotAfterCaptureStop -and ((Get-Date)-$script:pendingSince).TotalSeconds -gt 25){$script:pendingTarget=$null;Log-Event '热点未在预期时间内切换，请查看当前状态或重试。' $true}
    }catch{$script:pendingTarget=$null;$script:queuedAction=$null;$script:hotspot=$null;Log-Event $_.Exception.Message $true}
    finally{foreach($path in @($job.Out,$job.Err)){if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue}};$job.Process.Dispose()}
    if($script:queuedAction){$queued=$script:queuedAction;$script:queuedAction=$null;Start-HotspotJob $queued;Render-Hotspot;return}
    $script:nextPoll=(Get-Date).AddSeconds($(if($script:pendingTarget){1}else{3}));Render-Hotspot
}
function Render-Service {
    if($script:worker -and $script:worker.HasExited){
        $script:worker.WaitForExit()
        if($script:phase -eq 'stopping'){$script:phase='stopped';Log-Event '本机代理已停止。'}
        elseif($script:phase -ne 'error'){
            $script:phase='error'
            $logPath=Join-Path $appDirectory "service-$session.err.log"
            $message=Get-Content -LiteralPath $logPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
            $serviceDetail.Text=if($message -match 'bind local proxy'){'端口 '+$localPort.Value+' 无法监听，请在代理设置中更换端口。'}else{'代理已退出，请检查事件日志。'}
            Log-Event ($serviceDetail.Text+' 日志文件 '+$logPath) $true
        }
        $script:worker.Dispose();$script:worker=$null
        if($script:restart){$script:restart=$false;Start-LocalService}
    }
    if($script:worker -and -not $script:worker.HasExited -and $script:phase -ne 'stopping' -and (Test-Path -LiteralPath $statusFile) -and (Get-Item -LiteralPath $statusFile).LastWriteTime -ne $script:lastTelemetry){
        try{$state=Get-Content -LiteralPath $statusFile -Raw|ConvertFrom-Json
            if($state.running -and $state.pid -eq $script:worker.Id -and ((Get-Date)-(Get-Item -LiteralPath $statusFile).LastWriteTime).TotalSeconds -lt 4){
                if($script:phase -ne 'running'){Log-Event ('本机代理已运行：'+$state.listen)}
                $script:phase='running';$serviceDetail.Text=$state.listen+' · '+$state.mode+' · '+$state.ip_preference
                $script:lastTelemetry=(Get-Item -LiteralPath $statusFile).LastWriteTime
                if(-not $script:gatewayLive){$connectionMetric.Text=[string]$state.stats.active_tcp;$udpMetric.Text=[string]$state.stats.active_udp;$ipv6Metric.Text=[string]$state.stats.ipv6_connections;$errorMetric.Text=[string]$state.stats.errors}
            }elseif($script:phase -eq 'running'){$script:phase='starting'}
        }catch{} # A concurrent status write can briefly leave an incomplete snapshot.
    }
    if($script:worker -and (($script:phase -eq 'running' -and ((Get-Date)-$script:lastTelemetry).TotalSeconds -gt 4) -or
        ($script:phase -eq 'starting' -and ((Get-Date)-$script:phaseSince).TotalSeconds -gt 10))){
        $script:phase='stale';$serviceDetail.Text='后台状态未更新，可以停止服务后重试。'
    }
    $serviceState.Text=switch($script:phase){'running'{'运行中'}'stale'{'状态待确认'}'starting'{'正在启动…'}'stopping'{'正在停止…'}'error'{'运行失败'}default{'已停止'}}
    $serviceState.ForeColor=if($script:phase -eq 'running'){$colors.Green}elseif($script:phase -eq 'error'){$colors.Red}else{$colors.Muted}
    $serviceToggle.Text=if($script:phase -in @('running','stale')){'停止服务'}elseif($script:phase -eq 'stopping'){'正在停止…'}elseif($script:phase -eq 'starting'){'正在启动…'}else{'启动服务'}
    $serviceToggle.Enabled=$script:phase -notin @('starting','stopping') -and -not $script:quitting
    if($script:phase -eq 'stopped'){$serviceDetail.Text='本机代理尚未运行';if(-not $script:gatewayLive){foreach($label in @($connectionMetric,$udpMetric,$ipv6Metric,$errorMetric)){$label.Text='—'}}}
    $icon.Text='Hotspot Proxy · '+$serviceState.Text
    $apply.Enabled=$script:dirty -and $script:phase -notin @('starting','stopping')
}
function Start-PhoneGateway {
    if($script:gatewayPending){return}
    if($script:gatewayStartingProcess -and -not $script:gatewayStartingProcess.HasExited){throw '上次管理员启动程序仍在等待，请先处理系统提示。'}
    if($script:saved.proxy_mode -notin @('direct','socks5','http')){throw '请先保存内置直连或上游 SOCKS5 / HTTP 模式。'}
    if(-not $script:hotspot -or $script:hotspot.After -ne 'On'){throw '请先开启热点并连接手机。'}
    $gateway=$script:hotspot.Gateway
    if(-not $gateway){throw '无法确认唯一的热点私有 IPv4 /24 网段。请检查 Windows 网络共享状态和网卡地址是否冲突，然后刷新。'}
    $launcher=Join-Path $PSScriptRoot 'Start-Gateway.ps1'
    $arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$launcher+'" -Gateway '+$gateway+' -DesktopPid '+$PID+' -RequestElevation'
    if($allPhones.Checked){$arguments+=' -AllClients'}else{
        $client=$phoneClient.Text.Trim()
        if(-not (Test-HotspotClient $client $gateway)){throw "请输入与热点网关 $gateway 同一 /24 网段的手机 IPv4 地址。"}
        $arguments+=' -ClientIp '+$client
    }
    $script:gatewayLaunchLog=Join-Path $appDirectory ('gateway-start-'+[guid]::NewGuid().ToString('N')+'.err.log')
    $script:gatewayUiFailure=''
    $script:gatewayStartingProcess=Start-LoggedProcess "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" $arguments '' $script:gatewayLaunchLog
    $null=$script:gatewayStartingProcess.Handle;$script:gatewayPending='start';$script:gatewayPendingSince=Get-Date
    $gatewayToggle.Enabled=$false
    Log-Event '正在启动手机接管；若 Windows 弹出管理员提示，请选择是。'
}
function Stop-PhoneGateway {
    $receipt=Join-Path $appDirectory 'gateway-session.json'
    if(Test-Path -LiteralPath $receipt){
        $state=Get-Content -LiteralPath $receipt -Raw -Encoding UTF8|ConvertFrom-Json;$stop=[IO.Path]::GetFullPath($state.StopFile)
        if(-not $stop.StartsWith(($appDirectory+'\gateway-stop-'),[StringComparison]::OrdinalIgnoreCase)){throw 'Invalid gateway stop path'}
        [IO.File]::WriteAllText($stop,'stop');$script:gatewayPending='stop';$script:gatewayPendingSince=Get-Date;$gatewayToggle.Enabled=$false;Log-Event '正在停止手机接管并清理临时规则。'
    }
}
function Render-Gateway {
    $path=Join-Path $appDirectory 'gateway-status.json';$receipt=Join-Path $appDirectory 'gateway-session.json'
    $script:gatewayLive=$false
    $report=$null;$observed=[DateTime]::MinValue;$exitCode=$null;$launcherError=''
    if(Test-Path -LiteralPath $path){try{$report=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json;$observed=(Get-Item -LiteralPath $path).LastWriteTime}catch{}}
    if($script:gatewayStartingProcess -and $script:gatewayStartingProcess.HasExited){
        $script:gatewayStartingProcess.WaitForExit();$exitCode=$script:gatewayStartingProcess.ExitCode
        if($script:gatewayLaunchLog -and (Test-Path -LiteralPath $script:gatewayLaunchLog)){$launcherError=Get-Content -LiteralPath $script:gatewayLaunchLog -Raw -Encoding UTF8 -ErrorAction SilentlyContinue}
        $script:gatewayStartingProcess.Dispose();$script:gatewayStartingProcess=$null
    }
    $receiptExists=Test-Path -LiteralPath $receipt
    $stateArgs=@{Report=$report;ReceiptExists=[bool]$receiptExists;ObservedAt=$observed;Pending=$script:gatewayPending;LauncherExitCode=$exitCode;LauncherError=$launcherError}
    if($script:gatewayPendingSince){$stateArgs.PendingSince=$script:gatewayPendingSince}
    $ui=Get-GatewayUiState @stateArgs
    if($ui.ClearPending){
        if($script:gatewayPending -eq 'stop' -and $ui.State -eq 'stopped'){Log-Event '手机接管已停止，临时规则已清理。'}
        $script:gatewayPending=$null
    }
    if($ui.State -in @('failed','unknown')){
        if($script:gatewayUiFailure -ne $ui.Failure){$script:gatewayUiFailure=$ui.Failure;Log-Event $ui.Failure $true}
        $scope.Text=if($ui.State -eq 'failed'){'手机接管：启动失败'}else{'手机接管：状态待确认'};$scope.ForeColor=$colors.Red
        $scopeDetail.Text='手机代理路径尚未确认。请查看事件日志及诊断；不要把本机代理运行当作手机已接通。'
        $gatewayInfo.Text=$ui.Failure;$gatewayToggle.Text=if($receiptExists){'停止异常会话'}else{'重试手机接管'};$gatewayToggle.Enabled=$true;return
    }
    if($ui.State -in @('starting','stopping')){
        $scope.Text=if($ui.State -eq 'starting'){'手机接管：等待管理员确认或启动检查…'}else{'手机接管：正在停止并清理…'}
        $scope.ForeColor=$colors.Muted;$gatewayToggle.Enabled=$false;return
    }
    $scope.ForeColor=$colors.Ink
    if($ui.State -eq 'running'){
        $script:gatewayUiFailure=''
        $script:gatewayLive=$true;$script:gatewayPending=$null
        $scope.Text='手机接管：'+$(if($report.scope -eq 'fake-ip-only'){'兼容模式'}else{'实验全量模式'})+' · '+$report.client
        $egress=if($report.egress_mode){[string]$report.egress_mode}else{'direct'}
        $scopeDetail.Text=if($report.scope -eq 'fake-ip-only'){'DNS 映射连接使用 '+$egress+'；普通 IPv4 保留 ICS。仅统计已接管连接。'}else{'实验全量 · '+$egress+'；已知微信兼容性问题，请改用兼容模式。'}
        $connectionMetric.Text=[string]$report.stats.active_tcp;$udpMetric.Text=[string]$report.udp.active_endpoints;$ipv6Metric.Text=[string]$report.stats.ipv6_connections
        $errorMetric.Text=if($report.stats.PSObject.Properties.Name -contains 'connection_failures'){[string]([long]$report.stats.connection_failures+[long]$report.stats.resolution_failures+[long]$report.stats.relay_failures+[long]$report.stats.driver_errors)}else{'—'}
        if($egress -in @('socks5','http')){$ipv6Metric.Text=[string]$report.stats.upstream_connections;$metricTitles[2].Text='上游代理连接累计'}else{$metricTitles[2].Text='手机 IPv6 累计'}
        $metricTitles[0].Text='手机活动 TCP';$metricTitles[1].Text='手机 UDP 会话';$metricTitles[3].Text='连接 / 驱动失败'
        $gatewayInfo.Text='DNS 查询 '+$report.stats.dns_queries+' 次 · TCP 包 '+$report.stats.tcp_packets+' · 驱动错误 '+$report.stats.driver_errors
        if($egress -eq 'http'){$gatewayInfo.Text+=' · HTTP 不支持 UDP，已阻断 '+$report.stats.udp_unsupported+' 个接管数据报。'}
        $gatewayToggle.Text='停止手机接管';$gatewayToggle.Enabled=$true;return
    }
    if($script:gatewayUiFailure){$scope.Text='手机接管：启动失败，请重试';$scope.ForeColor=$colors.Red}else{$scope.Text='手机接管：未运行（手机没有经过所选代理）';$scope.ForeColor=[Drawing.Color]::DarkOrange}
    $scopeDetail.Text='本机代理运行不等于手机接管。请在“手机接管 / DNS”页开启；必要时重连热点刷新 DNS。'
    $gatewayToggle.Text=if($allPhones.Checked){'接管全部热点设备'}else{'接管这台手机'};$gatewayToggle.Enabled=$true
    $gatewayInfo.Text=if($allPhones.Checked){'作用于当前热点设备；手机手动代理应为无。私人 / 加密 DNS 可能绕过此路径。'}else{'只接管指定手机；手机手动代理应为无。私人 / 加密 DNS 可能绕过此路径。'}
    $metricTitles[0].Text='本机代理会话';$metricTitles[1].Text='代理 UDP 会话';$metricTitles[2].Text='代理 IPv6 累计';$metricTitles[3].Text='代理错误累计'
}
function Start-DnsProbe {
    if($script:dnsProbeJob){return}
    $hostName=$probeHost.Text.Trim()
    if($hostName.Length -gt 253 -or $hostName -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*$'){throw '请输入域名，不要包含协议、路径或端口。'}
    $out=Join-Path $appDirectory ('dns-probe-'+[guid]::NewGuid().ToString('N')+'.json');$err=$out+'.err'
    $p=Start-LoggedProcess $exe ('dns-probe --host '+$hostName) $out $err;$null=$p.Handle
    $script:dnsProbeJob=[pscustomobject]@{Process=$p;Out=$out;Err=$err;Started=(Get-Date)};$probeButton.Enabled=$false;$probeResult.Text='正在检测已保存的 DNS 配置…（不会启动手机接管）'
}
function Complete-DnsProbe {
    if(-not $script:dnsProbeJob){return};$job=$script:dnsProbeJob
    if(-not $job.Process.HasExited){if(((Get-Date)-$job.Started).TotalSeconds -gt 30){$job.Process.Kill();$probeResult.Text='DNS 检测超时。请检查上游地址与网络。';$script:dnsProbeJob=$null;$probeButton.Enabled=$true};return}
    $job.Process.WaitForExit();$script:dnsProbeJob=$null;$probeButton.Enabled=$true
    try{
        $result=Get-Content -LiteralPath $job.Out -Raw -Encoding UTF8|ConvertFrom-Json
        $script:lastDnsProbe=$result
        $lines=@($(if($result.ok){'检测成功'}else{'检测失败'}),('域名：'+$result.host),('已保存上游：'+(@($result.servers)-join ', ')),('解析地址：'+(@($result.addresses)-join ', ')),('上游尝试 / 成功 / 失败：'+$result.dns.attempts+' / '+$result.dns.successes+' / '+$result.dns.failures),('最近上游耗时：'+$result.dns.last_latency_ms+' ms'))
        if($result.dns.last_error){$lines+=@(('最近错误：'+$result.dns.last_error.kind),('错误上游：'+$result.dns.last_error.endpoint),('说明：'+$result.dns.last_error.detail))}
        if(-not $result.ok -and $result.error){$lines+=('结果说明：'+$result.error)}
        $lines+='此检测仅验证电脑的 DNS / DoH，不代表手机已开启接管。'
        $probeResult.Text=$lines -join "`r`n";Log-Event $(if($result.ok){'DNS 检测通过。'}else{'DNS 检测未通过，请看诊断页。'})
    }catch{$probeResult.Text='检测没有返回有效结果，请检查配置或日志。'}finally{$job.Process.Dispose()}
}
function Render-Diagnostics {
    if($tabs.SelectedTab -ne $diagnosticsTab){return}
    $path=Join-Path $appDirectory 'gateway-status.json'
    if(-not(Test-Path -LiteralPath $path)){$gatewayDiagnostics.Text='暂无手机接管快照。可以先运行上面的 DNS 检测。';return}
    $stamp=(Get-Item -LiteralPath $path).LastWriteTime
    if($script:lastDiagnosticStamp -eq $stamp -and $script:lastDiagnosticLive -eq $script:gatewayLive){return}
    try{
        $r=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
        $lines=@(('快照时间：'+$stamp.ToString('yyyy-MM-dd HH:mm:ss')),('状态：'+$(if($r.running -and $script:gatewayLive){'运行中'}else{'已停止 / 历史快照'})))
        if($r.error){$lines+=('接管错误：'+$r.error)}
        elseif($r.stats.PSObject.Properties.Name -contains 'tcp_resets'){
            $lines+=@(('远端重置：'+$r.stats.tcp_resets+'（不等同于代理故障）'),('旧连接恢复：'+$r.stats.stale_streams),('解析 / 连接 / 转发失败：'+$r.stats.resolution_failures+' / '+$r.stats.connection_failures+' / '+$r.stats.relay_failures),('驱动错误 / 报文拒绝：'+$r.stats.driver_errors+' / '+$r.stats.packet_failures))
        }else{$lines+='旧版快照尚未细分错误，不能把旧的拒绝总数视为连接失败。'}
        if($r.dns){$lines+=@(('DNS 缓存命中 / 查询：'+$r.dns.cache_hits+' / '+$r.dns.lookups),('DNS 超时 / TLS 失败：'+$r.dns.timeouts+' / '+$r.dns.tls_failures));if($r.dns.last_error){$lines+='最近一次 DNS 错误：'+$r.dns.last_error.kind+' · '+$r.dns.last_error.endpoint}}
        if($r.udp){$lines+='UDP 队列满 / 端点配额拒绝：'+$r.udp.queue_full+' / '+$r.udp.endpoint_full}
        $gatewayDiagnostics.Text=$lines -join "`r`n";$script:lastDiagnosticStamp=$stamp;$script:lastDiagnosticLive=$script:gatewayLive
    }catch{}
}
function Update-Dirty {
    if($script:loading){return}
    $script:dirty=([string]$mode.SelectedItem.Value -ne [string]$script:saved.proxy_mode -or [string]$preference.SelectedItem.Value -ne [string]$script:saved.ip_preference -or $endpoint.Text -ne [string]$script:saved.proxy_endpoint -or ('127.0.0.1:'+[string]$localPort.Value) -ne [string]$script:saved.local_proxy_listen)
    $settingsHint.Text=if($script:dirty){'有未保存的更改；保存并应用后生效。'}else{'配置已保存。运行状态请看概览。'}
    $endpoint.Enabled=[string]$mode.SelectedItem.Value -in @('socks5','http')
    $preference.Enabled=[string]$mode.SelectedItem.Value -eq 'direct'
    $apply.Enabled=$script:dirty -and $script:phase -notin @('starting','stopping')
    $selectedMode=[string]$mode.SelectedItem.Value
    $protocolHint.Text=switch($selectedMode){
        'http' {'HTTP CONNECT 只承载 TCP；已接管 UDP 会阻断。视频、QUIC 与通话可能受影响，建议使用 SOCKS5。'}
        'socks5' {'SOCKS5 手机接管需上游同时支持 TCP CONNECT 和 UDP ASSOCIATE；此版暂不支持上游账号密码。'}
        'direct' {'内置直连使用电脑自身网络，IPv6 优先可回退 IPv4；不需要远端代理节点。'}
        default {'普通热点模式不启动代理或手机接管，设备沿用 Windows ICS。'}
    }
}
$form=New-Object Windows.Forms.Form;$form.Text='Hotspot Proxy';$form.Size=New-Object Drawing.Size(1040,780);$form.MinimumSize=New-Object Drawing.Size(700,570);$form.StartPosition='CenterScreen';$form.BackColor=$colors.Bg;$form.Font=New-Object Drawing.Font('Microsoft YaHei UI',10)
$iconPath=Join-Path $PSScriptRoot 'app.ico';if(-not(Test-Path -LiteralPath $iconPath)){$iconPath=Join-Path $PSScriptRoot 'assets\app.ico'}
$applicationIcon=if(Test-Path -LiteralPath $iconPath){New-Object Drawing.Icon($iconPath)}else{[Drawing.SystemIcons]::Application};$form.Icon=$applicationIcon
$taskbarIcon=if(Test-Path -LiteralPath $iconPath){$iconPath}else{''}
try{[void][HotspotTaskbarIdentity]::ApplyWindow($form.Handle,$taskbarIcon)}catch{}
$heading=New-Label $form 'Hotspot Proxy' 28 20 650 40;$heading.Font=New-Object Drawing.Font('Segoe UI',23,[Drawing.FontStyle]::Bold)
$subheading=New-Label $form '管理热点与本机代理，状态以实际运行结果为准。' 30 66 850;$subheading.ForeColor=$colors.Muted
$subheading.Text='v0.0.4 · 直连 / 上游代理、DoH 与设备备注'
$tabs=New-Object Windows.Forms.TabControl;$tabs.SetBounds(24,110,972,540);$tabs.Anchor='Top,Left,Right,Bottom';$form.Controls.Add($tabs)
$overview=New-Object Windows.Forms.TabPage;$overview.Text='概览';$overview.BackColor=$colors.Bg
$settingsTab=New-Object Windows.Forms.TabPage;$settingsTab.Text='代理设置';$settingsTab.BackColor=[Drawing.Color]::White
$devicesTab=New-Object Windows.Forms.TabPage;$devicesTab.Text='设备';$devicesTab.BackColor=[Drawing.Color]::White
$logsTab=New-Object Windows.Forms.TabPage;$logsTab.Text='事件日志';$logsTab.BackColor=[Drawing.Color]::White
$gatewayTab=New-Object Windows.Forms.TabPage;$gatewayTab.Text='手机接管 / DNS';$gatewayTab.BackColor=[Drawing.Color]::White
$diagnosticsTab=New-Object Windows.Forms.TabPage;$diagnosticsTab.Text='诊断';$diagnosticsTab.BackColor=[Drawing.Color]::White
$hotspotTab=New-Object Windows.Forms.TabPage;$hotspotTab.Text='热点设置';$hotspotTab.BackColor=[Drawing.Color]::White
$tabs.TabPages.AddRange(@($overview,$gatewayTab,$settingsTab,$hotspotTab,$devicesTab,$diagnosticsTab,$logsTab))
function Card([int]$X,[int]$Width){$p=New-Object SmoothPanel;$p.SetBounds($X,20,$Width,206);$p.BackColor=[Drawing.Color]::White;$overview.Controls.Add($p);return $p}
$serviceCard=Card 16 452;$hotspotCard=Card 484 452
$null=New-Label $serviceCard '本机代理服务' 20 16 400;$serviceState=New-Label $serviceCard '已停止' 20 48 400 38;$serviceState.Font=New-Object Drawing.Font('Microsoft YaHei UI',19,[Drawing.FontStyle]::Bold)
$serviceDetail=New-Label $serviceCard '等待服务启动' 20 98 414 44;$serviceDetail.Font=New-Object Drawing.Font('Segoe UI',10)
$serviceToggle=New-Button $serviceCard '启动服务' 20 156 150 {try{if($script:phase -in @('running','stale')){Stop-LocalService}else{Start-LocalService};Render-Service}catch{Log-Event $_.Exception.Message $true}}
$null=New-Label $hotspotCard 'Windows 移动热点' 20 16 400;$hotspotState=New-Label $hotspotCard '正在查询…' 20 48 400 38;$hotspotState.Font=New-Object Drawing.Font('Microsoft YaHei UI',19,[Drawing.FontStyle]::Bold)
$hotspotDetail=New-Label $hotspotCard '从 Windows 获取状态' 20 98 414 44
$hotspotToggle=New-Button $hotspotCard '等待状态' 20 156 150 {try{Toggle-Hotspot}catch{Log-Event $_.Exception.Message $true}};$hotspotToggle.Enabled=$false
$devicesCount=New-Label $hotspotCard '— 台已连接' 204 164 220
$scope=New-Label $overview '手机透明接管：关闭' 24 251 850 30;$scope.Font=New-Object Drawing.Font('Microsoft YaHei UI',13,[Drawing.FontStyle]::Bold)
$scopeDetail=New-Label $overview '手机走 ICS：热点流量见下方。代理计数仅含本机代理，手机会话暂不可统计。' 24 289 880 38;$scopeDetail.ForeColor=$colors.Muted
$hotspotTraffic=New-Label $overview '热点流量：等待网卡采样…' 24 320 880 30;$hotspotTraffic.Font=New-Object Drawing.Font('Microsoft YaHei UI',9)
$metricPanel=New-Object SmoothPanel;$metricPanel.SetBounds(16,350,920,116);$metricPanel.BackColor=[Drawing.Color]::White;$overview.Controls.Add($metricPanel)
$metricLabels=@();$metricTitles=@();$index=0;foreach($name in @('本机代理会话','代理 UDP 会话','代理 IPv6 累计','代理错误累计')){$metricTitles+=,(New-Label $metricPanel $name (20+$index*226) 16 210);$label=New-Label $metricPanel '—' (20+$index*226) 48 210 40;$label.Font=New-Object Drawing.Font('Segoe UI',21,[Drawing.FontStyle]::Bold);$metricLabels+=,$label;$index++}
$connectionMetric=$metricLabels[0];$udpMetric=$metricLabels[1];$ipv6Metric=$metricLabels[2];$errorMetric=$metricLabels[3]
$null=New-Label $gatewayTab '手机通过 IPv4 热点访问 IPv6 网站' 28 24 840 40
$null=New-Label $gatewayTab '兼容模式：DNS 映射连接使用已选出站；普通 IPv4 保留 ICS。HTTP 仅支持 TCP。' 28 75 850 52
$null=New-Label $gatewayTab '手机 IPv4 地址' 28 145 180
$phoneClient=New-Object Windows.Forms.TextBox;$phoneClient.SetBounds(240,142,300,32);$gatewayTab.Controls.Add($phoneClient)
$allPhones=New-Object Windows.Forms.CheckBox;$allPhones.Text='全部热点设备';$allPhones.SetBounds(560,145,200,28);$allPhones.Checked=$true;$phoneClient.Enabled=$false;$allPhones.Add_CheckedChanged({$phoneClient.Enabled=-not $allPhones.Checked});$gatewayTab.Controls.Add($allPhones)
$gatewayToggle=New-Button $gatewayTab '接管这台手机' 28 200 210 {try{if($script:gatewayLive -or (Test-Path -LiteralPath (Join-Path $appDirectory 'gateway-session.json'))){Stop-PhoneGateway}else{Start-PhoneGateway}}catch{Log-Event $_.Exception.Message $true}}
$gatewayInfo=New-Label $gatewayTab '等待手机连接热点。' 28 250 860 52
$null=New-Label $gatewayTab 'DNS 上游（最多 4 个：IP:端口或 HTTPS DoH URL，逗号分隔）' 28 320 850 30
$dnsServers=New-Object Windows.Forms.TextBox;$dnsServers.SetBounds(28,360,700,32);$gatewayTab.Controls.Add($dnsServers)
$dnsSave=New-Button $gatewayTab '保存 DNS 设置' 28 412 210 {try{
    if($script:gatewayLive -or $script:gatewayPending){throw '请先停止手机接管，再修改 DNS。'}
    $value=($dnsServers.Text -split ','|ForEach-Object{$_.Trim()}) -join ','
    $script:saved=(Invoke-Core -Arguments @('config','set','--dns-servers',$value)).settings
    Log-Event 'DNS 已保存，下次接管生效；没有修改电脑系统 DNS。'
}catch{Log-Event $_.Exception.Message $true}}
$dohPreset=New-Button $gatewayTab '填入 DoH 示例' 255 412 190 {$dnsServers.Text='https://dns.alidns.com/dns-query,https://doh.pub/dns-query';Log-Event '已填入 DoH 示例，尚未保存。'}
$plainPreset=New-Button $gatewayTab '填入明文 DNS 示例' 465 412 210 {$dnsServers.Text='223.5.5.5:53,119.29.29.29:53';Log-Event '已填入明文 DNS 示例，尚未保存。'}
$dnsHint=New-Label $gatewayTab '只配置 DoH 时失败不自动降级明文；保存后下次接管生效。' 28 462 850 40
$null=New-Label $diagnosticsTab 'DNS / DoH 连通性检测（使用已保存配置）' 24 20 850 32
$probeHost=New-Object Windows.Forms.TextBox;$probeHost.SetBounds(24,64,420,30);$probeHost.Text='ipv6.icanhazip.com';$diagnosticsTab.Controls.Add($probeHost)
$probeButton=New-Button $diagnosticsTab '检测 DNS' 465 60 150 {try{Start-DnsProbe}catch{Log-Event $_.Exception.Message $true}}
$probeResult=New-Object Windows.Forms.TextBox;$probeResult.Multiline=$true;$probeResult.ReadOnly=$true;$probeResult.ScrollBars='Vertical';$probeResult.SetBounds(24,110,850,165);$diagnosticsTab.Controls.Add($probeResult)
$gatewayDiagnostics=New-Object Windows.Forms.TextBox;$gatewayDiagnostics.Multiline=$true;$gatewayDiagnostics.ReadOnly=$true;$gatewayDiagnostics.ScrollBars='Vertical';$gatewayDiagnostics.SetBounds(24,300,850,185);$diagnosticsTab.Controls.Add($gatewayDiagnostics)
$copyDiagnostics=New-Button $diagnosticsTab '复制诊断结果' 640 60 180 {
    $text=$probeResult.Text+"`r`n`r`n"+$gatewayDiagnostics.Text
    if($text.Trim()){[Windows.Forms.Clipboard]::SetText($text);Log-Event '已复制诊断摘要。'}
}
$null=New-Label $settingsTab '出站方式' 28 28 800 36
function Combo($Parent,[int]$Y,$Items){$combo=New-Object Windows.Forms.ComboBox;$combo.DropDownStyle='DropDownList';$combo.SetBounds(240,$Y,440,32);$combo.DisplayMember='Name';foreach($item in $Items){[void]$combo.Items.Add($item)};$combo.SelectedIndex=0;$Parent.Controls.Add($combo);return $combo}
function Select-Value($Combo,[string]$Value){for($i=0;$i -lt $Combo.Items.Count;$i++){if($Combo.Items[$i].Value -eq $Value){$Combo.SelectedIndex=$i;return}};throw 'Unknown selection value'}
$null=New-Label $settingsTab '模式' 30 90 190
$mode=Combo $settingsTab 87 @([pscustomobject]@{Name='内置直连（DIRECT）';Value='direct'},[pscustomobject]@{Name='上游 SOCKS5 代理';Value='socks5'},[pscustomobject]@{Name='上游 HTTP 代理';Value='http'},[pscustomobject]@{Name='普通热点（不运行本机代理）';Value='none'})
$null=New-Label $settingsTab '地址选择' 30 150 190
$preference=Combo $settingsTab 147 @([pscustomobject]@{Name='IPv6 优先，自动回退 IPv4';Value='prefer-ipv6'},[pscustomobject]@{Name='IPv4 优先，自动回退 IPv6';Value='prefer-ipv4'},[pscustomobject]@{Name='跟随系统地址顺序';Value='system'})
$null=New-Label $settingsTab '上游代理 IP 与端口' 30 210 200
$endpoint=New-Object Windows.Forms.TextBox;$endpoint.SetBounds(240,207,440,32);$settingsTab.Controls.Add($endpoint)
$null=New-Label $settingsTab '内置直连使用电脑自身网络。上游地址仅在 SOCKS5 / HTTP 模式生效。' 30 268 860 52
$settingsHint=New-Label $settingsTab '配置已保存。' 30 342 860 40;$settingsHint.ForeColor=$colors.Muted
$apply=New-Button $settingsTab '保存并应用' 30 402 180 {try{
    if($script:gatewayLive -or $script:gatewayPending){throw '请先停止手机接管，再更改代理设置。'}
    $desiredPort=[int]$localPort.Value
    $occupied=@(Get-NetTCPConnection -State Listen -LocalPort $desiredPort -ErrorAction SilentlyContinue|Where-Object{-not $script:worker -or $_.OwningProcess -ne $script:worker.Id})
    if($mode.SelectedItem.Value -ne 'none' -and $occupied.Count){throw '本机监听端口已被其他程序占用，请选择其他端口。'}
    $script:saved=(Invoke-Core -Arguments @('config','set','--mode',[string]$mode.SelectedItem.Value,'--ip-preference',[string]$preference.SelectedItem.Value,'--endpoint',$endpoint.Text,'--listen',('127.0.0.1:'+[string]$localPort.Value))).settings
    $script:dirty=$false;Update-Dirty;Stop-LocalService -Restart $true;Log-Event '配置已保存，正在应用到本机代理。';Render-Service
}catch{Log-Event $_.Exception.Message $true}}
$mode.Add_SelectedValueChanged({Update-Dirty});$preference.Add_SelectedValueChanged({Update-Dirty});$endpoint.Add_TextChanged({Update-Dirty})
$null=New-Label $settingsTab '本机监听端口' 30 270 190
$localPort=New-Object Windows.Forms.NumericUpDown;$localPort.Minimum=1;$localPort.Maximum=65535;$localPort.Value=17890;$localPort.SetBounds(240,267,180,32);$settingsTab.Controls.Add($localPort);$localPort.Add_ValueChanged({Update-Dirty})
foreach($label in @($settingsTab.Controls|Where-Object{$_ -is [Windows.Forms.Label] -and $_.Text -like '内置直连使用*'})){$label.Top=325}
$settingsHint.Top=390;$apply.Top=442
$protocolHint=New-Label $settingsTab '' 30 350 850 52
foreach($label in @($settingsTab.Controls|Where-Object{$_ -is [Windows.Forms.Label] -and $_.Text -like '内置直连使用*'})){$label.Top=312;$label.Height=32}
$settingsHint.Top=412;$settingsHint.Height=28;$apply.Top=452
$null=New-Label $devicesTab '已连接设备' 24 20 850 32
$null=New-Label $devicesTab '来源：Windows 当前热点关联列表。手机可能使用私有 MAC。' 24 58 900
$deviceHost=New-Object SmoothPanel;$devicesTab.Controls.Add($deviceHost)
$deviceGrid=New-Object SmoothGrid;$deviceGrid.Dock='Fill';$deviceGrid.ReadOnly=$true;$deviceGrid.AllowUserToAddRows=$false;$deviceGrid.AllowUserToDeleteRows=$false;$deviceGrid.RowHeadersVisible=$false;$deviceGrid.AutoSizeColumnsMode='Fill';$deviceGrid.BackgroundColor=[Drawing.Color]::White;$deviceGrid.BorderStyle='None';$deviceGrid.SelectionMode='FullRowSelect';$deviceGrid.MultiSelect=$false;$deviceGrid.AllowUserToOrderColumns=$true
foreach($column in @(@('Alias','备注'),@('Ip','IP 地址'),@('Mac','MAC 地址'),@('Host','主机名'),@('Observed','本次观察始于'))){[void]$deviceGrid.Columns.Add($column[0],$column[1])};$deviceHost.Controls.Add($deviceGrid)
$renameDevice=New-Button $devicesTab '编辑备注' 24 95 130 {Edit-DeviceAlias}
$copyMac=New-Button $devicesTab '复制 MAC' 166 95 130 {if($deviceGrid.SelectedRows.Count){[Windows.Forms.Clipboard]::SetText([string]$deviceGrid.SelectedRows[0].Cells['Mac'].Value);Log-Event '已复制 MAC。'}}
$copyIp=New-Button $devicesTab '复制 IP' 308 95 130 {if($deviceGrid.SelectedRows.Count){$value=[string]$deviceGrid.SelectedRows[0].Cells['Ip'].Value;if($value){[Windows.Forms.Clipboard]::SetText($value);Log-Event '已复制 IP。'}else{Log-Event 'Windows 暂未提供此设备的 IP。'}}}
$clearAlias=New-Button $devicesTab '清除备注' 450 95 130 {try{if($deviceGrid.SelectedRows.Count){$key=Get-DeviceKey ([string]$deviceGrid.SelectedRows[0].Cells['Mac'].Value);$next=$script:deviceAliases.Clone();$next.Remove($key);Save-DeviceAliases $deviceAliasPath $next;$script:deviceAliases=$next;$script:deviceSignature='';$script:renderKey='';Render-Hotspot}}catch{Log-Event '备注清除失败，请检查文件权限。' $true}}
foreach($button in @($renameDevice,$copyMac,$copyIp,$clearAlias)){$button.Enabled=$false}
$deviceGrid.Add_SelectionChanged({
    $selected=$deviceGrid.SelectedRows.Count -gt 0;$renameDevice.Enabled=$selected;$copyMac.Enabled=$selected
    $copyIp.Enabled=$selected -and [bool]$deviceGrid.SelectedRows[0].Cells['Ip'].Value
    $clearAlias.Enabled=$selected -and [bool]$deviceGrid.SelectedRows[0].Cells['Alias'].Value
})
$emptyDevices=New-Label $deviceHost '当前没有已连接设备' 0 0 500 40;$emptyDevices.Dock='Fill';$emptyDevices.TextAlign='MiddleCenter';$emptyDevices.BackColor=[Drawing.Color]::White;$emptyDevices.BringToFront()
$eventLog=New-Object Windows.Forms.TextBox;$eventLog.Multiline=$true;$eventLog.ReadOnly=$true;$eventLog.ScrollBars='Vertical';$eventLog.Dock='Fill';$eventLog.BackColor=[Drawing.Color]::White;$logsTab.Controls.Add($eventLog)
$notice=New-Label $form '正在读取状态…' 28 662 960 44;$notice.Anchor='Left,Right,Bottom'
$updated=New-Label $form '热点状态尚未同步' 28 709 650 24;$updated.Anchor='Left,Bottom';$updated.ForeColor=$colors.Muted;$updated.Font=New-Object Drawing.Font('Microsoft YaHei UI',9)
$refresh=New-Button $form '刷新状态' 700 700 130 {$script:nextPoll=[DateTime]::MinValue;if(-not $script:job){Start-HotspotJob};Render-Hotspot};$refresh.Anchor='Right,Bottom'
$hide=New-Button $form '收起到托盘' 840 700 150 {$form.Hide()};$hide.Anchor='Right,Bottom'
$icon=New-Object Windows.Forms.NotifyIcon;$icon.Icon=$applicationIcon;$icon.Visible=$true;$icon.Text='Hotspot Proxy'
$menu=New-Object Windows.Forms.ContextMenuStrip
$show=$menu.Items.Add('打开窗口');$show.Add_Click({$form.Show();$form.Activate();$script:nextPoll=[DateTime]::MinValue})
$exit=$menu.Items.Add('退出并停止服务')
$exit.Add_Click({
    if($script:editingWifi){Log-Event '正在保存热点配置，请等待操作完成。';return}
    if($script:gatewayStartingProcess -and -not $script:gatewayStartingProcess.HasExited -and -not (Test-Path -LiteralPath (Join-Path $appDirectory 'gateway-session.json'))){
        $form.Show();$form.Activate();Log-Event '接管启动尚未完成，请先处理管理员提示，再退出。' $true;return
    }
    try{Stop-PhoneGateway;Stop-LocalService;$script:quitting=$true;$script:quitSince=Get-Date}
    catch{$form.Show();$form.Activate();Log-Event $_.Exception.Message $true}
})
$icon.ContextMenuStrip=$menu;$icon.Add_DoubleClick({$form.Show();$form.Activate();$script:nextPoll=[DateTime]::MinValue})
$form.Add_FormClosing({param($sender,$eventArgs) if(-not $script:quitting){$eventArgs.Cancel=$true;$form.Hide()}})
function Read-PrivateJson([string]$Program,[string]$Arguments,[string]$InputData='',[int]$TimeoutMs=10000){
    $info=New-Object Diagnostics.ProcessStartInfo;$info.FileName=$Program;$info.Arguments=$Arguments;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true;$info.RedirectStandardInput=$true;$info.StandardOutputEncoding=[Text.Encoding]::UTF8
    $process=New-Object Diagnostics.Process;$process.StartInfo=$info;[void]$process.Start()
    $outputTask=$process.StandardOutput.ReadToEndAsync();$errorTask=$process.StandardError.ReadToEndAsync()
    if($InputData){$bytes=[Text.Encoding]::UTF8.GetBytes($InputData);$process.StandardInput.BaseStream.Write($bytes,0,$bytes.Length);$process.StandardInput.BaseStream.Flush()};$process.StandardInput.Close()
    try{
        $watch=[Diagnostics.Stopwatch]::StartNew()
        while(-not $process.WaitForExit(50)){[Windows.Forms.Application]::DoEvents();if($watch.ElapsedMilliseconds -gt $TimeoutMs){$process.Kill();throw '操作超时，请先刷新热点状态。'}}
        if($process.ExitCode -ne 0){throw '操作失败；已尝试恢复原热点状态，请刷新后检查。'};$outputTask.Result|ConvertFrom-Json
    }finally{$process.Dispose()}
}
function Show-WifiQr {
    $form.UseWaitCursor=$true
    try{
        $credentials=Read-PrivateJson "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" ('-NoProfile -ExecutionPolicy Bypass -File "'+$provider+'" -Action Credentials')
        $matrix=Read-PrivateJson $exe 'wifi-qr' ($credentials|ConvertTo-Json -Compress)
        $cell=[Math]::Max(4,[Math]::Floor(300/($matrix.width+8)));$size=($matrix.width+8)*$cell
        $bitmap=New-Object Drawing.Bitmap($size,$size);$graphics=[Drawing.Graphics]::FromImage($bitmap);$graphics.Clear([Drawing.Color]::White)
        for($y=0;$y -lt $matrix.width;$y++){for($x=0;$x -lt $matrix.width;$x++){if($matrix.modules[$y*$matrix.width+$x]){$graphics.FillRectangle([Drawing.Brushes]::Black,(($x+4)*$cell),(($y+4)*$cell),$cell,$cell)}}};$graphics.Dispose()
        $dialog=New-Object Windows.Forms.Form;$dialog.Text='扫码连接热点';$dialog.ClientSize=New-Object Drawing.Size(390,420);$dialog.StartPosition='CenterParent';$dialog.FormBorderStyle='FixedDialog';$dialog.MaximizeBox=$false;$dialog.MinimizeBox=$false
        $picture=New-Object Windows.Forms.PictureBox;$picture.Image=$bitmap;$picture.SizeMode='CenterImage';$picture.SetBounds(30,20,330,320);$dialog.Controls.Add($picture)
        $description=New-Label $dialog ($credentials.ssid+"`r`n二维码包含 Wi-Fi 密码，请仅向可信设备展示。") 20 345 350 60
        [void]$dialog.ShowDialog($form);$dialog.Dispose();$bitmap.Dispose();$credentials=$null
    }catch{Log-Event $_.Exception.Message $true}finally{$form.UseWaitCursor=$false}
}
function Edit-Hotspot {
    if($script:editingWifi){return}
    $dialog=New-Object Windows.Forms.Form;$dialog.Text='编辑 Windows 热点配置';$dialog.ClientSize=New-Object Drawing.Size(560,390);$dialog.StartPosition='CenterParent';$dialog.Font=$form.Font;$dialog.FormBorderStyle='FixedDialog';$dialog.MaximizeBox=$false;$dialog.MinimizeBox=$false
    $null=New-Label $dialog '保存时自动暂停接管、关闭热点并恢复原状态；设备需要重新连接。' 20 18 520 48
    $null=New-Label $dialog 'Wi-Fi 名称' 20 80 150
    $ssidBox=New-Object Windows.Forms.TextBox;$ssidBox.SetBounds(175,77,350,30);$ssidBox.Text=if($script:hotspot.Ssid){$script:hotspot.Ssid}else{'Hotspot Proxy'};$dialog.Controls.Add($ssidBox)
    $null=New-Label $dialog '新密码（空白保留）' 20 130 150
    $passwordBox=New-Object Windows.Forms.TextBox;$passwordBox.UseSystemPasswordChar=$true;$passwordBox.SetBounds(175,127,350,30);$dialog.Controls.Add($passwordBox)
    $generate=New-Button $dialog '生成随机密码' 175 175 160 {
        $rng=[Security.Cryptography.RandomNumberGenerator]::Create();$data=New-Object byte[] 16;$rng.GetBytes($data);$rng.Dispose();$alphabet='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';$passwordBox.Text=-join @($data|ForEach-Object{$alphabet[$_ % $alphabet.Length]})
    }
    $showPassword=New-Object Windows.Forms.CheckBox;$showPassword.Text='显示密码';$showPassword.SetBounds(355,181,150,28);$showPassword.Add_CheckedChanged({$passwordBox.UseSystemPasswordChar=-not $showPassword.Checked});$dialog.Controls.Add($showPassword)
    $null=New-Label $dialog '频段' 20 240 150
    $bandBox=New-Object Windows.Forms.ComboBox;$bandBox.DropDownStyle='DropDownList';$bandBox.SetBounds(175,237,350,30)
    $bandBox.Items.AddRange(@('保持当前频段','Auto','2.4GHz','5GHz'))
    $bandBox.SelectedIndex=0;$bandBox.Enabled=[bool]$script:hotspot.Band;$dialog.Controls.Add($bandBox)
    $saveWifi=New-Button $dialog '保存到 Windows' 175 310 190 {
        try{
            $payload=@{Ssid=$ssidBox.Text}
            if($bandBox.Enabled -and $bandBox.SelectedIndex -gt 0){$payload.Band=[string]$bandBox.SelectedItem}
            if($passwordBox.Text){$payload.Passphrase=$passwordBox.Text}
            $dialog.UseWaitCursor=$true;$saveWifi.Enabled=$false;$saveWifi.Text='正在保存并恢复…';$dialog.ControlBox=$false;$script:editingWifi=$true
            $result=Read-PrivateJson "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" ('-NoProfile -ExecutionPolicy Bypass -File "'+(Join-Path $PSScriptRoot 'Update-Hotspot.ps1')+'" -DesktopPid '+$PID) ($payload|ConvertTo-Json -Compress) 150000
            $script:nextPoll=[DateTime]::MinValue;Log-Event $(if($result.CaptureResumeRequested){'热点配置已保存，热点已恢复；接管恢复请按需要完成管理员确认。'}elseif($result.HotspotRestored){'热点配置已保存并重新开启，请用新密码连接。'}else{'热点配置已保存，热点保持关闭。'});$dialog.DialogResult='OK';$dialog.Close()
        }catch{$script:nextPoll=[DateTime]::MinValue;[void][Windows.Forms.MessageBox]::Show('未能完成保存或恢复。请检查名称、密码、频段与权限，再刷新热点状态；不要连续重试开关。','热点配置')}finally{$script:editingWifi=$false;$dialog.ControlBox=$true;$dialog.UseWaitCursor=$false;$saveWifi.Enabled=$true;$saveWifi.Text='保存到 Windows'}
    }
    [void]$dialog.ShowDialog($form);$passwordBox.Text='';$dialog.Dispose()
}
function Edit-DeviceAlias {
    if(-not $deviceGrid.SelectedRows.Count){Log-Event '请先选中设备。';return}
    $row=$deviceGrid.SelectedRows[0];$key=Get-DeviceKey ([string]$row.Cells['Mac'].Value)
    $dialog=New-Object Windows.Forms.Form;$dialog.Text='设备备注';$dialog.ClientSize=New-Object Drawing.Size(430,180);$dialog.StartPosition='CenterParent';$dialog.Font=$form.Font;$dialog.FormBorderStyle='FixedDialog';$dialog.MaximizeBox=$false;$dialog.MinimizeBox=$false
    $null=New-Label $dialog ('MAC：'+$row.Cells['Mac'].Value) 20 20 390 28
    $box=New-Object Windows.Forms.TextBox;$box.SetBounds(20,60,390,30);$box.MaxLength=64;$box.Text=[string]$script:deviceAliases[$key];$dialog.Controls.Add($box)
    $save=New-Button $dialog '保存备注' 20 110 140 {try{
        $next=$script:deviceAliases.Clone();if($box.Text.Trim()){$next[$key]=$box.Text.Trim()}else{$next.Remove($key)}
        Save-DeviceAliases $deviceAliasPath $next;$script:deviceAliases=$next;$script:deviceSignature='';$script:renderKey='';Render-Hotspot;$dialog.DialogResult='OK';$dialog.Close()
    }catch{Log-Event '备注保存失败，请检查长度或文件权限。' $true}}
    [void]$dialog.ShowDialog($form);$dialog.Dispose()
}
$null=New-Label $hotspotTab '热点配置来源' 28 24 800 36
$configurationInfo=New-Label $hotspotTab '正在读取 Windows 已保存的热点名称、频段和认证方式…' 28 74 820 72
$null=New-Label $hotspotTab '应用不会在启动时重置名称或密码。密码只在主动显示二维码时读取。' 28 150 820 48
$qrButton=New-Button $hotspotTab '显示连接二维码' 28 210 190 {Show-WifiQr}
$windowsSettings=New-Button $hotspotTab '编辑名称、密码和频段' 235 210 240 {Edit-Hotspot}
$null=New-Label $hotspotTab '共享源网卡（下次开启热点时使用）' 28 280 820 32
$uplink=New-Object Windows.Forms.ComboBox;$uplink.DropDownStyle='DropDownList';$uplink.DisplayMember='Name';$uplink.SetBounds(28,322,530,32);[void]$uplink.Items.Add([pscustomobject]@{Name='自动：使用 Windows 默认 Internet 连接';Value=''});$uplink.SelectedIndex=0;$hotspotTab.Controls.Add($uplink)
$uplinkLoad=New-Button $hotspotTab '发现可用连接' 580 320 150 {try{
    $data=Read-PrivateJson "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" ('-NoProfile -ExecutionPolicy Bypass -File "'+$provider+'" -Action Uplinks')
    $uplink.Items.Clear();[void]$uplink.Items.Add([pscustomobject]@{Name='自动：Windows 默认连接';Value=''})
    foreach($item in @($data.Profiles)){[void]$uplink.Items.Add([pscustomobject]@{Name=$item.Name+' · '+$item.Connectivity;Value=$item.Id})};Select-Value $uplink $script:uplinkId
}catch{Log-Event $_.Exception.Message $true}}
$uplinkSave=New-Button $hotspotTab '保存共享源' 28 375 180 {try{$script:uplinkId=[string]$uplink.SelectedItem.Value;[pscustomobject]@{uplinkId=$script:uplinkId}|ConvertTo-Json|Set-Content -LiteralPath $desktopPreferences -Encoding UTF8;Log-Event '共享源已保存。下次开启热点时应用；当前连接未切换。'}catch{Log-Event $_.Exception.Message $true}}
$null=New-Label $hotspotTab '此处设置 Windows 热点共享源；本机 DIRECT 出口仍由系统路由选择。' 28 430 820 48
if($script:uplinkId){[void]$uplink.Items.Add([pscustomobject]@{Name='已保存：'+$script:uplinkId;Value=$script:uplinkId});Select-Value $uplink $script:uplinkId}
foreach($page in @($overview,$gatewayTab,$settingsTab,$hotspotTab,$devicesTab,$diagnosticsTab)){$page.AutoScroll=$true}
function Apply-Layout {
    if(-not $deviceHost){return}
    $form.SuspendLayout()
    $width=$form.ClientSize.Width;$height=$form.ClientSize.Height
    $subheading.Width=$width-60
    $tabs.SetBounds(16,100,($width-32),($height-208));$notice.SetBounds(20,($height-100),($width-40),36)
    $updated.SetBounds(20,($height-48),([Math]::Max(190,$width-340)),24);$refresh.SetBounds(($width-302),($height-55),126,34);$hide.SetBounds(($width-164),($height-55),144,34)
    $pageWidth=$tabs.Width-8;$pageHeight=$tabs.Height-28
    $content=[Math]::Max(620,$tabs.Width-44);$stack=$content -lt 840
    if($stack){$serviceCard.SetBounds(12,16,$content,200);$hotspotCard.SetBounds(12,232,$content,200);$scope.SetBounds(18,450,($content-24),32);$scopeDetail.SetBounds(18,490,($content-24),54);$hotspotTraffic.SetBounds(18,550,($content-24),52);$metricPanel.SetBounds(12,610,$content,116);$overview.AutoScrollMinSize=New-Object Drawing.Size(0,750)}
    else{$cardWidth=[int](($content-16)/2);$serviceCard.SetBounds(12,16,$cardWidth,206);$hotspotCard.SetBounds((28+$cardWidth),16,$cardWidth,206);$scope.SetBounds(18,242,($content-24),32);$scopeDetail.SetBounds(18,280,($content-24),46);$hotspotTraffic.SetBounds(18,325,($content-24),28);$metricPanel.SetBounds(12,366,$content,116);$overview.AutoScrollMinSize=New-Object Drawing.Size(0,500)}
    foreach($pair in @(@($serviceCard,$serviceDetail),@($hotspotCard,$hotspotDetail))){$pair[1].Width=$pair[0].Width-40}
    for($i=0;$i -lt 4;$i++){$column=[int]($metricPanel.Width/4);$metricTitles[$i].SetBounds((16+$i*$column),16,($column-20),28);$metricLabels[$i].SetBounds((16+$i*$column),48,($column-20),40)}
    $deviceHost.SetBounds(20,146,([Math]::Max(300,$pageWidth-40)),([Math]::Max(120,$pageHeight-166)))
    foreach($page in @($settingsTab,$devicesTab,$hotspotTab,$gatewayTab,$diagnosticsTab)){
        foreach($label in @($page.Controls|Where-Object{$_ -is [Windows.Forms.Label]})){$label.Width=[Math]::Max(180,[Math]::Min([int]$label.Tag,$pageWidth-$label.Left-20))}
    }
    $comboWidth=[Math]::Max(280,$pageWidth-270);$mode.Width=$comboWidth;$preference.Width=$comboWidth;$endpoint.Width=$comboWidth
    $uplink.Width=[Math]::Max(280,$pageWidth-220);$uplinkLoad.Left=$uplink.Right+12
    $dnsServers.Width=[Math]::Max(320,$pageWidth-60)
    if($pageWidth -lt 760){$plainPreset.SetBounds(28,456,210,36);$dnsHint.Top=508}else{$plainPreset.SetBounds(465,412,210,36);$dnsHint.Top=462}
    $probeResult.Width=$pageWidth-48;$gatewayDiagnostics.Width=$pageWidth-48;$probeHost.Width=[Math]::Max(220,$pageWidth-420);$probeButton.Left=$probeHost.Right+16;$copyDiagnostics.Left=$probeButton.Right+12
    $allPhones.Left=[Math]::Min(560,$pageWidth-210);$phoneClient.Width=[Math]::Max(140,$allPhones.Left-$phoneClient.Left-12)
    $form.ResumeLayout($true)
}
$form.Add_Resize({Apply-Layout})
$form.Add_Shown({Apply-Layout})
Apply-Layout
function Save-Smoke {
    if($SmokeReport){$report=[pscustomobject]@{Running=($script:phase -eq 'running');ServiceState=$serviceState.Text;HotspotState=$hotspotState.Text;Hotspot=$script:hotspot;HotspotButton=$hotspotToggle.Text;TrafficDisplay=$hotspotTraffic.Text;TrafficSamples=$script:trafficObservations;ProxyStatisticsScope=$(if($script:gatewayLive){'Phone gateway'}else{'Local proxy only'});Results=$script:testResults;Capture=$script:gatewayLive;DnsProbe=$script:lastDnsProbe}
        $report|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $SmokeReport -Encoding UTF8
        $bitmap=New-Object Drawing.Bitmap($form.Width,$form.Height);$form.DrawToBitmap($bitmap,(New-Object Drawing.Rectangle(0,0,$form.Width,$form.Height)));$bitmap.Save([IO.Path]::ChangeExtension($SmokeReport,'.png'));$bitmap.Dispose()
    }
}
function Save-View([string]$Suffix){if($SmokeReport){$bitmap=New-Object Drawing.Bitmap($form.Width,$form.Height);$form.DrawToBitmap($bitmap,(New-Object Drawing.Rectangle(0,0,$form.Width,$form.Height)));$bitmap.Save([IO.Path]::ChangeExtension($SmokeReport,$Suffix+'.png'));$bitmap.Dispose()}}
function Test-Assert([bool]$Condition,[string]$Name){if(-not $Condition){throw ('UI test failed: '+$Name)};$script:testResults+=,$Name}
function Run-UiTest {
    if($script:testFailure -or $script:quitting){return}
    [pscustomobject]@{Step=$script:testStep;Phase=$script:phase;Hotspot=$script:hotspot;Error=$script:lastError;Job=$([bool]$script:job);Results=$script:testResults}|ConvertTo-Json -Depth 5|Set-Content -LiteralPath ($SmokeReport+'.progress') -Encoding UTF8
    if(((Get-Date)-$script:testStarted).TotalSeconds -gt 45){throw 'UI test timeout'}
    switch($script:testStep){
        0 {if($script:phase -eq 'running' -and $script:hotspot){
            Test-Assert ($hotspotToggle.Text -eq '关闭热点') 'initial hotspot reflects provider'
            Test-Assert ($phoneClient.Text -eq '10.42.0.1') 'device address matches actual gateway subnet'
            Test-Assert ($configurationInfo.Text -match '系统管理') 'missing optional hotspot properties are tolerated'
            Test-Assert ($scope.Text -match '未运行' -and $scope.Text -match '没有经过') 'local proxy running does not imply phone capture'
            Stop-LocalService;$script:testStep=1
        }}
        1 {if($script:phase -eq 'stopped'){Test-Assert ($serviceState.Text -eq '已停止') 'stop state refreshed';Start-LocalService;$script:testStep=2}}
        2 {if($script:phase -eq 'running' -and -not $script:job){Test-Assert ($serviceToggle.Text -eq '停止服务') 'restart state refreshed';Toggle-Hotspot;Test-Assert (-not $hotspotToggle.Enabled) 'pending toggle disables duplicate actions';$script:testStep=3}}
        3 {if(-not $script:pendingTarget -and $script:hotspot.After -eq 'Off'){
            if(-not $script:cooldownChecked){
                Test-Assert (-not $phoneClient.Text) 'old client is cleared when the network disappears'
                Test-Assert (-not $hotspotToggle.Enabled) 'cooldown prevents rapid hotspot switching';$script:cooldownChecked=$true
            }
            if($hotspotToggle.Enabled){Test-Assert ($hotspotState.Text -eq '已关闭' -and $hotspotToggle.Text -eq '开启热点') 'off completion refreshed';Toggle-Hotspot;$script:testStep=4}
        }}
        4 {if(-not $script:pendingTarget -and $script:hotspot.After -eq 'On' -and $hotspotToggle.Enabled){
            Test-Assert ($hotspotState.Text -eq '已开启') 'on completion refreshed';
            Select-Value $mode $(if($script:saved.proxy_mode -eq 'socks5'){'http'}else{'socks5'});Test-Assert ($apply.Enabled -and $endpoint.Enabled) 'unsaved mode updates apply and endpoint';Select-Value $mode ([string]$script:saved.proxy_mode);Test-Assert (-not $apply.Enabled -and $endpoint.Enabled -eq ($script:saved.proxy_mode -in @('http','socks5'))) 'reverting fields clears dirty state';
            Select-Value $mode 'http';Test-Assert ($protocolHint.Text -match '只承载 TCP') 'HTTP UDP limitation is displayed';Select-Value $mode ([string]$script:saved.proxy_mode)
            [IO.File]::WriteAllText(($TestProvider+'.state'),'external-off');$script:nextPoll=[DateTime]::MinValue;$script:testStep=5
        }}
        5 {if($script:hotspot.After -eq 'Off'){
            Test-Assert ($hotspotToggle.Text -eq '开启热点') 'external change detected';
            [IO.File]::WriteAllText(($TestProvider+'.state'),'fail');$script:nextPoll=[DateTime]::MinValue;$script:testStep=6
        }}
        6 {if(-not $script:hotspot -and $script:lastError){Test-Assert (-not $hotspotToggle.Enabled) 'query failure does not show false success';[IO.File]::WriteAllText(($TestProvider+'.state'),'On');$script:nextPoll=[DateTime]::MinValue;$script:testStep=7}}
        7 {if($script:hotspot -and $script:hotspot.After -eq 'On'){
            Test-Assert $hotspotToggle.Enabled 'refresh recovers after failure'
            $form.Size=New-Object Drawing.Size(740,620);Apply-Layout
            Test-Assert ($tabs.Right -le $form.ClientSize.Width -and $tabs.Bottom -lt $notice.Top) 'compact window keeps navigation and footer accessible';Save-View 'compact'
            $tabs.SelectedTab=$devicesTab;Apply-Layout
            Test-Assert ($emptyDevices.Parent -eq $deviceHost -and $deviceGrid.Parent -eq $deviceHost -and $deviceHost.Right -le $devicesTab.ClientSize.Width) 'device table and empty state share responsive container';Save-View 'devices'
            $form.Size=New-Object Drawing.Size(1040,780);$tabs.SelectedTab=$hotspotTab;Apply-Layout;Test-Assert ($tabs.TabPages.Contains($hotspotTab) -and $qrButton.Parent -eq $hotspotTab) 'hotspot settings page is attached and populated';Save-View 'hotspot'
            $fixtureQr=Read-PrivateJson $exe 'wifi-qr' '{"ssid":"Test hotspot","password":"dummy12345"}'
            Test-Assert ($fixtureQr.modules.Count -eq $fixtureQr.width*$fixtureQr.width) 'offline Wi-Fi QR output is a complete matrix'
            Test-Assert ($tabs.TabPages.Contains($diagnosticsTab)) 'diagnostics page is attached'
            $tabs.SelectedTab=$gatewayTab
            $oldDns=$dnsServers.Text;$savedDns=@($script:saved.dns_servers)-join ',';$dohPreset.PerformClick();Test-Assert ($dnsServers.Text -like 'https://*' -and (@($script:saved.dns_servers)-join ',') -eq $savedDns) 'DoH preset fills without saving configuration';$dnsServers.Text=$oldDns;Save-View 'dns'
            $tabs.SelectedTab=$settingsTab;Select-Value $mode 'http';Apply-Layout;Save-View 'proxy';Select-Value $mode ([string]$script:saved.proxy_mode)
            Log-Event ('Test log limit '+('x'*65000));Test-Assert ($eventLog.TextLength -le 60000) 'event log is bounded';Log-Event '界面验证完成。'
            $tabs.SelectedTab=$overview;Apply-Layout;Save-Smoke;$script:quitting=$true;Stop-LocalService;$script:testStep=8
        }}
    }
}
$timer=New-Object Windows.Forms.Timer;$timer.Interval=500
$timer.Add_Tick({try{
    if((Get-Date) -ge $script:nextLogCleanup){Remove-HistoricalRuntimeFiles -Directory $appDirectory;$script:nextLogCleanup=(Get-Date).AddMinutes(10)}
    Render-Service;Complete-HotspotJob;Render-Hotspot;Render-Gateway;Complete-DnsProbe;Render-Diagnostics
    if($script:hotspotAfterCaptureStop -and -not $script:gatewayLive -and -not(Test-Path -LiteralPath (Join-Path $appDirectory 'gateway-session.json')) -and -not $script:job){$action=$script:hotspotAfterCaptureStop;$script:hotspotAfterCaptureStop=$null;$script:pendingSince=Get-Date;Start-HotspotJob $action}
    if(-not $script:quitting -and -not $script:job -and (Get-Date) -ge $script:nextPoll){Start-HotspotJob;Render-Hotspot}
    $refresh.Enabled=$true
    if($UiTest){Run-UiTest}elseif($SmokeTest -and $script:phase -eq 'running' -and $script:hotspot -and ($script:trafficObservations -ge 2 -or -not $script:hotspot.Traffic)){
        if($ProbeSmoke){
            $tabs.SelectedTab=$diagnosticsTab;Apply-Layout
            if(-not $script:probeSmokeStarted){$script:probeSmokeStarted=$true;Start-DnsProbe}
            elseif(-not $script:dnsProbeJob){Test-Assert ([bool]$script:lastDnsProbe.ok) 'packaged DNS diagnostics probe succeeds';Save-View 'diagnostics';Save-Smoke;$script:quitting=$true;Stop-LocalService}
        }else{Save-Smoke;$script:quitting=$true;Stop-LocalService}
    }
    if($script:quitting -and -not $script:worker){
        if($script:quitSince -and (Test-Path -LiteralPath (Join-Path $appDirectory 'gateway-session.json'))){
            if(((Get-Date)-$script:quitSince).TotalSeconds -gt 30){
                $script:quitting=$false;$script:quitSince=$null;$form.Show();$form.Activate()
                Log-Event '接管清理尚未完成，请检查事件日志后重试停止。' $true
            }
        }else{$form.Close()}
    }
    if(($SmokeTest -or $UiTest) -and ((Get-Date)-$script:testStarted).TotalSeconds -gt 50){throw 'Desktop test timeout'}
}catch{Log-Event $_.Exception.Message $true;if($SmokeTest -or $UiTest){$script:testFailure=$_.Exception.Message;$script:quitting=$true;Stop-LocalService;if(-not $script:worker){$form.Close()}}}})
try{
    $script:saved=(Invoke-Core -Arguments @('config','show')).settings
    Select-Value $mode ([string]$script:saved.proxy_mode);Select-Value $preference ([string]$script:saved.ip_preference);$endpoint.Text=[string]$script:saved.proxy_endpoint
    $localPort.Value=[int]([regex]::Match([string]$script:saved.local_proxy_listen,':(\d+)$').Groups[1].Value)
    $dnsServers.Text=@($script:saved.dns_servers)-join ','
    $script:loading=$false;Update-Dirty;Start-LocalService;Start-HotspotJob;$timer.Start()
    [Windows.Forms.Application]::Run($form)
    if($script:testFailure){throw $script:testFailure}
    if(($SmokeTest -or $UiTest) -and $SmokeReport -and -not(Test-Path -LiteralPath $SmokeReport)){throw 'Desktop did not complete its test.'}
}finally{
    $timer.Stop()
    if($script:worker -and -not $script:worker.HasExited){[IO.File]::WriteAllText($stopFile,'stop');[void]$script:worker.WaitForExit(5000)}
    if($script:job){if(-not $script:job.Process.HasExited){$script:job.Process.Kill()};$script:job.Process.Dispose()}
    if($script:dnsProbeJob){if(-not $script:dnsProbeJob.Process.HasExited){$script:dnsProbeJob.Process.Kill()};$script:dnsProbeJob.Process.Dispose()}
    $icon.Visible=$false;$icon.Dispose();$menu.Dispose();$timer.Dispose();$form.Dispose();$mutex.ReleaseMutex();$mutex.Dispose()
}
