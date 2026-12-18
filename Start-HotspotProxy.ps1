#Requires -Version 5.1
<#
    Start-HotspotProxy.ps1  v0.0.2
    在 Windows 11 (build 26200) 上启用"移动热点"(Wi-Fi Direct GO)，让热点客户端通过
    本机已运行的 FlClash / mihomo (mixed-port 7890) 上网。

    设计要点:
      * 热点用 WinRT NetworkOperatorTetheringManager 开启 (不是已废弃的 netsh hostednetwork)。
      * 不启动/不重启/不修改 FlClash，只使用它已经监听的端口。
      * 不做透明劫持：客户端必须显式设置 HTTP/HTTPS 代理。
        可选的 portproxy 只是把 AP:80 / AP:443 转发到本地代理端口，
        仅对"手动把目标指向 AP:80/443"的客户端有意义。

    语种/执行宿主说明 (重要):
      WinRT 互操作 (System.Runtime.WindowsRuntime / AsTask) 只在 Windows PowerShell 5.1
      下可用；PowerShell 7 没有 System.Runtime.WindowsRuntime，无法调用该管理器。
      本脚本会自动检测：若当前是 pwsh 7，自动用 powershell.exe 5.1 执行自身。

    用法:
      .\Start-HotspotProxy.ps1
      .\Start-HotspotProxy.ps1 -Ssid 'MyAP' -Passphrase $newPassword -ProxyPort 7890
      .\Start-HotspotProxy.ps1 -SkipPortProxy -Verbose

    回滚:  .\Stop-HotspotProxy.ps1
    诊断:  .\Test-HotspotProxy.ps1
#>
[CmdletBinding()]
param(
    [string]$Ssid,
    [string]$Passphrase,
    [ValidateRange(1,65535)][int]$ProxyPort = 7890,
    [switch]$SkipPortProxy,
    # 已由 5.1 宿主重入时使用，避免无限递推
    [switch]$WinRtHost,
    [switch]$PassphraseFromStdin
)

$ErrorActionPreference = 'Stop'
$Script:Version = '0.0.2'
$Script:ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$Script:StatePath = Join-Path $Script:ScriptDir '.hotspot-proxy-state.json'
$Script:RollbackPath = Join-Path $Script:ScriptDir '.hotspot-proxy-portproxy-rollback.txt'
$Script:FirewallRuleId = 'HotspotProxy-' + [guid]::NewGuid().ToString('N')
$Script:TetheringStartedByUs = $false
$Script:PortProxyAdded = New-Object System.Collections.ArrayList
$Script:FirewallRuleCreated = $false
$Script:FirewallRuleName = "HotspotProxy-TCP-$ProxyPort"
$Script:ApIp = $null
$Script:ApAdapterName = $null
$Script:ApIfIndex = $null
$Script:SsidActual = $Ssid

#region ---------- 输出辅助 ----------
function Write-Ok    { param([string]$m) Write-Host ("[ OK ] " + $m) }
function Write-Fail  { param([string]$m) Write-Host ("[FAIL] " + $m) }
function Write-Warn2 { param([string]$m) Write-Host ("[WARN] " + $m) }
function Write-Info  { param([string]$m) Write-Host ("[INFO] " + $m) }
function Write-Step  { param([string]$m) Write-Host ""; Write-Host ("=== " + $m + " ===") }

function Stop-Hard {
    param([string]$Message, [string]$Fix)
    Write-Fail $Message
    if ($Fix) { Write-Host ("       修复建议: " + $Fix) }
    throw "PRECHECK-FAIL: $Message"
}
#endregion

#region ---------- 宿主切换 (pwsh 7 -> 5.1) ----------
# WinRT 需要 System.Runtime.WindowsRuntime + AsTask，这两者只在 .NET Framework 宿主可用。
function Test-WinRtHost {
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5) { return $true }
    return $false
}

if ($PassphraseFromStdin) {
    if (-not $WinRtHost) { throw '内部参数无效。' }
    $Passphrase = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadLine()))
}
$changePassword = $PassphraseFromStdin -or $PSBoundParameters.ContainsKey('Passphrase')
if ($changePassword -and ($Passphrase.Length -lt 8 -or $Passphrase.Length -gt 63 -or $Passphrase -match '[^\x20-\x7e]')) {
    throw '密码必须是 8 至 63 个可打印 ASCII 字符。'
}
if (-not $WinRtHost -and -not (Test-WinRtHost)) {
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps51)) {
        Write-Fail "当前宿主是 $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)，且找不到 $ps51"
        exit 1
    }
    Write-Info "当前宿主为 PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))。"
    Write-Info "WinRT 移动热点 API 需要 Windows PowerShell 5.1，转为调用: $ps51"
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ($PSCommandPath), '-WinRtHost',
        '-ProxyPort', "$ProxyPort")
    if ($Ssid) { $argList += @('-Ssid', $Ssid) }
    if ($SkipPortProxy) { $argList += '-SkipPortProxy' }
    if ($VerbosePreference -ne 'SilentlyContinue') { $argList += '-Verbose' }
    if ($changePassword) {
        $argList += '-PassphraseFromStdin'
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Passphrase)) | & $ps51 @argList
    } else { & $ps51 @argList }
    exit $LASTEXITCODE
}
#endregion

#region ---------- WinRT 互操作 ----------
function Initialize-WinRt {
    if ($Script:WinRtReady) { return }
    Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop

    # AsTask(IAsyncAction) —— ConfigureAccessPointAsync / 无返回值的操作
    $action = $null
    # AsTask<TResult>(IAsyncOperation<TResult>) —— StartTetheringAsync / StopTetheringAsync
    $operation = $null
    foreach ($m in [System.WindowsRuntimeSystemExtensions].GetMethods()) {
        if ($m.Name -ne 'AsTask') { continue }
        $ps = $m.GetParameters()
        if ($ps.Count -ne 1) { continue }
        $pt = $ps[0].ParameterType
        if (-not $m.IsGenericMethod) {
            if (-not $action -and $pt.FullName -eq 'Windows.Foundation.IAsyncAction') { $action = $m }
        }
        else {
            if (-not $operation -and $pt.IsGenericType -and
                $pt.GetGenericTypeDefinition().FullName -eq 'Windows.Foundation.IAsyncOperation`1') { $operation = $m }
        }
    }
    if (-not $action) { throw '找不到 AsTask(IAsyncAction)，System.Runtime.WindowsRuntime 异常。' }
    if (-not $operation) { throw '找不到 AsTask<TResult>(IAsyncOperation<TResult>)，System.Runtime.WindowsRuntime 异常。' }
    $Script:AsTaskAction = $action
    $Script:AsTaskOperation = $operation

    # 预取常用 WinRT 类型 (按程序集限定名，避免类型加速器问题)
    $Script:CpType = [Windows.Networking.Connectivity.ConnectionProfile, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    $Script:NetInfoType = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    $Script:NaType = [Windows.Networking.Connectivity.NetworkAdapter, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
    $Script:TmType = [type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime', $true)
    if (-not $Script:TmType) { throw '无法解析 NetworkOperatorTetheringManager 类型。' }
    $Script:WinRtReady = $true
}

function Get-TetheringManager {
    <#  适配新老 WinRT 界面:
        新版本有 GetTetheringManagerForCurrentApp()；
        本机 26200 只暴露 CreateFromConnectionProfile(ConnectionProfile)。
        两条都试，谁成功用谁。  #>
    Initialize-WinRt

    # 路径 A: GetTetheringManagerForCurrentApp
    $m = $Script:TmType.GetMethod('GetTetheringManagerForCurrentApp', [type[]]@())
    if ($m) {
        try {
            $tm = $m.Invoke($null, @())
            if ($tm) { Write-Info '使用 GetTetheringManagerForCurrentApp() 获取管理器。'; return $tm }
        }
        catch { Write-Warn2 "GetTetheringManagerForCurrentApp 失败: $($_.Exception.GetBaseException().Message)" }
    }

    # 路径 B: CreateFromConnectionProfile
    $prof = $Script:NetInfoType::GetInternetConnectionProfile()
    if (-not $prof) { throw '没有 Internet 连接配置文件 (WLAN 未连接上游？)。' }
    Write-Info "上游连接配置文件: '$($prof.ProfileName)'"
    $create = $Script:TmType.GetMethod('CreateFromConnectionProfile', [type[]]@($Script:CpType))
    if (-not $create) { throw '既无 GetTetheringManagerForCurrentApp，也无 CreateFromConnectionProfile(ConnectionProfile)。' }
    return $create.Invoke($null, @($prof.PSObject.BaseObject))
}

function Invoke-IAsyncAction {
    <#  ConfigureAccessPointAsync 是 IAsyncAction (非泛型)  #>
    param([Parameter(Mandatory)]$Operation)
    Initialize-WinRt
    $task = $Script:AsTaskAction.Invoke($null, @($Operation))
    try { $task.Wait(-1) | Out-Null } catch { throw ($_.Exception.GetBaseException().Message) }
    return $null
}

function Invoke-IAsyncOperation {
    <#  StartTetheringAsync/StopTetheringAsync 返回 IAsyncOperation<NetworkOperatorTetheringOperationResult>。
        对象在 PowerShell 里是 System.__ComObject，GenericTypeArguments 不可用，
        因此按候选返回类型逐个尝试 AsTask<TResult>。  #>
    param([Parameter(Mandatory)]$Operation, [Parameter(Mandatory)][string]$MethodName)
    Initialize-WinRt

    $candidates = @()
    $rt = $Script:TmType.GetMethod($MethodName, [type[]]@()).ReturnType
    if ($rt -and $rt.IsGenericType) { $candidates += $rt.GetGenericArguments()[0] }
    try {
        $rop = [type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime', $false)
        if ($rop -and -not ($candidates -contains $rop)) { $candidates += $rop }
    }
    catch { }
    $candidates += [object]

    foreach ($c in $candidates) {
        try {
            $m = $Script:AsTaskOperation.MakeGenericMethod($c)
            $task = $m.Invoke($null, @($Operation))
            $task.Wait(-1) | Out-Null
            return $task
        }
        catch {
            $msg = $_.Exception.GetBaseException().Message
            if ($msg -match 'cannot be converted|不能转换|InvalidCast') { continue }
            throw $msg
        }
    }
    throw "无法把 IAsyncOperation 适配为 Task (方法 $MethodName)。"
}
#endregion

#region ---------- 网络探测 ----------
function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Adapters { return @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue) }

function Find-ApAdapter {
    $cand = @(Get-Adapters | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct*' -and $_.Status -eq 'Up' })
    if ($cand.Count -eq 1) { return $cand[0] }
}

function Get-ApIPv4 {
    param($Adapter)
    if (-not $Adapter) { return $null }
    $a = @(Get-NetIPAddress -InterfaceIndex $Adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.PrefixLength -eq 24 -and $_.AddressState -eq 'Preferred' })
    if ($a.Count -eq 1) { return $a[0].IPAddress }
    return $null
}

function Test-TcpConnect {
    <#  HTTP CONNECT 探针。Loose 模式只验证 TCP 可达。  #>
    param(
        [Parameter(Mandatory)][string]$TargetHost,
        [Parameter(Mandatory)][int]$Port,
        [int]$TimeoutMs = 5000,
        [string]$ConnectTo = 'www.gstatic.com:443',
        [switch]$Loose
    )
    $r = [pscustomobject]@{ TargetHost = $TargetHost; Port = $Port; TcpOk = $false; ConnectOk = $false; StatusLine = ''; Error = '' }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { $r.Error = "TCP 超时 (${TimeoutMs}ms)"; return $r }
        $client.EndConnect($iar)
        $r.TcpOk = $true
        if ($Loose) { $r.ConnectOk = $true; return $r }

        $client.ReceiveTimeout = $TimeoutMs
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes("CONNECT $ConnectTo HTTP/1.1`r`nHost: $ConnectTo`r`n`r`n")
        $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        $buf = New-Object byte[] 256
        $read = $stream.Read($buf, 0, $buf.Length)
        if ($read -le 0) { $r.Error = '对端关闭连接'; return $r }
        $r.StatusLine = (([System.Text.Encoding]::ASCII.GetString($buf, 0, $read)) -split "`r`n")[0]
        if ($r.StatusLine -match '^\s*HTTP/\d(\.\d)?\s+200\b') { $r.ConnectOk = $true }
        else { $r.Error = "CONNECT 未返回 200: $($r.StatusLine)" }
        return $r
    }
    catch { $r.Error = $_.Exception.GetBaseException().Message; return $r }
    finally { try { $client.Close() } catch { }; $client.Dispose() }
}
#endregion

#region ---------- netsh / 防火墙 ----------
function Invoke-Netsh {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $exe = Join-Path $env:SystemRoot 'System32\netsh.exe'
    $cmdText = 'netsh ' + ($Arguments -join ' ')
    Write-Host ("       >> " + $cmdText)
    $out = & $exe @Arguments 2>&1
    $code = $LASTEXITCODE
    foreach ($l in @($out)) { Write-Host ("          " + $l) }
    Write-Host ("          exit code: $code")
    return [pscustomobject]@{ ExitCode = $code; Output = (@($out) -join "`n") }
}

function Get-PortProxyTable {
    $exe = Join-Path $env:SystemRoot 'System32\netsh.exe'
    $raw = & $exe interface portproxy show v4tov4 2>&1
    $rows = @()
    foreach ($line in @($raw)) {
        if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$') {
            $rows += [pscustomobject]@{ ListenAddress = $Matches[1]; ListenPort = [int]$Matches[2]; ConnectAddress = $Matches[3]; ConnectPort = [int]$Matches[4] }
        }
    }
    return $rows
}
#endregion

#region ---------- 主流程 ----------
$exitCode = 0
try {
    Write-Host "Start-HotspotProxy.ps1 v$($Script:Version)  (PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition))"
    Write-Host "脚本目录: $($Script:ScriptDir)"

    # ---------------- 1. 提权 ----------------
    Write-Step '1/9 管理员权限'
    if (-not (Test-IsAdmin)) {
        Stop-Hard '当前进程不是管理员。' '以管理员身份重新打开 PowerShell 再运行。'
    }
    Write-Ok '具有管理员权限。'

    Write-Step '2/9 Windows 上游网络与 Internet'
    Initialize-WinRt
    $profile = $Script:NetInfoType::GetInternetConnectionProfile()
    if (-not $profile.NetworkAdapter) { Stop-Hard 'Windows 没有可用的上游连接。' '请先连接网络。' }
    $wlan = Get-Adapters | Where-Object { ($_.InterfaceGuid -as [guid]) -eq $profile.NetworkAdapter.NetworkAdapterId } | Select-Object -First 1
    if (-not $wlan) {
        $names = (Get-Adapters | Select-Object -ExpandProperty Name) -join ', '
        Stop-Hard '找不到当前 Internet 连接对应的网卡。' "现有适配器: $names"
    }
    $Script:WlanAdapterName = $wlan.Name
    if ($wlan.Status -ne 'Up') { Stop-Hard "适配器 '$($Script:WlanAdapterName)' 状态=$($wlan.Status)，不是 Up。" '先连上上游 Wi-Fi。' }
    $wlanIp = (Get-NetIPAddress -InterfaceIndex $wlan.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
    Write-Ok "适配器 '$($Script:WlanAdapterName)' Up, ifIndex=$($wlan.ifIndex), IPv4=$wlanIp"

    if (-not $wlanIp) { Stop-Hard 'WLAN 没有 IPv4 地址。' '重新连接上游 Wi-Fi 获取 DHCP 地址。' }

    $route = Get-NetRoute -InterfaceIndex $wlan.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Sort-Object RouteMetric | Select-Object -First 1
    if (-not $route) { Stop-Hard "适配器 '$($Script:WlanAdapterName)' 上没有默认 IPv4 路由 (无 Internet)。" '检查上游 Wi-Fi 是否给出网关。' }
    Write-Ok "默认路由: 0.0.0.0/0 -> $($route.NextHop) (metric $($route.RouteMetric))"
    $dns = Resolve-DnsName -Name 'www.gstatic.com' -Type A -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($dns) { Write-Ok "DNS 正常 (www.gstatic.com -> $($dns.IPAddress))" } else { Write-Warn2 'DNS 解析失败，继续。' }

    # ---------------- 3. 代理监听 ----------------
    Write-Step "3/9 本地代理监听 :$ProxyPort"
    $lis = @(Get-NetTCPConnection -LocalPort $ProxyPort -State Listen -ErrorAction SilentlyContinue)
    if ($lis.Count -eq 0) {
        Stop-Hard "端口 $ProxyPort 没有监听。" "先启动 FlClash 并确认 mixed-port=$ProxyPort；本脚本不启动它。"
    }
    $ownerPid = ($lis | Select-Object -First 1).OwningProcess
    $owner = Get-Process -Id $ownerPid -ErrorAction SilentlyContinue
    $addrs = ($lis | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', '
    if ($owner) { Write-Ok "监听中 ($addrs)，属主: $($owner.ProcessName) (PID $ownerPid)" }
    else { Write-Warn2 "监听中 ($addrs)，属主不可读 (PID $ownerPid)" }
    $wild = $lis | Where-Object { $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::' }
    if ($wild) { Write-Ok '监听含通配地址 (0.0.0.0 / ::)，热点网段可访问。' }
    else { Write-Warn2 '监听不含通配地址，热点客户端可能连不上 (检查 FlClash allow-lan)。' }

    # ---------------- 4. CONNECT 探测 ----------------
    Write-Step '4/9 代理功能探测 (HTTP CONNECT)'
    $p1 = Test-TcpConnect -TargetHost '127.0.0.1' -Port $ProxyPort
    if (-not $p1.TcpOk) { Stop-Hard "连不上 127.0.0.1:$ProxyPort : $($p1.Error)" '检查 FlClash 是否在运行。' }
    if (-not $p1.ConnectOk) { Stop-Hard "端口 $ProxyPort 不是可用 HTTP 代理: $($p1.Error)" '确认 7890 是 mixed-port 而不是 socks-only。' }
    Write-Ok "CONNECT 127.0.0.1:$ProxyPort -> $($p1.StatusLine)"

    # ---------------- 5. 开启热点 ----------------
    Write-Step '5/9 启用 Windows 移动热点 (Wi-Fi Direct)'
    Initialize-WinRt
    $tm = Get-TetheringManager
    $state0 = $tm.TetheringOperationalState.ToString()
    Write-Info "当前 TetheringOperationalState: $state0"

    if ($state0 -eq 'On') {
        $Script:SsidActual = $tm.GetCurrentAccessPointConfiguration().Ssid
        Write-Ok '移动热点已开启，沿用现有热点 (不记为本脚本启动)。'
    }
    else {
        $cfg = $tm.GetCurrentAccessPointConfiguration()
        if ($Ssid -or $changePassword) {
            if ($Ssid) { $cfg.Ssid = $Ssid }
            if ($changePassword) { $cfg.Passphrase = $Passphrase }
            Invoke-IAsyncAction -Operation $tm.ConfigureAccessPointAsync($cfg)
            $cfg = $tm.GetCurrentAccessPointConfiguration()
            if (($Ssid -and $cfg.Ssid -cne $Ssid) -or ($changePassword -and $cfg.Passphrase -cne $Passphrase)) {
                throw 'Windows 未保存所请求的热点配置，已取消启动。'
            }
        }
        $Script:SsidActual = $cfg.Ssid

        # 5b. 启动
        $task = Invoke-IAsyncOperation -Operation $tm.StartTetheringAsync() -MethodName 'StartTetheringAsync'
        $Script:TetheringStartedByUs = $true
        $res = $null
        try { $res = $task.Result } catch { }
        if ($res) {
            $st = $res.Status.ToString()
            Write-Info "StartTetheringAsync 返回: $st"
            switch ($st) {
                'Success' { Write-Ok '热点启动成功。' }
                'NetworkLimited' { Write-Warn2 '上游被判为受限网络，热点已开，继续。' }
                'WiFiHardwareOff' { Stop-Hard 'Wi-Fi 硬件关闭，无法开热点。' '打开物理 Wi-Fi 开关/关闭飞行模式。' }
                'DisabledByGroupPolicy' { Stop-Hard '移动热点被组策略禁用。' '检查 Network Connections 相关组策略。' }
                'RadioNotAvailable' { Stop-Hard '无线无线电不可用。' '确认 WLAN 适配器未被禁用。' }
                default { Write-Warn2 "非 Success 状态: $st ($($res.AdditionalErrorMessage))" }
            }
        }
    }

    $deadline = (Get-Date).AddSeconds(10)
    while ($tm.TetheringOperationalState.ToString() -ne 'On' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    Write-Info "TetheringOperationalState: $($tm.TetheringOperationalState)"
    if ($tm.TetheringOperationalState.ToString() -ne 'On') { Write-Warn2 '热点未进入 On，仍尝试识别 AP 网卡。' }

    # ---------------- 6. 等 AP IPv4 ----------------
    Write-Step '6/9 识别 AP 网卡并等待 IPv4'
    $apAdapter = $null; $apIp = $null
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
        $apAdapter = Find-ApAdapter
        if ($apAdapter) { $apIp = Get-ApIPv4 -Adapter $apAdapter }
        if ($apIp) { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $apAdapter) { Stop-Hard '找不到 Wi-Fi Direct 虚拟适配器。' '设备管理器里确认 Microsoft Wi-Fi Direct Virtual Adapter 已启用。' }
    if (-not $apIp) { Stop-Hard "AP 网卡 '$($apAdapter.Name)' 20 秒内没有 IPv4。" '手动开关一次移动热点后再试。' }
    Write-Ok "AP 网卡: $($apAdapter.Name)  ifIndex=$($apAdapter.ifIndex)  IPv4=$apIp/24"
    if ($apIp -ne '192.168.137.1') { Write-Warn2 "AP 地址不是预期的 192.168.137.1，后续按实际 $apIp 处理。" }
    $Script:ApIp = $apIp; $Script:ApAdapterName = $apAdapter.Name; $Script:ApIfIndex = $apAdapter.ifIndex

    # ---------------- 7. 从 AP 侧验证 ----------------
    Write-Step "7/9 从热点网段验证代理 (${apIp}:$ProxyPort)"
    $p2 = Test-TcpConnect -TargetHost $apIp -Port $ProxyPort
    if ($p2.ConnectOk) { Write-Ok "CONNECT ${apIp}:$ProxyPort -> $($p2.StatusLine)" }
    elseif ($p2.TcpOk) { Write-Warn2 "TCP 通但 CONNECT 异常: $($p2.Error)" }
    else { Write-Warn2 "连不上 ${apIp}:$ProxyPort : $($p2.Error)" }

    # ---------------- 8. 防火墙 ----------------
    Write-Step "8/9 Windows 防火墙 (规则 $($Script:FirewallRuleName))"
    $rule = Get-NetFirewallRule -DisplayName $Script:FirewallRuleName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($rule) { Write-Ok "规则已存在: $($Script:FirewallRuleName) (Enabled=$($rule.Enabled), Profile=$($rule.Profile))" }
    else { Write-Info '规则不存在。' }

    if ($rule) {
        Write-Info '保留同名已有规则，未修改其权限或所有权。'
    } else {
        $subnet = ($apIp.Split('.')[0..2] -join '.') + '.0/24'
        try {
            New-NetFirewallRule -Name $Script:FirewallRuleId -DisplayName $Script:FirewallRuleName `
                -Description "Allow hotspot clients to reach local proxy port $ProxyPort (Start-HotspotProxy.ps1)" `
                -Direction Inbound -Action Allow -Protocol TCP -LocalPort $ProxyPort -Profile Private, Public `
                -InterfaceAlias $apAdapter.Name -LocalAddress $apIp -RemoteAddress $subnet -ErrorAction Stop | Out-Null
            $Script:FirewallRuleCreated = $true
            Write-Ok "仅在热点接口放行 $subnet 到 ${apIp}:$ProxyPort"
        }
        catch { Write-Warn2 "防火墙操作失败: $($_.Exception.Message)" }
    }
    # ---------------- 9. PortProxy ----------------
    Write-Step '9/9 PortProxy (可选)'
    Write-Info '说明: PortProxy 只把 本机 AP-IP:80 / AP-IP:443 转发到 127.0.0.1:' + $ProxyPort + '。'
    Write-Info '      仅对"手动把目标写成 http(s)://AP:80 (或 AP:443)"的客户端有效；'
    Write-Info '      HTTPS 走 443 时是把明文字节转给 HTTP 代理端口，并非透明劫持。'
    Write-Info '      正确做法仍是让客户端把 AP:' + $ProxyPort + ' 填成 HTTP/HTTPS 代理。'

    if ($SkipPortProxy) {
        Write-Info '-SkipPortProxy 已指定，跳过。'
    }
    else {
        $exe = Join-Path $env:SystemRoot 'System32\netsh.exe'
        $current = & $exe interface portproxy show v4tov4 2>&1
        $header = "# Start-HotspotProxy.ps1 v$($Script:Version) rollback snapshot`r`n# timestamp: $(Get-Date -Format o)`r`n# 原始 netsh interface portproxy show v4tov4:`r`n"
        Set-Content -LiteralPath $Script:RollbackPath -Value ($header + ((@($current)) -join "`r`n")) -Encoding UTF8
        Write-Ok "已保存回滚快照: $($Script:RollbackPath)"

        $existing = Get-PortProxyTable
        foreach ($lp in @(80, 443)) {
            $dup = $existing | Where-Object {
                $_.ListenAddress -eq $apIp -and $_.ListenPort -eq $lp -and
                $_.ConnectAddress -eq '127.0.0.1' -and $_.ConnectPort -eq $ProxyPort
            } | Select-Object -First 1
            if ($dup) { Write-Ok "已存在: ${apIp}:$lp -> 127.0.0.1:$ProxyPort (跳过)"; continue }

            $r = Invoke-Netsh -Arguments @('interface', 'portproxy', 'add', 'v4tov4',
                "listenaddress=$apIp", "listenport=$lp", 'connectaddress=127.0.0.1', "connectport=$ProxyPort", 'protocol=tcp')
            if ($r.ExitCode -eq 0) {
                [void]$Script:PortProxyAdded.Add([pscustomobject]@{ ListenAddress = $apIp; ListenPort = $lp; ConnectAddress = '127.0.0.1'; ConnectPort = $ProxyPort; Protocol = 'tcp' })
                Write-Ok "已添加: ${apIp}:$lp -> 127.0.0.1:$ProxyPort"
            }
            else {
                Write-Warn2 "添加失败 (exit $($r.ExitCode))。若提示服务未启动: Start-Service iphlpsvc"
            }
        }
    }

    # ---------------- CLIENT CONFIG ----------------
    Write-Host ''
    Write-Host '################ CLIENT CONFIG ################'
    Write-Host ''
    Write-Host "  SSID        : $($Script:SsidActual)"
    Write-Host '  Passphrase  : 请在 Windows 设置 > 移动热点中查看'
    Write-Host "  AP gateway  : $apIp"
    Write-Host "  Proxy host  : $apIp"
    Write-Host "  Proxy port  : $ProxyPort"
    Write-Host "  HTTP  proxy : http://${apIp}:$ProxyPort"
    Write-Host "  SOCKS5      : socks5://${apIp}:$ProxyPort   (mixed-port 同时支持)"
    Write-Host ''
    Write-Host ' --- iOS / iPadOS ---'
    Write-Host "  设置 > 无线局域网 > 点 $($Script:SsidActual) 右侧 (i) > 配置代理 > 手动"
    Write-Host "  服务器: $apIp   端口: $ProxyPort   鉴定: 关"
    Write-Host '  系统级生效，覆盖 Safari 与多数 App。'
    Write-Host ''
    Write-Host ' --- Android ---'
    Write-Host '  设置 > WLAN > 长按 SSID > 修改网络 > 高级选项 > 代理: 手动'
    Write-Host "  主机名: $apIp   端口: $ProxyPort"
    Write-Host '  !! 大量 Android App 会忽略 Wi-Fi 代理设置 (OkHttp 自定义 / 银行 / 直播 / 游戏)。'
    Write-Host '     需要 App 级代理，把本热点 AP 当作 HTTP 上游:'
    Write-Host "       Clash for Android : 配置 > 覆写 > 添加 Proxy -> http://${apIp}:$ProxyPort"
    Write-Host "       v2sing-box / SFA  : outbound { type: ""http"", server: ""$apIp"", port: $ProxyPort }"
    Write-Host "       NekoBox           : 新建 http 出站 $apIp`:$ProxyPort -> 设为首选"
    Write-Host ''
    Write-Host ' --- Windows ---'
    Write-Host "  设置 > 网络和 Internet > 代理 > 手动设置 > 地址 $apIp 端口 $ProxyPort"
    Write-Host "  netsh winhttp set proxy ${apIp}:$ProxyPort   (仅系统级，浏览器需单独设置)"
    Write-Host '  PowerShell 临时:  $env:HTTPS_PROXY="' + "http://${apIp}:$ProxyPort" + '"'
    Write-Host ''
    Write-Host "  [注意] 有 PortProxy 时也可把 http 目标写成 http://${apIp}:80；"
    Write-Host "         但 HTTPS 站点仍必须走 ${apIp}:$ProxyPort 的代理模式，这不是透明代理。"
    Write-Host '###############################################'
    Write-Host ''

    # ---------------- 状态文件 ----------------
    $state = [pscustomobject]@{
        ScriptVersion        = $Script:Version
        Timestamp            = (Get-Date).ToString('o')
        Ssid                 = $Script:SsidActual
        ApIp                 = $apIp
        ApAdapterName        = $Script:ApAdapterName
        IfIndex              = $Script:ApIfIndex
        ProxyPort            = $ProxyPort
        TetheringStartedByUs = $Script:TetheringStartedByUs
        TetheringState       = $tm.TetheringOperationalState.ToString()
        PortProxyRules       = @($Script:PortProxyAdded)
        FirewallRuleName     = $Script:FirewallRuleName
        FirewallRuleId       = $Script:FirewallRuleId
        FirewallRuleCreated  = $Script:FirewallRuleCreated
        RollbackFile         = $Script:RollbackPath
    }
    $state | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Script:StatePath -Encoding UTF8
    Write-Ok "状态已写入: $($Script:StatePath)"
    Write-Host ''
    Write-Ok '全部完成。回滚: .\Stop-HotspotProxy.ps1'
}
catch {
    Write-Host ''
    Write-Fail ("执行中断: " + $_.Exception.GetBaseException().Message)
    $exitCode = 1
}

if ($exitCode -ne 0) { exit $exitCode }
#endregion
