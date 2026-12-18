#Requires -Version 5.1
<#
    Test-HotspotProxy.ps1  v0.0.2
    只读诊断：检查移动热点状态、AP 地址、代理监听、防火墙规则、portproxy 表，
    并从本机对 AP:ProxyPort 做一次 HTTP CONNECT 探测。

    本脚本不修改任何系统状态:
      * 只用 Get-* cmdlet 与 netsh ... show (只读子命令)
      * 无 Set-/New-/Remove-/Add-/Delete- 操作
      * 不调用 StartTetheringAsync / StopTetheringAsync

    宿主说明: 热点状态读取依赖 WinRT，仅在 Windows PowerShell 5.1 可用；
              pwsh 7 下本次会标记该项 SKIP，其余检查照常。

    用法:  .\Test-HotspotProxy.ps1  [-ProxyPort 7890]  [-Ssid 'Example-Hotspot']
    退出码: 0 全通过 / 1 有 WARN 或 FAIL
#>
[CmdletBinding()]
param(
    [int]$ProxyPort = 7890,
    [string]$Ssid
)

$ErrorActionPreference = 'Continue'
$Script:ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$Script:StatePath = Join-Path $Script:ScriptDir '.hotspot-proxy-state.json'

$rows = New-Object System.Collections.ArrayList

function Add-Row {
    param([string]$Check, [string]$Status, [string]$Detail)
    $tag = switch ($Status) { 'PASS' { '[ OK ]' } 'WARN' { '[WARN]' } 'FAIL' { '[FAIL]' } default { '[INFO]' } }
    [void]$rows.Add([pscustomobject]@{ Tag = $tag; Check = $Check; Detail = $Detail; Status = $Status })
}

function Test-TcpConnect {
    param([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 4000, [string]$ConnectTo = 'www.gstatic.com:443')
    $r = [pscustomobject]@{ TcpOk = $false; ConnectOk = $false; StatusLine = ''; Error = '' }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { $r.Error = 'TCP 超时'; return $r }
        $client.EndConnect($iar); $r.TcpOk = $true
        $client.ReceiveTimeout = $TimeoutMs
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes("CONNECT $ConnectTo HTTP/1.1`r`nHost: $ConnectTo`r`n`r`n")
        $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        $buf = New-Object byte[] 256
        $read = $stream.Read($buf, 0, $buf.Length)
        if ($read -le 0) { $r.Error = '连接被关闭'; return $r }
        $r.StatusLine = (([System.Text.Encoding]::ASCII.GetString($buf, 0, $read)) -split "`r`n")[0]
        if ($r.StatusLine -match '^\s*HTTP/\d(\.\d)?\s+200\b') { $r.ConnectOk = $true } else { $r.Error = $r.StatusLine }
        return $r
    }
    catch { $r.Error = $_.Exception.GetBaseException().Message; return $r }
    finally { try { $client.Close() } catch { }; $client.Dispose() }
}

function Get-PortProxyTable {
    $netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
    $raw = & $netsh interface portproxy show v4tov4 2>&1
    $out = @()
    foreach ($line in @($raw)) {
        if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$') {
            $out += [pscustomobject]@{ ListenAddress = $Matches[1]; ListenPort = [int]$Matches[2]; ConnectAddress = $Matches[3]; ConnectPort = [int]$Matches[4] }
        }
    }
    return $out
}

Write-Host "Test-HotspotProxy.ps1 v0.0.2  (PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition))  只读检查"
Write-Host ''

# ---------------- 状态文件 ----------------
$state = $null
if (Test-Path -LiteralPath $Script:StatePath) {
    try { $state = Get-Content -LiteralPath $Script:StatePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { }
}
if ($state) {
    if ($state.ProxyPort) { $ProxyPort = [int]$state.ProxyPort }
    if ($state.Ssid) { $Ssid = $state.Ssid }
    Add-Row '状态文件' 'PASS' ".hotspot-proxy-state.json (v$($state.ScriptVersion), $($state.Timestamp))"
}
else {
    Add-Row '状态文件' 'WARN' '未找到 .hotspot-proxy-state.json，按参数默认值检查'
}

# ---------------- 1. 热点状态 (WinRT，仅 5.1) ----------------
$isDesktop = ($PSVersionTable.PSEdition -eq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5)
if (-not $isDesktop) {
    Add-Row '移动热点状态' 'SKIP' "需要 Windows PowerShell 5.1 才能读 WinRT；当前 $($PSVersionTable.PSEdition) $($PSVersionTable.PSVersion)"
    Add-Row 'SSID 匹配' 'SKIP' '同上'
}
else {
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop
        $cpType = [Windows.Networking.Connectivity.ConnectionProfile, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $netInfo = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $tmType = [type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime', $true)

        $tm = $null
        $mCur = $tmType.GetMethod('GetTetheringManagerForCurrentApp', [type[]]@())
        if ($mCur) { try { $tm = $mCur.Invoke($null, @()) } catch { } }
        if (-not $tm) {
            $prof = $netInfo::GetInternetConnectionProfile()
            if ($prof) { $tm = $tmType.GetMethod('CreateFromConnectionProfile', [type[]]@($cpType)).Invoke($null, @($prof.PSObject.BaseObject)) }
        }
        if (-not $tm) { Add-Row '移动热点状态' 'FAIL' '无法获取 TetheringManager' }
        else {
            $ts = $tm.TetheringOperationalState.ToString()
            $cc = $tm.ClientCount
            if ($ts -eq 'On') { Add-Row '移动热点状态' 'PASS' "On, 已连客户端=$cc" }
            else { Add-Row '移动热点状态' 'FAIL' "TetheringOperationalState=$ts" }
            try {
                $c = $tm.GetCurrentAccessPointConfiguration()
                if (-not $Ssid) { Add-Row 'SSID 匹配' 'SKIP' '未指定预期 SSID。' }
                elseif ($c) {
                    $ok = ($c.Ssid -eq $Ssid)
                    Add-Row 'SSID 匹配' ($(if ($ok) { 'PASS' } else { 'WARN' })) "实际 '$($c.Ssid)' (期望 '$Ssid')"
                }
            }
            catch { Add-Row 'SSID 匹配' 'WARN' "读取 AP 配置失败: $($_.Exception.Message)" }
        }
    }
    catch { Add-Row '移动热点状态' 'FAIL' "WinRT 调用失败: $($_.Exception.GetBaseException().Message)" }
}

# ---------------- 2. 依赖服务 ----------------
$svc = @()
foreach ($n in @('WlanSvc', 'IcsSvc')) {
    $s = Get-Service -Name $n -ErrorAction SilentlyContinue
    if ($s) { $svc += "$n=$($s.Status)" } else { $svc += "$n=Missing" }
}
$bad = $svc | Where-Object { $_ -notmatch '=Running' }
Add-Row '依赖服务' ($(if ($bad) { 'WARN' } else { 'PASS' })) ($svc -join ', ')

# ---------------- 3. AP 网卡 ----------------
$apIp = $null; $apIf = $null; $apName = $null
$nics = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)
$ap = $nics | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct*' -and $_.Status -eq 'Up' } | Select-Object -First 1
if (-not $ap) { $ap = $nics | Where-Object { $_.InterfaceDescription -like '*Wi-Fi Direct*' } | Select-Object -First 1 }
if ($ap) {
    $apIf = $ap.ifIndex; $apName = $ap.Name
    $a = Get-NetIPAddress -InterfaceIndex $ap.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1
    if ($a) { $apIp = $a.IPAddress; Add-Row 'AP 网卡/IPv4' 'PASS' "$apName ifIndex=$apIf  $apIp/24" }
    else { Add-Row 'AP 网卡/IPv4' 'FAIL' "$apName ifIndex=$apIf 无 IPv4" }
}
else { Add-Row 'AP 网卡/IPv4' 'FAIL' '未找到 Wi-Fi Direct 虚拟适配器' }

if ($state -and $state.ApIp -and $apIp -and $state.ApIp -ne $apIp) {
    Add-Row 'AP 地址一致性' 'WARN' "状态记录 $($state.ApIp)，实际 $apIp"
}

# ---------------- 4. 代理监听 ----------------
$lis = @(Get-NetTCPConnection -LocalPort $ProxyPort -State Listen -ErrorAction SilentlyContinue)
if ($lis.Count -gt 0) {
    $opid = ($lis | Select-Object -First 1).OwningProcess
    $proc = Get-Process -Id $opid -ErrorAction SilentlyContinue
    $pname = if ($proc) { "$($proc.ProcessName) (PID $opid)" } else { "PID $opid" }
    $wild = $lis | Where-Object { $_.LocalAddress -eq '0.0.0.0' -or $_.LocalAddress -eq '::' }
    if ($wild) { Add-Row "代理监听 :$ProxyPort" 'PASS' "LISTEN 通配地址, $pname" }
    else { Add-Row "代理监听 :$ProxyPort" 'WARN' "仅绑定 $(($lis | ForEach-Object { $_.LocalAddress }) -join '/')，热点网段可能不可达" }
}
else { Add-Row "代理监听 :$ProxyPort" 'FAIL' '无监听 (FlClash 未运行或 mixed-port 不同)' }

# ---------------- 5. 防火墙 ----------------
$fwName = if ($state -and $state.FirewallRuleName) { $state.FirewallRuleName } else { "HotspotProxy-TCP-$ProxyPort" }
$fw = Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue | Select-Object -First 1
if ($fw) {
    $en = $fw.Enabled.ToString()
    Add-Row '防火墙规则' ($(if ($en -eq 'True') { 'PASS' } else { 'WARN' })) "$fwName Enabled=$en Profile=$($fw.Profile) Action=$($fw.Action)"
}
else { Add-Row '防火墙规则' 'WARN' "$fwName 不存在 (热点客户端可能连不上 $ProxyPort)" }

# ---------------- 6. PortProxy ----------------
try {
    $pp = @(Get-PortProxyTable)
    if ($pp.Count -eq 0) { Add-Row 'PortProxy 表' 'INFO' '空' }
    else {
        $mine = $pp | Where-Object { $_.ConnectPort -eq $ProxyPort -and $_.ConnectAddress -eq '127.0.0.1' }
        $detail = ($pp | ForEach-Object { "$($_.ListenAddress):$($_.ListenPort)->$($_.ConnectAddress):$($_.ConnectPort)" }) -join '; '
        if ($mine.Count -gt 0) { Add-Row 'PortProxy 表' 'PASS' "$($mine.Count) 条指向本地 $ProxyPort | $detail" }
        else { Add-Row 'PortProxy 表' 'WARN' "有记录但无指向 127.0.0.1:$ProxyPort | $detail" }
    }
}
catch { Add-Row 'PortProxy 表' 'WARN' "读取失败: $($_.Exception.Message)" }

# ---------------- 7. 探测 ----------------
$p1 = Test-TcpConnect -TargetHost '127.0.0.1' -Port $ProxyPort
if ($p1.ConnectOk) { Add-Row 'CONNECT 127.0.0.1' 'PASS' $p1.StatusLine }
elseif ($p1.TcpOk) { Add-Row 'CONNECT 127.0.0.1' 'FAIL' "TCP 通但代理异常: $($p1.Error)" }
else { Add-Row 'CONNECT 127.0.0.1' 'FAIL' $p1.Error }

if ($apIp) {
    $p2 = Test-TcpConnect -TargetHost $apIp -Port $ProxyPort
    if ($p2.ConnectOk) { Add-Row "CONNECT $apIp" 'PASS' $p2.StatusLine }
    elseif ($p2.TcpOk) { Add-Row "CONNECT $apIp" 'WARN' "TCP 通但 CONNECT 异常: $($p2.Error)" }
    else { Add-Row "CONNECT $apIp" 'WARN' "连不上: $($p2.Error) (多半是防火墙)" }
}
else { Add-Row 'CONNECT (AP)' 'FAIL' '没有 AP 地址，跳过' }

# ---------------- 8. WinNat ----------------
$nat = Get-Service -Name 'WinNat' -ErrorAction SilentlyContinue
if ($nat) { Add-Row 'WinNat 服务' 'INFO' "状态=$($nat.Status) (本方案不依赖 New-NetNat)" }

# ---------------- 输出 ----------------
Write-Host ''
$w1 = 6
$w2 = ($rows | ForEach-Object { $_.Check.Length } | Measure-Object -Maximum).Maximum
Write-Host ('-' * ($w1 + $w2 + 28))
foreach ($r in $rows) { Write-Host ($r.Tag.PadRight($w1) + '  ' + $r.Check.PadRight($w2) + '  ' + $r.Detail) }
Write-Host ('-' * ($w1 + $w2 + 28))
Write-Host ''
$p = @($rows | Where-Object { $_.Status -eq 'PASS' }).Count
$w = @($rows | Where-Object { $_.Status -eq 'WARN' }).Count
$f = @($rows | Where-Object { $_.Status -eq 'FAIL' }).Count
Write-Host ("汇总: PASS={0}  WARN={1}  FAIL={2}  (共 {3} 项)" -f $p, $w, $f, $rows.Count)

if ($f -gt 0) { Write-Host '有 FAIL：先运行 .\Start-HotspotProxy.ps1 排查/开启热点。'; exit 1 }
elseif ($w -gt 0) { Write-Host '有 WARN：功能基本可用，按提示确认。'; exit 1 }
else { Write-Host '全部通过。'; exit 0 }
