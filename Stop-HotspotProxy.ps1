#Requires -Version 5.1
<#
    Stop-HotspotProxy.ps1  v0.0.2
    精确回滚 Start-HotspotProxy.ps1 的改动，只回滚状态文件里记录的内容。

    会做:
      1. 删除 state 记录的 portproxy 规则 (四项完全匹配才删)
      2. 删除 state 记录的防火墙规则 (仅当确实由本脚本创建)
      3. 仅当 state.TetheringStartedByUs = true 时关闭移动热点

    绝不会: 结束 FlClash / mihomo；禁用或重置网卡；netsh winsock reset；
            删除别人的 portproxy 或防火墙规则。

    宿主说明: 关闭热点需要 WinRT，只有 Windows PowerShell 5.1 可用；
              pwsh 7 下自动转 5.1 执行。portproxy/防火墙部分与宿, 无关。

    用法:  .\Stop-HotspotProxy.ps1  [-WhatIf]  [-Force]
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$Force,
    [switch]$WinRtHost
)

$ErrorActionPreference = 'Stop'
$Script:Version = '0.0.2'
$Script:ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$Script:StatePath = Join-Path $Script:ScriptDir '.hotspot-proxy-state.json'

function Write-Ok    { param([string]$m) Write-Host ("[ OK ] " + $m) }
function Write-Fail  { param([string]$m) Write-Host ("[FAIL] " + $m) }
function Write-Warn2 { param([string]$m) Write-Host ("[WARN] " + $m) }
function Write-Info  { param([string]$m) Write-Host ("[INFO] " + $m) }
function Write-Skip  { param([string]$m) Write-Host ("[SKIP] " + $m) }
function Write-Step  { param([string]$m) Write-Host ""; Write-Host ("=== " + $m + " ===") }

# ---------------- 宿主切换 (仅当需要关热点时) ----------------
function Test-NeedsWinRtHost {
    if ($WinRtHost) { return $false }
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5) { return $false }
    if (-not (Test-Path -LiteralPath $Script:StatePath)) { return $false }
    try {
        $s = Get-Content -LiteralPath $Script:StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
        return [bool]$s.TetheringStartedByUs
    }
    catch { return $false }
}

if (Test-NeedsWinRtHost) {
    $ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps51) {
        Write-Info "当前宿主 PowerShell $($PSVersionTable.PSVersion)，关闭热点需要 Windows PowerShell 5.1，转为调用。"
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-WinRtHost')
        if ($Force) { $argList += '-Force' }
        if ($WhatIfPreference) { $argList += '-WhatIf' }
        if ($PSBoundParameters['Confirm']) { $argList += '-Confirm' }
        & $ps51 @argList
        exit $LASTEXITCODE
    }
}

$netsh = Join-Path $env:SystemRoot 'System32\netsh.exe'
$did = 0
$skipped = 0

Write-Host "Stop-HotspotProxy.ps1 v$($Script:Version)  (PowerShell $($PSVersionTable.PSVersion) $($PSVersionTable.PSEdition))"

# ---------------- 1. 状态文件 ----------------
Write-Step '1/4 读取状态文件'
if (-not (Test-Path -LiteralPath $Script:StatePath)) {
    Write-Warn2 "状态文件不存在: $($Script:StatePath)"
    Write-Skip '没有可回滚的记录，未做任何改动。'
    exit 0
}
try { $state = Get-Content -LiteralPath $Script:StatePath -Raw -Encoding UTF8 | ConvertFrom-Json }
catch { Write-Fail "状态文件无法解析: $($_.Exception.Message)"; exit 1 }

Write-Ok "已读取 (时间 $($state.Timestamp), 版本 $($state.ScriptVersion))"
Write-Info "SSID='$($state.Ssid)'  AP=$($state.ApIp)  ProxyPort=$($state.ProxyPort)  本脚本启动热点=$($state.TetheringStartedByUs)"

# ---------------- 2. PortProxy ----------------
Write-Step '2/4 回滚 PortProxy'
$rules = @()
if ($state.PortProxyRules) { $rules = @($state.PortProxyRules) }

if ($rules.Count -eq 0) {
    Write-Skip '状态中没有 PortProxy 记录 (启动时 -SkipPortProxy 或未添加)。'
    $skipped++
}
else {
    foreach ($r in $rules) {
        $raw = & $netsh interface portproxy show v4tov4 2>&1
        $present = $false
        foreach ($line in @($raw)) {
            if ($line -match '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d+)\s*$') {
                if ($Matches[1] -eq $r.ListenAddress -and [int]$Matches[2] -eq [int]$r.ListenPort -and
                    $Matches[3] -eq $r.ConnectAddress -and [int]$Matches[4] -eq [int]$r.ConnectPort) { $present = $true; break }
            }
        }
        if (-not $present) {
            Write-Skip "$($r.ListenAddress):$($r.ListenPort) 已不存在，跳过。"
            $skipped++
            continue
        }
        $na = @('interface', 'portproxy', 'delete', 'v4tov4', "listenaddress=$($r.ListenAddress)", "listenport=$($r.ListenPort)")
        $cmdText = 'netsh ' + ($na -join ' ')
        if (($WhatIfPreference -or -not $Force) -and -not $PSCmdlet.ShouldProcess("$($r.ListenAddress):$($r.ListenPort)", 'Delete portproxy rule')) {
            Write-Skip "（WhatIf）$cmdText"
            $skipped++
            continue
        }
        Write-Host ("       >> " + $cmdText)
        $out = & $netsh @na 2>&1
        $code = $LASTEXITCODE
        foreach ($l in @($out)) { Write-Host ("          " + $l) }
        Write-Host ("          exit code: $code")
        if ($code -eq 0) { Write-Ok "已删除 portproxy: $($r.ListenAddress):$($r.ListenPort)"; $did++ }
        else { Write-Warn2 "删除失败 (exit $code)，可能已被手动移除。" }
    }
}

# ---------------- 3. 防火墙 ----------------
Write-Step '3/4 回滚防火墙规则'
$fwName = if ($state.FirewallRuleName) { $state.FirewallRuleName } else { "HotspotProxy-TCP-$($state.ProxyPort)" }

if (-not $state.FirewallRuleCreated) {
    if (Get-NetFirewallRule -DisplayName $fwName -ErrorAction SilentlyContinue) {
        Write-Skip "状态显示非本脚本创建，保留不动: $fwName"
    }
    else {
        Write-Skip "未创建过防火墙规则，且当前也不存在: $fwName"
    }
    $skipped++
}
else {
    $rule = $null
    if ($state.FirewallRuleId -match '^HotspotProxy-[a-f0-9]{32}$') {
        $rule = Get-NetFirewallRule -Name $state.FirewallRuleId -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -eq $fwName }
    } else {
        Write-Warn2 "旧记录没有唯一规则 ID，无法确认归属，请手动核对 $fwName。"
    }
    if (-not $rule) {
        Write-Skip "未找到归属明确的防火墙规则: $fwName"
        $skipped++
    }
    elseif (($WhatIfPreference -or -not $Force) -and -not $PSCmdlet.ShouldProcess($fwName, 'Remove firewall rule')) {
        Write-Skip "（WhatIf）Remove-NetFirewallRule -Name '$($rule.Name)'"
        $skipped++
    }
    else {
        Write-Host ("       >> Remove-NetFirewallRule -Name '$($rule.Name)'")
        try {
            Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
            Write-Host '          exit code: 0'
            Write-Ok "已删除防火墙规则: $fwName"
            $did++
        }
        catch {
            Write-Host '          exit code: 1'
            Write-Warn2 "删除失败: $($_.Exception.Message)"
        }
    }
}

# ---------------- 4. 热点 ----------------
Write-Step '4/4 关闭移动热点 (仅本脚本启动时)'
if (-not $state.TetheringStartedByUs) {
    Write-Skip '状态显示热点不是本脚本启动的，保持开启。'
    $skipped++
}
elseif (($WhatIfPreference -or -not $Force) -and -not $PSCmdlet.ShouldProcess('Mobile Hotspot', 'Stop tethering')) {
    Write-Skip '（WhatIf）StopTetheringAsync()'
    $skipped++
}
else {
    Write-Host '       >> StopTetheringAsync() via NetworkOperatorTetheringManager'
    try {
        Add-Type -AssemblyName System.Runtime.WindowsRuntime -ErrorAction Stop

        # 找 AsTask(IAsyncAction) 与 AsTask<TResult>(IAsyncOperation<TResult>)
        $asTaskAction = $null; $asTaskOperation = $null
        foreach ($m in [System.WindowsRuntimeSystemExtensions].GetMethods()) {
            if ($m.Name -ne 'AsTask') { continue }
            $ps = $m.GetParameters()
            if ($ps.Count -ne 1) { continue }
            $pt = $ps[0].ParameterType
            if (-not $m.IsGenericMethod) {
                if (-not $asTaskAction -and $pt.FullName -eq 'Windows.Foundation.IAsyncAction') { $asTaskAction = $m }
            }
            elseif (-not $asTaskOperation -and $pt.IsGenericType -and
                $pt.GetGenericTypeDefinition().FullName -eq 'Windows.Foundation.IAsyncOperation`1') { $asTaskOperation = $m }
        }

        $cpType = [Windows.Networking.Connectivity.ConnectionProfile, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $netInfo = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]
        $tmType = [type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime', $true)

        $tm = $null
        $mCur = $tmType.GetMethod('GetTetheringManagerForCurrentApp', [type[]]@())
        if ($mCur) { try { $tm = $mCur.Invoke($null, @()) } catch { } }
        if (-not $tm) {
            $prof = $netInfo::GetInternetConnectionProfile()
            if (-not $prof) { throw '没有 Internet 连接配置文件' }
            $create = $tmType.GetMethod('CreateFromConnectionProfile', [type[]]@($cpType))
            $tm = $create.Invoke($null, @($prof.PSObject.BaseObject))
        }
        if (-not $tm) { throw '无法创建 NetworkOperatorTetheringManager' }

        Write-Info "当前 TetheringOperationalState: $($tm.TetheringOperationalState)"
        if ($tm.TetheringOperationalState.ToString() -eq 'Off') {
            Write-Skip '热点已经是 Off。'
            $skipped++
        }
        else {
            $op = $tm.StopTetheringAsync()
            $task = $null
            $rt = $tmType.GetMethod('StopTetheringAsync').ReturnType
            $cands = @()
            if ($rt -and $rt.IsGenericType) { $cands += $rt.GetGenericArguments()[0] }
            $rop = [type]::GetType('Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult, Windows.Networking.NetworkOperators, ContentType=WindowsRuntime', $false)
            if ($rop -and -not ($cands -contains $rop)) { $cands += $rop }
            $cands += [object]
            foreach ($c in $cands) {
                try { $task = $asTaskOperation.MakeGenericMethod($c).Invoke($null, @($op)); $task.Wait(-1) | Out-Null; break }
                catch { $msg = $_.Exception.GetBaseException().Message; if ($msg -match 'cannot be converted|不能转换|InvalidCast') { continue }; throw $msg }
            }
            if (-not $task) { throw 'IAsyncOperation 适配失败' }
            Write-Host '          exit code: 0'
            $st = $null
            try { $st = $task.Result.Status.ToString() } catch { }
            if ($st -and $st -ne 'Success') { Write-Warn2 "StopTetheringAsync 返回 $st" }
            $deadline = (Get-Date).AddSeconds(10)
            while ($tm.TetheringOperationalState.ToString() -ne 'Off' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 400 }
            if ($tm.TetheringOperationalState.ToString() -ne 'Off') { throw '未确认热点已关闭，请检查 Windows 移动热点状态。' }
            Write-Ok "热点已关闭，TetheringOperationalState = $($tm.TetheringOperationalState)"
            $did++
        }
    }
    catch {
        Write-Host '          exit code: 1'
        Write-Warn2 "关闭热点失败: $($_.Exception.GetBaseException().Message)"
        Write-Info '可手动关闭: 设置 > 网络和 Internet > 移动热点。'
    }
}

# ---------------- 汇总 ----------------
Write-Host ''
Write-Host ("结果: 执行 $did 项, 跳过 $skipped 项。")
Write-Host '未触碰: FlClash/mihomo、网络适配器、Winsock/TCP-IP 栈、WinNat。'
if ($state.RollbackFile) { Write-Host "回滚快照(备查): $($state.RollbackFile)" }
if ($did -gt 0) { Write-Info '重新开启: .\Start-HotspotProxy.ps1' }
