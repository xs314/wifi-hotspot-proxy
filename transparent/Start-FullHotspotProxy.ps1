#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ClientIp,
    [string]$Gateway = '192.168.137.1',
    [ValidateRange(0,3600)][int]$Seconds = 0,
    [string]$Python = 'python',
    [ValidateRange(0,65535)][int]$BenchmarkPort = 0,
    [switch]$BenchmarkOnly
)
$ErrorActionPreference = 'Stop'
if ($BenchmarkOnly -and -not $ClientIp) { throw 'BenchmarkOnly requires an explicit ClientIp.' }
if ($BenchmarkOnly -and -not $BenchmarkPort) { $BenchmarkPort=18080 }
$repoRoot = Split-Path -Parent $PSScriptRoot
$logDir = Join-Path $repoRoot 'logs'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$statePath = Join-Path $logDir 'full-session.json'
if (Test-Path -LiteralPath $statePath) {
    throw 'A session receipt already exists. Run Stop-FullHotspotProxy.ps1 first; inspect stale receipts before retrying.'
}
$sessionId = [guid]::NewGuid().ToString('N')
$stopPath = Join-Path $logDir "stop-$sessionId.flag"
$logPath = Join-Path $logDir "full-$sessionId.log"
$stateText=[pscustomobject]@{SessionId=$sessionId; HostPid=$PID; StopFile=$stopPath; LogFile=$logPath; BenchmarkPort=$BenchmarkPort; BenchmarkOnly=[bool]$BenchmarkOnly;
    ClientIp=$ClientIp; AllClients=(-not $ClientIp); Gateway=$Gateway; Started=(Get-Date -Format o)} |
    ConvertTo-Json
$stream=[IO.File]::Open($statePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {
    $writer=New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($false)))
    try { $writer.Write($stateText) } finally { $writer.Dispose() }
} finally { $stream.Dispose() }
Write-Host "Full IPv4 TCP/UDP + DNS session. Log: $logPath"
$benchProcess=$null
$benchRule=$null
$benchReceipt=$null
try {
    if ($BenchmarkPort) {
        $nodeExe=(Get-Command node -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $nic=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Gateway -ErrorAction Stop)
        if ($nic.Count -ne 1) { throw 'Benchmark gateway is not a unique local address.' }
        $benchRule="HotspotTransparent-Bench-$sessionId"
        $benchReceipt=Join-Path $logDir "$benchRule.json"
        [pscustomobject]@{RuleName=$benchRule; Program=$nodeExe; LocalAddress=$Gateway; LocalPort=$BenchmarkPort;
            RemoteAddress='LocalSubnet'; InterfaceAlias=$nic[0].InterfaceAlias} |
            ConvertTo-Json | Set-Content -LiteralPath $benchReceipt -Encoding UTF8
        New-NetFirewallRule -Name $benchRule -DisplayName $benchRule -Direction Inbound -Action Allow `
            -Protocol TCP -LocalAddress $Gateway -LocalPort $BenchmarkPort -RemoteAddress LocalSubnet `
            -Program $nodeExe -InterfaceAlias $nic[0].InterfaceAlias -Profile Any -EdgeTraversalPolicy Block | Out-Null
        $benchArgs=@((Join-Path $PSScriptRoot 'benchmark\server.js'),$Gateway,"$BenchmarkPort",
            (Join-Path $logDir "benchmark-$sessionId.json"))
        $benchProcess=Start-Process -FilePath $nodeExe -ArgumentList $benchArgs -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput (Join-Path $logDir "benchmark-$sessionId.out.log") `
            -RedirectStandardError (Join-Path $logDir "benchmark-$sessionId.err.log")
        Write-Host "Phone local benchmark: http://${Gateway}:$BenchmarkPort/ (no WAN data)"
    }
    # Invoke a child shell because the lower-level script deliberately exits with Python's code.
    $runMode=if($BenchmarkOnly){'Benchmark'}else{'Full'}
    $argsList=@('-NoProfile','-ExecutionPolicy','Bypass','-File',
        (Join-Path $PSScriptRoot 'Start-TransparentProxy.ps1'),'-Mode',$runMode,
        '-Gateway',$Gateway,'-Seconds',"$Seconds",'-Python',$Python,
        '-AllowRelayInbound','-StopFile',$stopPath,'-LogFile',$logPath)
    if ($ClientIp) { $argsList += @('-ClientIp',$ClientIp) } else { $argsList += '-AllClients' }
    if ($BenchmarkPort) { $argsList += @('-BenchmarkPort',"$BenchmarkPort") }
    & powershell.exe @argsList
    $resultCode=$LASTEXITCODE
} finally {
    if ($benchProcess -and -not $benchProcess.HasExited) { $benchProcess.Kill(); $benchProcess.WaitForExit(3000) | Out-Null }
    if ($benchRule) {
        try {
            Get-NetFirewallRule -Name $benchRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
            if ($benchReceipt -and (Test-Path -LiteralPath $benchReceipt)) { Remove-Item -LiteralPath $benchReceipt }
        } catch { Write-Warning "Benchmark firewall cleanup failed; retain receipt $benchReceipt. $($_.Exception.Message)" }
    }
    if (Test-Path -LiteralPath $stopPath) { Remove-Item -LiteralPath $stopPath }
    if (Test-Path -LiteralPath $statePath) {
        $current=Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ($current.SessionId -eq $sessionId) { Remove-Item -LiteralPath $statePath }
    }
}
exit $resultCode
