#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ClientIp='192.168.137.47',
    [string]$Gateway='192.168.137.1',
    [ValidateRange(1,3600)][int]$Seconds=900,
    [ValidateRange(1,65535)][int]$RelayPort=17891,
    [ValidateRange(1,65535)][int]$BenchmarkPort=18080,
    [switch]$UdpStun
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$logs=Join-Path $root 'logs'
$statePath=Join-Path $logs 'rust-bench-session.json'
$exe=Join-Path $PSScriptRoot 'target\release\hotspot-forwarder.exe'
$dll=Join-Path $root 'vendor\WinDivert-2.2.2-A\x64\WinDivert.dll'
if (-not(Test-Path -LiteralPath $exe)) {throw 'Build Rust release first.'}
if ($RelayPort -eq $BenchmarkPort) {throw 'Relay and server ports must differ.'}
$clientAddress=[Net.IPAddress]::Parse($ClientIp)
$gatewayAddress=[Net.IPAddress]::Parse($Gateway)
if ($clientAddress.AddressFamily -ne 'InterNetwork' -or $gatewayAddress.AddressFamily -ne 'InterNetwork' -or $ClientIp -eq $Gateway) {throw 'A remote IPv4 client and local IPv4 gateway are required.'}
$nic=@(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Gateway -ErrorAction Stop)
if ($nic.Count -ne 1) {throw 'Gateway must belong to exactly one interface.'}
if ((Test-Path -LiteralPath $statePath) -or (Test-Path -LiteralPath (Join-Path $logs 'full-session.json'))) {throw 'Another test/session receipt exists; stop it first.'}
if (@(Get-NetTCPConnection -State Listen -LocalPort $RelayPort,$BenchmarkPort -ErrorAction SilentlyContinue).Count) {throw 'Test ports are occupied; no processes were changed.'}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Run this script in administrator PowerShell.'}
if ((Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash -ne 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2') {throw 'WinDivert DLL hash mismatch.'}
if ((Get-FileHash -LiteralPath (Join-Path (Split-Path $dll) 'WinDivert64.sys') -Algorithm SHA256).Hash -ne '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2') {throw 'WinDivert driver hash mismatch.'}
$nodeExe=(Get-Command node -CommandType Application | Select-Object -First 1).Source
New-Item -ItemType Directory -Path $logs -Force | Out-Null
$session=[guid]::NewGuid().ToString('N')
$stop=Join-Path $logs "rust-stop-$session.flag"
$receipt=Join-Path $logs "HotspotRust-$session.json"
$stdout=Join-Path $logs "rust-bench-$session.log"
$stderr=Join-Path $logs "rust-bench-$session.err.log"
$report=Join-Path $logs "rust-bench-report-$session.json"
$results=Join-Path $logs "benchmark-rust-$session.json"
$metrics=Join-Path $logs "rust-bench-metrics-$session.jsonl"
$rules=@("HotspotRust-Relay-$session","HotspotRust-Node-$session")
$state=[pscustomobject]@{SessionId=$session;HostPid=$PID;StopFile=$stop;LogFile=$stdout;ErrorLog=$stderr;Report=$report;Results=$results;Metrics=$metrics;FirewallReceipt=$receipt;Rules=$rules;ClientIp=$ClientIp;Gateway=$Gateway;RelayPort=$RelayPort;BenchmarkPort=$BenchmarkPort;UdpStun=[bool]$UdpStun;Started=(Get-Date -Format o)}
$stream=[IO.File]::Open($statePath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try {$writer=New-Object IO.StreamWriter($stream,(New-Object Text.UTF8Encoding($false)));try{$writer.Write(($state|ConvertTo-Json -Depth 4))}finally{$writer.Dispose()}}finally{$stream.Dispose()}

function Quote-NativeArg([string]$Value) {
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') {return $Value}
    return '"'+[regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1')+'"'
}
$node=$null;$worker=$null;$cleanupOkay=$true;$resultCode=1
try {
    $state|ConvertTo-Json -Depth 4|Set-Content -LiteralPath $receipt -Encoding UTF8
    New-NetFirewallRule -Name $rules[0] -DisplayName $rules[0] -Direction Inbound -Action Allow -Protocol TCP `
        -LocalAddress $Gateway -LocalPort $RelayPort -RemoteAddress $ClientIp -InterfaceAlias $nic[0].InterfaceAlias -Program $exe -Profile Any -EdgeTraversalPolicy Block|Out-Null
    New-NetFirewallRule -Name $rules[1] -DisplayName $rules[1] -Direction Inbound -Action Allow -Protocol TCP `
        -LocalAddress $Gateway -LocalPort $BenchmarkPort -RemoteAddress $ClientIp -InterfaceAlias $nic[0].InterfaceAlias -Program $nodeExe -Profile Any -EdgeTraversalPolicy Block|Out-Null
    $nodeArgs=@((Join-Path $root 'transparent\benchmark\server.js'),$Gateway,"$BenchmarkPort",$results)
    $node=Start-Process -FilePath $nodeExe -ArgumentList @($nodeArgs|ForEach-Object{Quote-NativeArg $_}) -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $logs "rust-node-$session.log") -RedirectStandardError (Join-Path $logs "rust-node-$session.err.log")
    $ready=$false
    for($attempt=0;$attempt -lt 30;$attempt++) {
        if ($node.HasExited) {throw 'Local benchmark server exited; inspect node error log.'}
        if (@(Get-NetTCPConnection -State Listen -LocalPort $BenchmarkPort -ErrorAction SilentlyContinue|Where-Object{$_.OwningProcess -eq $node.Id}).Count) {$ready=$true;break}
        Start-Sleep -Milliseconds 100
    }
    if(-not $ready){throw 'Local benchmark server did not become ready.'}
    $rustArgs=@('bench','--client',$ClientIp,'--gateway',$Gateway,'--if-index',"$($nic[0].InterfaceIndex)",'--relay-port',"$RelayPort",'--backend-port',"$BenchmarkPort",'--seconds',"$Seconds",'--dll',$dll,'--stop-file',$stop,'--report',$report)
    if($UdpStun){$rustArgs+='--udp-stun'}
    $worker=Start-Process -FilePath $exe -ArgumentList @($rustArgs|ForEach-Object{Quote-NativeArg $_}) -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    Write-Host "Rust isolated benchmark only. Phone page: http://${Gateway}:$BenchmarkPort/"
    Write-Host "Capture log: $stdout"
    Write-Host 'Stop using rust-forwarder\Stop-RustBenchmark.ps1. Ordinary app traffic is outside this filter.'
    if($UdpStun){Write-Host 'Experimental STUN only: 198.19.255.254:18081. Mock mapping 203.0.113.123:40000; no public STUN/TURN or call verification.'}
    $previousTime=[Diagnostics.Stopwatch]::StartNew()
    $previousElapsed=0.0
    $previousRustCpu=$worker.TotalProcessorTime.TotalSeconds
    $previousNodeCpu=$node.TotalProcessorTime.TotalSeconds
    while (-not $worker.WaitForExit(1000)) {
        if ($node.HasExited) {
            New-Item -ItemType File -Path $stop -Force|Out-Null
            throw 'Benchmark server exited during the test; capture is being stopped.'
        }
        $worker.Refresh();$node.Refresh()
        $elapsed=$previousTime.Elapsed.TotalSeconds
        $dt=$elapsed-$previousElapsed
        $rustCpu=$worker.TotalProcessorTime.TotalSeconds
        $nodeCpu=$node.TotalProcessorTime.TotalSeconds
        [pscustomobject]@{
            At=[DateTimeOffset]::Now.ToString('o')
            Seconds=$dt
            RustOneCorePercent=100*($rustCpu-$previousRustCpu)/$dt
            NodeOneCorePercent=100*($nodeCpu-$previousNodeCpu)/$dt
            RustWorkingSetMB=$worker.WorkingSet64/1MB
            RustPrivateMB=$worker.PrivateMemorySize64/1MB
            RustThreads=$worker.Threads.Count
            RustHandles=$worker.HandleCount
        }|ConvertTo-Json -Compress|Add-Content -LiteralPath $metrics -Encoding UTF8
        $previousElapsed=$elapsed;$previousRustCpu=$rustCpu;$previousNodeCpu=$nodeCpu
    }
    $worker.WaitForExit();$resultCode=$worker.ExitCode
} finally {
    if($worker -and -not $worker.HasExited) {
        New-Item -ItemType File -Path $stop -Force|Out-Null
        if(-not $worker.WaitForExit(15000)) {Write-Warning 'Owned benchmark worker did not stop; terminating only that child.';$worker.Kill();$worker.WaitForExit(3000)|Out-Null}
    }
    if($node -and -not $node.HasExited){$node.Kill();$node.WaitForExit(3000)|Out-Null}
    foreach($rule in $rules){try{Get-NetFirewallRule -Name $rule -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction Stop}catch{$cleanupOkay=$false;Write-Warning "Retaining receipt after firewall cleanup error: $receipt"}}
    if($cleanupOkay){
        foreach($file in @($receipt,$stop)){if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}}
        if(Test-Path -LiteralPath $statePath){$current=Get-Content -LiteralPath $statePath -Raw|ConvertFrom-Json;if($current.SessionId -eq $session){Remove-Item -LiteralPath $statePath}}
    }
}
exit $resultCode
