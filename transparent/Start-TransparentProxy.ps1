#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Check', 'Probe', 'Observe', 'Redirect', 'Full', 'Benchmark')]
    [string]$Mode = 'Observe',
    [string]$ClientIp,
    [string[]]$TargetIp = @(),
    [ValidateRange(1, 65535)]
    [int[]]$TargetPort = @(80, 443),
    [string]$Gateway = '192.168.137.1',
    [ValidateRange(1, 65535)]
    [int]$RelayPort = 17890,
    [ValidateRange(1, 65535)]
    [int]$ProxyPort = 7890,
    [ValidateRange(0, 3600)]
    [int]$Seconds = 60,
    [string]$Python = 'python',
    [string]$LogFile,
    [switch]$AllowRelayInbound,
    [switch]$BlockQuic,
    [switch]$AllClients,
    [ValidateRange(1,65535)]
    [int]$DnsPort = 1053,
    [string]$StopFile,
    [ValidateRange(0,65535)][int]$BenchmarkPort=0
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$arguments = @('-u', '-m', 'transparent', "--$($Mode.ToLowerInvariant())",
    '--gateway', $Gateway, '--relay-port', "$RelayPort", '--proxy-port', "$ProxyPort",
    '--seconds', "$Seconds")
if ($ClientIp) { $arguments += @('--client', $ClientIp) }
foreach ($target in $TargetIp) { $arguments += @('--target', $target) }
if ($Mode -notin @('Full','Benchmark')) {
    foreach ($targetPortValue in $TargetPort) { $arguments += @('--port', "$targetPortValue") }
} elseif ($PSBoundParameters.ContainsKey('TargetPort') -or $TargetIp.Count) {
    throw 'Full mode covers all public/fake-IP targets and ports. Do not pass TargetPort/TargetIp.'
}
if ($BlockQuic) { $arguments += '--block-quic' }
if ($AllClients) { $arguments += '--all-clients' }
if ($Mode -eq 'Full') { $arguments += @('--dns-port', "$DnsPort") }
if ($StopFile) { $arguments += @('--stop-file', $StopFile) }
if ($BenchmarkPort) { $arguments += @('--benchmark-port', "$BenchmarkPort") }

$firewallName = $null
$receipt = $null
if ($AllowRelayInbound -and $Mode -notin @('Redirect','Full','Benchmark')) {
    throw '-AllowRelayInbound is only valid in Redirect/Full mode.'
}
if ($Mode -in @('Observe', 'Redirect','Benchmark') -and -not $ClientIp) {
    throw 'Capture requires -ClientIp.'
}
if ($Mode -eq 'Redirect' -and $TargetIp.Count -eq 0) {
    throw 'Redirect requires at least one explicit -TargetIp.'
}
if ($Mode -eq 'Full' -and (-not $ClientIp) -and (-not $AllClients)) {
    throw 'Full mode requires ClientIp or AllClients.'
}
if ($AllClients -and ($Mode -ne 'Full' -or $ClientIp)) {
    throw 'AllClients requires Full mode and no ClientIp.'
}

Push-Location -LiteralPath $repoRoot
try {
    if ($AllowRelayInbound) {
        $clientAddress = if ($ClientIp) { [System.Net.IPAddress]::Parse($ClientIp) } else { $null }
        $gatewayAddress = [System.Net.IPAddress]::Parse($Gateway)
        if (($clientAddress -and $clientAddress.AddressFamily -ne 'InterNetwork') -or $gatewayAddress.AddressFamily -ne 'InterNetwork') {
            throw 'Only literal IPv4 addresses are supported.'
        }
        $nic = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Gateway -ErrorAction Stop)
        if ($nic.Count -ne 1) { throw 'Gateway must belong to exactly one adapter.' }
        $pythonExe = (Get-Command $Python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $remoteScope = if ($AllClients) { 'LocalSubnet' } else { $ClientIp }
        $firewallName = "HotspotTransparent-$PID-$([guid]::NewGuid().ToString('N'))"
        $logDir = Join-Path $repoRoot 'logs'
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        $receipt = Join-Path $logDir "$firewallName.json"
        # Persist a precise cleanup receipt before changing the firewall.
        [pscustomobject]@{ RuleName=$firewallName; Program=$pythonExe; LocalAddress=$Gateway;
            LocalPort=$RelayPort; RemoteAddress=$remoteScope; InterfaceAlias=$nic[0].InterfaceAlias } |
            ConvertTo-Json | Set-Content -LiteralPath $receipt -Encoding UTF8
        New-NetFirewallRule -Name $firewallName -DisplayName $firewallName -Direction Inbound `
            -Action Allow -Protocol TCP -LocalAddress $Gateway -LocalPort $RelayPort `
            -RemoteAddress $remoteScope -Program $pythonExe -InterfaceAlias $nic[0].InterfaceAlias `
            -Profile Any -EdgeTraversalPolicy Block -ErrorAction Stop | Out-Null
        Write-Host "Temporary inbound rule: $firewallName (cleanup in finally; receipt: $receipt)"
    }
    if ($LogFile) {
        # Python logging writes to stderr. PS 5.1 must not treat it as a fatal shell error.
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & $Python @arguments 2>&1 | Tee-Object -FilePath $LogFile
        $resultCode = $LASTEXITCODE
        $ErrorActionPreference = $previousPreference
    } else {
        & $Python @arguments
        $resultCode = $LASTEXITCODE
    }
} finally {
    if ($firewallName) {
        try {
            $existingRule = Get-NetFirewallRule -Name $firewallName -ErrorAction SilentlyContinue
            if ($existingRule) { $existingRule | Remove-NetFirewallRule -ErrorAction Stop }
            if ($receipt -and (Test-Path -LiteralPath $receipt)) {
                Remove-Item -LiteralPath $receipt -ErrorAction Stop
            }
            Write-Host "Temporary inbound rule removed: $firewallName"
        } catch {
            Write-Warning "Firewall cleanup incomplete. Keep receipt $receipt and remove only rule $firewallName. $($_.Exception.Message)"
        }
    }
    Pop-Location
}
exit $resultCode
