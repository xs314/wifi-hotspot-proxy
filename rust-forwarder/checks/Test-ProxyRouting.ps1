# Opt-in real HTTPS smoke test through an already running upstream proxy.
param([Parameter(Mandatory=$true)][string]$CorePath,[string]$Upstream='127.0.0.1:7890',[string]$Target='https://ipv6.icanhazip.com/',[string]$ReportPath)
$ErrorActionPreference='Stop'
$sourceRoot=Split-Path -Parent $PSScriptRoot
$workspaceRoot=Split-Path -Parent $sourceRoot
$scratch=Join-Path ([IO.Path]::GetTempPath()) ('hotspot-proxy-check-'+[guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($scratch)|Out-Null
$results=@();$ownedFiles=@()
try{
    foreach($mode in @('http','socks5')){
        $settings=Join-Path $scratch ($mode+'.json');$stop=Join-Path $scratch ($mode+'.stop');$status=Join-Path $scratch ($mode+'-status.json');$stderr=Join-Path $scratch ($mode+'.err')
        $ownedFiles+=@($settings,$stop,$status,$stderr)
        $reserved=New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback,0)
        $reserved.Start();$port=$reserved.LocalEndpoint.Port;$reserved.Stop()
        $null=& $CorePath config --path $settings set --mode $mode --endpoint $Upstream --listen ('127.0.0.1:'+$port)
        if($LASTEXITCODE -ne 0){throw 'Temporary proxy setting failed.'}
        $argsText='serve --settings "'+$settings+'" --stop-file "'+$stop+'" --status-file "'+$status+'"'
        $worker=Start-Process -FilePath $CorePath -ArgumentList $argsText -WindowStyle Hidden -PassThru -RedirectStandardError $stderr
        $null=$worker.Handle
        try{
            $deadline=(Get-Date).AddSeconds(5)
            while(-not(Test-Path -LiteralPath $status)){
                if($worker.HasExited -or (Get-Date) -gt $deadline){throw 'Temporary proxy failed to become ready.'}
                Start-Sleep -Milliseconds 100
            }
            # No insecure option: curl validates the HTTPS site's certificate.
            $content=& curl.exe --silent --show-error --max-time 15 --proxy ('http://127.0.0.1:'+$port) $Target
            $code=$LASTEXITCODE
            $results+=[pscustomobject]@{Mode=$mode;Passed=($code -eq 0);ResponseLooksIpv6=($content -match ':');TlsVerificationDisabled=$false;PhoneCapture=$false}
        }finally{
            [IO.File]::WriteAllText($stop,'stop')
            if(-not $worker.WaitForExit(5000)){$worker.Kill();$worker.WaitForExit();throw 'Temporary proxy needed forced termination.'}
            $worker.Dispose()
        }
    }
    if(-not $ReportPath){$ReportPath=Join-Path $workspaceRoot 'logs/proxy-routing-smoke.json'}
    [IO.Directory]::CreateDirectory((Split-Path -Parent ([IO.Path]::GetFullPath($ReportPath))))|Out-Null
    $results|ConvertTo-Json -Depth 3|Set-Content -LiteralPath $ReportPath -Encoding UTF8
    $results|ConvertTo-Json -Depth 3
    if(@($results|Where-Object{-not $_.Passed}).Count){throw 'An upstream HTTPS test failed; inspect the report.'}
}finally{
    foreach($file in $ownedFiles){if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}}
    [IO.Directory]::Delete($scratch)
}
