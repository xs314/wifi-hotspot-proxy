# Windows PowerShell 5.1 Start-Process interprets redirection paths as wildcards.
# Use literal file paths and drain both pipes asynchronously. WaitForExit() also
# waits for the final line callbacks before a caller reads the JSON files.
function Start-LoggedProcess([string]$Program,[string]$Arguments,[string]$OutputPath,[string]$ErrorPath) {
    if(-not ('HotspotLoggedProcess' -as [type])){
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Diagnostics;
using System.Text;
public static class HotspotLoggedProcess {
    static DataReceivedEventHandler Sink(StreamWriter writer) {
        return delegate(object sender, DataReceivedEventArgs e) {
            try {
                if(e.Data == null) writer.Dispose();
                else writer.WriteLine(e.Data);
            } catch(IOException) { /* Keep draining if the log volume fills up. */ }
        };
    }
    public static Process Start(string program, string arguments, string output, string error) {
        var info = new ProcessStartInfo(program, arguments) {
            UseShellExecute=false, CreateNoWindow=true, RedirectStandardError=true,
            StandardErrorEncoding=Encoding.UTF8, RedirectStandardOutput=!String.IsNullOrEmpty(output)
        };
        var process = new Process { StartInfo=info };
        StreamWriter stdout=null, stderr=null;
        bool started=false;
        try {
            stderr=new StreamWriter(error,false) { AutoFlush=true };
            process.ErrorDataReceived+=Sink(stderr);
            if(info.RedirectStandardOutput) {
                info.StandardOutputEncoding=Encoding.UTF8;
                stdout=new StreamWriter(output,false) { AutoFlush=true };
                process.OutputDataReceived+=Sink(stdout);
            }
            started=process.Start();
            process.BeginErrorReadLine();
            if(info.RedirectStandardOutput) process.BeginOutputReadLine();
            return process;
        } catch {
            if(started && !process.HasExited) process.Kill();
            process.Dispose();
            if(stdout!=null) stdout.Dispose();
            if(stderr!=null) stderr.Dispose();
            throw;
        }
    }
}
"@
    }
    return [HotspotLoggedProcess]::Start($Program,$Arguments,$OutputPath,$ErrorPath)
}
function Remove-GatewaySessionRule([string]$SessionId) {
    if($SessionId -notmatch '^[a-f0-9]{32}$'){throw 'Invalid gateway session ID.'}
    $name='HotspotDirect-'+$SessionId
    # A failed lookup must never be mistaken for successful cleanup.
    for($attempt=1;$attempt -le 3;$attempt++){
        try{
            Remove-NetFirewallRule -Name $name -ErrorAction Stop
            return
        }catch{
            if($attempt -eq 3){throw}
            Start-Sleep -Milliseconds 250
        }
    }
}

# Only historical session files are eligible; configuration and extracted apps are excluded.
function Remove-HistoricalRuntimeFiles {
    param([string]$Directory,[long]$BudgetBytes=20MB,[int]$Days=7,[int]$RecentMinutes=10)
    $root=[IO.Path]::GetFullPath($Directory).TrimEnd('\','/')
    if(-not(Test-Path -LiteralPath $root)){return}
    $files=@(Get-ChildItem -LiteralPath $root -File|Where-Object{
        $_.Name -match '^(service-|query-|status-|stop-|gateway-start-|gateway-[0-9a-f]{32}|dns-probe-)' -and
        $_.LastWriteTime -lt (Get-Date).AddMinutes(-$RecentMinutes)
    }|Sort-Object LastWriteTime -Descending)
    $retained=0L
    foreach($file in $files){
        # Stay in this exact directory, even if a future caller changes discovery.
        if([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($file.FullName)) -ne $root){continue}
        if($file.LastWriteTime -lt (Get-Date).AddDays(-$Days) -or $retained+$file.Length -gt $BudgetBytes){
            try{
                $guard=[IO.File]::Open($file.FullName,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
                $guard.Dispose()
                Remove-Item -LiteralPath $file.FullName -ErrorAction Stop
            }catch{} # A live process or a permissions restriction protects the file.
        }else{$retained+=$file.Length}
    }
}
