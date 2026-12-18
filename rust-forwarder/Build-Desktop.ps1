#Requires -Version 5.1
[CmdletBinding()]
param([string]$CorePath)
$ErrorActionPreference='Stop'
$workspaceRoot=Split-Path -Parent $PSScriptRoot
if(-not $CorePath){
    $release=(& (Join-Path $PSScriptRoot 'Build-Release.ps1')).FullName
}else{
    $release=[IO.Path]::GetFullPath($CorePath)
}
if(-not(Test-Path -LiteralPath $release -PathType Leaf)){throw 'Rust executable missing. Check CorePath.'}
$driverDirectory=Join-Path $workspaceRoot 'vendor\WinDivert-2.2.2-A\x64'
if(-not(Test-Path -LiteralPath $driverDirectory)){throw 'Run transparent\Setup-WinDivert.ps1 before packaging.'}
foreach($spec in @(
    @{File='WinDivert.dll';Hash='C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'},
    @{File='WinDivert64.sys';Hash='8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'},
    @{File='..\LICENSE';Hash='14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628'}
)){
    if((Get-FileHash -LiteralPath (Join-Path $driverDirectory $spec.File) -Algorithm SHA256).Hash -ne $spec.Hash){
        throw "Unexpected WinDivert file: $($spec.File)"
    }
}
$stage=Join-Path $workspaceRoot ('build\desktop-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force|Out-Null
foreach($name in @('Start-Desktop.ps1','Set-MobileHotspot.ps1','HotspotNetwork.ps1','Traffic.ps1','DeviceStore.ps1','RuntimeFiles.ps1','GatewayState.ps1','Start-Gateway.ps1','Stop-Gateway.ps1','WifiChange.ps1','Update-Hotspot.ps1')){Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $stage}
Copy-Item -LiteralPath $release -Destination (Join-Path $stage 'hotspot-forwarder.exe')
$appIcon=Join-Path $PSScriptRoot 'assets\app.ico'
if(-not(Test-Path -LiteralPath $appIcon)){& (Join-Path $PSScriptRoot 'Build-Icon.ps1')}
Copy-Item -LiteralPath $appIcon -Destination (Join-Path $stage 'app.ico')
foreach($name in @('WinDivert.dll','WinDivert64.sys')){Copy-Item -LiteralPath (Join-Path $driverDirectory $name) -Destination $stage}
Copy-Item -LiteralPath (Join-Path $workspaceRoot 'vendor\WinDivert-2.2.2-A\LICENSE') -Destination (Join-Path $stage 'WinDivert-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'SHARING.md') -Destination $stage
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'PROXY-MODES.md') -Destination $stage
$notice=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'THIRD-PARTY-NOTICES.txt'))
$previousEncoding=[Console]::OutputEncoding
try{
    [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
    $metadata=& cargo metadata --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml') --format-version 1 --locked
    if($LASTEXITCODE -ne 0){throw 'Cannot collect dependency license metadata.'}
}finally{
    [Console]::OutputEncoding=$previousEncoding
}
$packages=($metadata|ConvertFrom-Json).packages
foreach($package in @($packages|Where-Object{$_.source}|Sort-Object name,version)){
    $notice+="`r`n--- $($package.name) $($package.version) [$($package.license)] ---`r`n"
    $packageDirectory=Split-Path -Parent $package.manifest_path
    foreach($file in @(Get-ChildItem -LiteralPath $packageDirectory -File|Where-Object{$_.Name -match '^(LICENSE|LICENCE|COPYING|NOTICE)([-.].*)?$'})){
        $notice+=$file.Name+"`r`n"+[IO.File]::ReadAllText($file.FullName)+"`r`n"
    }
}
[IO.File]::WriteAllText((Join-Path $stage 'THIRD-PARTY-NOTICES.txt'),$notice)
$payload=Join-Path (Split-Path $stage) ([IO.Path]::GetFileName($stage)+'.zip')
Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stage,$payload)
$digest=(Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.Substring(0,16)
$source=@'
using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Windows.Forms;
[assembly: AssemblyTitle("Hotspot Proxy")]
[assembly: AssemblyProduct("Hotspot Proxy")]
[assembly: AssemblyVersion("APP_VERSION")]
[assembly: AssemblyFileVersion("APP_VERSION")]
class DesktopLauncher {
 static bool Matches(ZipArchiveEntry entry, string path) {
  if(!File.Exists(path) || new FileInfo(path).Length!=entry.Length) return false;
  using(var hash=SHA256.Create())
  using(var original=entry.Open())
  using(var local=File.OpenRead(path))
   return Convert.ToBase64String(hash.ComputeHash(original))==Convert.ToBase64String(hash.ComputeHash(local));
 }
 [STAThread] static int Main(string[] args) {
  bool smoke=args.Length==1 && (args[0]=="--smoke-test" || args[0]=="--dns-smoke-test");
  try {
   if(!Environment.Is64BitOperatingSystem) throw new Exception("Hotspot Proxy requires Windows x64.");
   string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HotspotProxy","app-PAYLOAD_DIGEST");
   Directory.CreateDirectory(root);
   using(var input=Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
   using(var archive=new ZipArchive(input,ZipArchiveMode.Read)) {
    foreach(var entry in archive.Entries) {
     string destination=Path.GetFullPath(Path.Combine(root,entry.FullName));
     if(!destination.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase)) throw new Exception("Invalid package path");
     if(Matches(entry,destination)) continue;
     string temp=Path.Combine(root,Path.GetRandomFileName());
     try {
      entry.ExtractToFile(temp);
      if(File.Exists(destination)) File.Replace(temp,destination,null);
      else File.Move(temp,destination);
     } catch(IOException) {
      if(!Matches(entry,destination)) throw;
     } finally { File.Delete(temp); }
    }
   }
   var info=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),@"System32\WindowsPowerShell\v1.0\powershell.exe"));
   info.Arguments="-NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File \""+Path.Combine(root,"Start-Desktop.ps1")+"\"";
   if(args.Length==1 && args[0]=="--smoke-test") info.Arguments+=" -SmokeTest -SmokeReport \""+Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HotspotProxy","packaged-smoke.json")+"\"";
   if(args.Length==1 && args[0]=="--dns-smoke-test") info.Arguments+=" -SmokeTest -ProbeSmoke -SmokeReport \""+Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"HotspotProxy","packaged-dns-smoke.json")+"\"";
   info.UseShellExecute=false;info.CreateNoWindow=true;info.WorkingDirectory=root;
   using(var child=Process.Start(info)) {
    if(smoke){child.WaitForExit();return child.ExitCode;}
    if(child.WaitForExit(6000) && child.ExitCode!=0)
     throw new Exception("Desktop startup failed. Check Windows PowerShell 5.1, application permissions and %LOCALAPPDATA%\\HotspotProxy\\settings.json.");
   }
   return 0;
  }catch(Exception error){if(!smoke) MessageBox.Show(error.Message,"Hotspot Proxy");return 1;}
 }
}
'@
$version=($packages|Where-Object{$_.name -eq 'hotspot-forwarder'}).version
if((& $release --version) -ne "hotspot-forwarder $version"){throw 'The core version differs from Cargo.toml.'}
if(-not [IO.File]::ReadAllText((Join-Path $stage 'Start-Desktop.ps1')).Contains("v$version ")){throw 'Desktop version differs from Cargo.toml.'}
$source=$source.Replace('PAYLOAD_DIGEST',$digest).Replace('APP_VERSION',"$version.0")
$sourcePath=Join-Path (Split-Path $stage) ([IO.Path]::GetFileName($stage)+'.cs')
[IO.File]::WriteAllText($sourcePath,$source)
$dist=Join-Path $workspaceRoot 'dist';New-Item -ItemType Directory -Path $dist -Force|Out-Null
$output=Join-Path $dist 'HotspotProxy.exe'
$compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $compiler /nologo /target:winexe /optimize+ /reference:System.Windows.Forms.dll /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll "/win32icon:$appIcon" "/resource:$payload,payload" "/out:$output" $sourcePath
if($LASTEXITCODE -ne 0){throw 'Desktop launcher compilation failed.'}
$binary=Get-Item -LiteralPath $output
[pscustomobject]@{
    Version=$binary.VersionInfo.FileVersion
    Bytes=$binary.Length
    SHA256=(Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash
    PayloadId=$digest
    CoreSHA256=(Get-FileHash -LiteralPath $release -Algorithm SHA256).Hash
    CustomCore=[bool]$CorePath
}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $dist 'release-manifest.json') -Encoding UTF8
Get-Item -LiteralPath $output|Select-Object FullName,Length
