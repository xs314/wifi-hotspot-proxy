#Requires -Version 5.1
[CmdletBinding()]
param([string]$TargetDirectory)
$ErrorActionPreference='Stop'
$workspaceRoot=Split-Path -Parent $PSScriptRoot
if(-not $TargetDirectory){$TargetDirectory=Join-Path $workspaceRoot 'build\portable-release'}
$flags=@('-C','target-feature=+crt-static','-C','debuginfo=0','-C','strip=debuginfo',('--remap-path-prefix='+$workspaceRoot+'=workspace'))
if($env:USERPROFILE){$flags+=('--remap-path-prefix='+$env:USERPROFILE+'=user-home')}
$previousFlags=$env:CARGO_ENCODED_RUSTFLAGS
try{
    $env:CARGO_ENCODED_RUSTFLAGS=$flags -join [char]31
    & cargo build --manifest-path (Join-Path $PSScriptRoot 'Cargo.toml') --release --locked --target x86_64-pc-windows-msvc --target-dir $TargetDirectory
    if($LASTEXITCODE -ne 0){throw 'Portable release build failed.'}
    Get-Item -LiteralPath (Join-Path $TargetDirectory 'x86_64-pc-windows-msvc\release\hotspot-forwarder.exe')|Select-Object FullName,Length
}finally{
    if($null -eq $previousFlags){Remove-Item Env:CARGO_ENCODED_RUSTFLAGS -ErrorAction SilentlyContinue}else{$env:CARGO_ENCODED_RUSTFLAGS=$previousFlags}
}
