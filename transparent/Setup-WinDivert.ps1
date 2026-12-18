#Requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$vendorDir = Join-Path $repoRoot 'vendor'
$package = 'WinDivert-2.2.2-A'
$expectedHash = '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15'
$archive = Join-Path $vendorDir "$package.zip"
$downloadUrl = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/$package.zip"

New-Item -ItemType Directory -Path $vendorDir -Force | Out-Null
if (-not (Test-Path -LiteralPath $archive)) {
    Invoke-WebRequest -Uri $downloadUrl -OutFile $archive -UseBasicParsing
}
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
    throw "WinDivert archive SHA256 mismatch. File retained for inspection: $archive"
}
$requiredFiles = @{
    'x64\WinDivert.dll' = 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
    'x64\WinDivert64.sys' = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
    'LICENSE' = '14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628'
}
$allPresent = $true
foreach ($relativePath in $requiredFiles.Keys) {
    if (-not (Test-Path -LiteralPath (Join-Path $vendorDir "$package\$relativePath"))) { $allPresent = $false }
}
if (-not $allPresent) {
    Expand-Archive -LiteralPath $archive -DestinationPath $vendorDir -Force -ErrorAction Stop
}
foreach ($relativePath in $requiredFiles.Keys) {
    $installedPath = Join-Path $vendorDir "$package\$relativePath"
    if ((Get-FileHash -LiteralPath $installedPath -Algorithm SHA256).Hash -ne $requiredFiles[$relativePath]) {
        throw "Installed WinDivert file hash mismatch: $installedPath. Stop capture before restoring this package."
    }
}
$driver = Join-Path $vendorDir "$package\x64\WinDivert64.sys"
$signature = Get-AuthenticodeSignature -LiteralPath $driver
if ($signature.Status -ne 'Valid') {
    throw "Driver signature verification failed: $($signature.Status) $($signature.StatusMessage)"
}
Write-Host "WinDivert 2.2.2 ready; archive/files hashes match; driver signature valid."
Write-Host "Driver: $driver"
Write-Host 'This command does not load the driver or change network settings.'
