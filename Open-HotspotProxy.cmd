@echo off
if exist "%~dp0dist\HotspotProxy.exe" (
    start "" "%~dp0dist\HotspotProxy.exe"
    exit /b
)
if not exist "%~dp0rust-forwarder\target\release\hotspot-forwarder.exe" (
    echo Build the desktop app first. See README.md
    pause
    exit /b 1
)
start "" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "%~dp0rust-forwarder\Start-Desktop.ps1"
