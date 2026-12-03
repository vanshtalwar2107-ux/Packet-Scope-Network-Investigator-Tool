@echo off
cd /d "%~dp0"
echo Building PacketScope.exe...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_windows.ps1"
pause
