@echo off
REM Double-click this file to install Redoubt (Windows 11). It runs the per-user installer — no
REM administrator rights, no account, no payment.
cd /d "%~dp0"
powershell -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
echo.
pause
