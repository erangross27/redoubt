<#
.SYNOPSIS
    Remove the Redoubt per-user service installed by dist\windows\install.ps1.

.DESCRIPTION
    Stops and unregisters the 'Redoubt' scheduled task and deletes the installed binaries. Leaves
    your learned baseline (%USERPROFILE%\.redoubt) in place unless you pass -Purge.

.PARAMETER Purge
    Also delete %USERPROFILE%\.redoubt (baseline, logs).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\dist\windows\uninstall.ps1
    powershell -ExecutionPolicy Bypass -File .\dist\windows\uninstall.ps1 -Purge
#>
param([switch]$Purge)

$ErrorActionPreference = "SilentlyContinue"
$TaskName   = "Redoubt"
$InstallDir = Join-Path $env:LOCALAPPDATA "Redoubt"

Write-Host "==> Stopping and unregistering the scheduled task"
Stop-ScheduledTask -TaskName $TaskName
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false

# Stop any running daemon before deleting its files.
Get-Process redoubtd -ErrorAction SilentlyContinue | Stop-Process -Force

Write-Host "==> Removing files"
Remove-Item -Recurse -Force (Join-Path $InstallDir "bin")
[Environment]::SetEnvironmentVariable("REDOUBT_ENFORCE", $null, "User")

if ($Purge) {
    Write-Host "==> Purging %USERPROFILE%\.redoubt (baseline, logs)"
    Remove-Item -Recurse -Force (Join-Path $env:USERPROFILE ".redoubt")
} else {
    Write-Host "    Kept %USERPROFILE%\.redoubt (learned baseline). Pass -Purge to delete it."
}

Write-Host "==> Redoubt uninstalled."
