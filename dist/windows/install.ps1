<#
.SYNOPSIS
    Install Redoubt as an always-on per-user background service on Windows 11 — no admin, no payment.

.DESCRIPTION
    Copies the binaries into %LOCALAPPDATA%\Redoubt\bin and registers a per-user Scheduled Task that
    starts redoubtd at logon and restarts it if it stops (the KeepAlive equivalent). It runs in your
    own session via a hidden launcher, so no console window appears and no administrator rights are
    needed — mirroring the macOS LaunchAgent / Linux systemd-user model.

    Works two ways: from a release zip (uses the prebuilt .exe files beside this script) or from a
    source checkout (builds with cargo). Re-run any time to upgrade; it re-registers in place.

.PARAMETER Enforce
    Install in ENFORCE mode (the brain autonomously kills processes it confidently denies). Omit for
    the safe MONITOR default (advisory only).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\dist\windows\install.ps1
    powershell -ExecutionPolicy Bypass -File .\dist\windows\install.ps1 -Enforce
#>
param([switch]$Enforce)

$ErrorActionPreference = "Stop"
$TaskName   = "Redoubt"
$InstallDir = Join-Path $env:LOCALAPPDATA "Redoubt\bin"
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path

# --- Resolve the binaries: prefer prebuilt ones beside this script, else build from source. ---
if ((Test-Path "$ScriptDir\redoubtd.exe") -and (Test-Path "$ScriptDir\redoubtctl.exe")) {
    Write-Host "==> Using prebuilt binaries from $ScriptDir"
    $daemonSrc = "$ScriptDir\redoubtd.exe"
    $ctlSrc    = "$ScriptDir\redoubtctl.exe"
} elseif ((Get-Command cargo -ErrorAction SilentlyContinue) -and (Test-Path "$ScriptDir\..\..\Cargo.toml")) {
    Write-Host "==> Building release binaries (cargo build --release)"
    Push-Location "$ScriptDir\..\.."
    cargo build --release -p redoubt-daemon -p redoubtctl
    Pop-Location
    $daemonSrc = "$ScriptDir\..\..\target\release\redoubtd.exe"
    $ctlSrc    = "$ScriptDir\..\..\target\release\redoubtctl.exe"
} else {
    Write-Error "no prebuilt binaries beside this script and cargo is unavailable to build them."
    exit 1
}

Write-Host "==> Installing binaries to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $env:USERPROFILE ".redoubt") | Out-Null
Copy-Item $daemonSrc (Join-Path $InstallDir "redoubtd.exe")  -Force
Copy-Item $ctlSrc    (Join-Path $InstallDir "redoubtctl.exe") -Force
$daemon = Join-Path $InstallDir "redoubtd.exe"

# --- Hidden launcher: runs the console daemon with no visible window, no admin. ---
$vbs = Join-Path $InstallDir "redoubtd-launch.vbs"
'CreateObject("WScript.Shell").Run """' + $daemon + '""", 0, False' | Set-Content -Encoding ASCII $vbs

# --- Enforcement mode via a per-user environment variable the daemon reads at start. ---
if ($Enforce) {
    [Environment]::SetEnvironmentVariable("REDOUBT_ENFORCE", "1", "User")
    $env:REDOUBT_ENFORCE = "1"
    Write-Host "    mode: ENFORCE (Redoubt will autonomously kill processes it confidently denies)"
} else {
    [Environment]::SetEnvironmentVariable("REDOUBT_ENFORCE", $null, "User")
    Write-Host "    mode: MONITOR (advisory only - flip later with: redoubtctl mode enforce)"
}

# --- Register the per-user Scheduled Task (runs at logon, restarts on failure). ---
Write-Host "==> Registering the '$TaskName' scheduled task (per-user, no admin)"
$action   = New-ScheduledTaskAction -Execute "wscript.exe" -Argument ('"' + $vbs + '"')
$trigger  = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

# --- Put the binaries on the user PATH so `redoubtctl` just works in a new shell. ---
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$InstallDir", "User")
    Write-Host "    added $InstallDir to your PATH (restart your shell to pick it up)"
}

Start-Sleep -Seconds 1
Write-Host "==> Running post-install health check"
& (Join-Path $InstallDir "redoubtctl.exe") doctor
if ($LASTEXITCODE -ne 0) {
    throw "Redoubt post-install health check failed (exit $LASTEXITCODE)"
}
Write-Host ""
Write-Host "==> Redoubt installed and running."
Write-Host "    Status:  `"$InstallDir\redoubtctl.exe`" status"
Write-Host "    Enforce: `"$InstallDir\redoubtctl.exe`" mode enforce   (autonomous kill)"
Write-Host "    Remove:  powershell -ExecutionPolicy Bypass -File `"$ScriptDir\uninstall.ps1`""
