# 08 — Packaging & install (macOS, Linux, Windows)

Redoubt ships as two small native binaries — `redoubtd` (the daemon) and `redoubtctl` (the
controller) — plus a per-platform installer that registers the daemon as an always-on **per-user**
background service. No administrator/root rights, no Apple Developer account, no payment. Everything
runs locally; nothing registers with a cloud.

The same design on every OS: the daemon is supervised by the platform's native user-session service
manager, restarted automatically if it stops (the "KeepAlive" property), and it keeps its state in a
`.redoubt` directory in your home.

| OS | Supervisor | Service definition | State dir |
| --- | --- | --- | --- |
| macOS | LaunchAgent (`launchd`) | `~/Library/LaunchAgents/com.redoubt.redoubtd.plist` | `~/.redoubt` |
| Linux | systemd **user** unit | `~/.config/systemd/user/redoubtd.service` | `~/.redoubt` |
| Windows 11 | Scheduled Task (per-user, at logon) | Task `Redoubt` (Task Scheduler) | `%USERPROFILE%\.redoubt` |

## Install from a release package (recommended)

Each GitHub Release attaches a self-contained package per platform, containing the prebuilt binaries
and the installer. Download the one for your OS, unpack it, and run the installer.

**macOS** (`redoubt-macos-arm64.tar.gz` / `redoubt-macos-x64.tar.gz`):

```sh
tar -xzf redoubt-macos-arm64.tar.gz && cd redoubt-macos-arm64
./install.sh              # MONITOR mode (advisory, safe default)
./install.sh --enforce    # ENFORCE mode (autonomous detect-and-kill)
```

**Linux** (`redoubt-linux-x64.tar.gz`):

```sh
tar -xzf redoubt-linux-x64.tar.gz && cd redoubt-linux-x64
./install.sh              # or: ./install.sh --enforce
redoubtctl status
# live log:  journalctl --user -u redoubtd -f
```

**Windows 11** (`redoubt-windows-x64.zip`) — unzip, then in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
# or, for autonomous kill:
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Enforce
```

The installer registers a hidden per-user Scheduled Task (no admin needed), so the daemon starts at
logon and runs with no visible window. `redoubtctl.exe status` is added to your PATH.

## Install from source

Any OS with a Rust toolchain: clone the repo and run the platform installer from `dist/`. The same
scripts build with `cargo build --release` when no prebuilt binary sits beside them.

```sh
./dist/install.sh              # macOS
./dist/linux/install.sh        # Linux
```

```powershell
powershell -ExecutionPolicy Bypass -File .\dist\windows\install.ps1   # Windows
```

## Uninstall

```sh
./uninstall.sh          # macOS / Linux (from the package or dist/)   — add --purge to also delete ~/.redoubt
```

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1              # Windows  (-Purge to delete state)
```

## How packages are built locally

Redoubt intentionally has no hosted CI or automated release workflow. Build and verify each package
on the matching native operating system:

1. Run `./scripts/check-local.sh` (or the equivalent commands on Windows).
2. Run `cargo build --release` for `redoubtd` + `redoubtctl` on each target
   (`aarch64`/`x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`).
3. Bundle the binaries + the matching installer + README/LICENSE into a `.tar.gz` (Unix) or `.zip`
   (Windows).
4. Generate checksums and the SBOM locally, then manually attach the verified artifacts to a GitHub
   Release.

Cut a release:

```sh
git tag v0.1.0
git push origin v0.1.0
```

The repository hook rejects hosted-CI manifests. Native Windows and Linux behavior must be tested on
those systems before making cross-platform claims; a local macOS run is not a substitute.

## Honest platform notes

- **Core defense is cross-platform.** Process + file sensing (`notify` + `sysinfo`), the Decision
  Brain, active deception (honeytokens), self-defense (tamper + force-kill + ransomware canary), and
  the guardrailed kill/quarantine response run on all three OSes.
- **Signature enrichment is macOS-only today.** `codesign` gives a real provenance verdict on macOS;
  Linux/Windows fall back to the provenance-by-path heuristic. Windows Authenticode
  (`WinVerifyTrust`) and Linux package provenance are the natural slot-ins.
- **The proactive hunts are macOS-rich.** The dormant-persistence sweep parses launchd surfaces, and
  the beacon hunt uses `lsof` (macOS/Linux). The Linux persistence surfaces (systemd/autostart/cron)
  and the Windows equivalents (Run keys, Startup, scheduled tasks, `netstat`) are the next additions.
- **No code signing on the packages yet.** Release binaries are unsigned, so first launch may warn
  (macOS Gatekeeper, Windows SmartScreen). Signing/notarization needs a paid developer certificate,
  deferred with the rest of the paid tier.
