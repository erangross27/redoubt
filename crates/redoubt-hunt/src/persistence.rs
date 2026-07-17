//! Dormant-persistence sweep — hunt for auto-run footholds planted before we were watching.
//!
//! On macOS the primary persistence surface is a launchd property list: a `.plist` in a
//! `LaunchAgents` (per-user / per-machine) or `LaunchDaemons` (system) directory that names a
//! program to run and, usually, `RunAtLoad` so it fires at login/boot. A legitimate one points at a
//! signed app inside `/Applications` or a package's `/Library` payload; a malicious one points at a
//! binary sitting in a world-writable staging directory (`/tmp`, `/Users/Shared`, `~/Downloads`) or
//! wears a `com.apple.*` label to hide in plain sight. We parse each plist (XML *and* binary) and
//! raise an alert on those two high-signal shapes.
//!
//! **Honest limits (free / no entitlement):**
//! * Provenance is a **path heuristic**, not a signature check — we flag *where* the target lives,
//!   not a broken signature (that clean discriminator is Phase-1 ESF + `codesign`).
//! * System daemon directories may be unreadable without privilege; those are skipped, not failed.
//! * macOS launchd, Linux systemd/autostart/cron/shell-init, and Windows startup/task/service
//!   surfaces are covered, but parsing remains a high-signal command-path hunt rather than a full
//!   configuration-management inventory.

use std::path::{Path, PathBuf};

use redoubt_core::{Alert, Severity};
use tracing::debug;

/// World-/user-writable staging locations. A persistence entry whose program lives here is the
/// classic "auto-run my dropped payload" shape — kept deliberately tight to avoid flagging the many
/// legitimate agents that point into `/Applications` or a hidden tool dir like `~/.local`.
const SUSPICIOUS_PREFIXES: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/var/tmp/",
    "/Users/Shared/",
    "/private/var/folders/", // per-user temp; sometimes abused for staging
];

/// Our own service label, never flagged as a suspicious foothold.
const OWN_LABEL: &str = "com.redoubt.redoubtd";

/// A parsed launchd persistence entry — just the fields the heuristics need.
#[derive(Debug, Clone)]
pub struct LaunchItem {
    /// The service label (`Label`), or the file stem if absent.
    pub label: String,
    /// The program the entry runs (`Program`, or the first `ProgramArguments` element).
    pub program: Option<String>,
    /// Whether it runs automatically at load (login/boot).
    pub run_at_load: bool,
}

/// Sweeps the host's persistence surfaces for dormant footholds.
pub struct PersistenceSweep {
    /// Each directory to sweep, tagged with whether it is a system *daemon* location (→ T1543.004)
    /// as opposed to a per-user *agent* location (→ T1543.001).
    dirs: Vec<(PathBuf, bool)>,
    /// Program-path prefixes treated as suspicious (the constant set plus host-derived ones like
    /// `~/Downloads`).
    suspicious: Vec<String>,
    /// Whether to include platform-native surfaces in addition to explicit test/macOS directories.
    native: bool,
}

impl PersistenceSweep {
    /// Build the sweep appropriate for the OS we are running on.
    pub fn for_this_host() -> Self {
        #[cfg(target_os = "macos")]
        {
            let mut sweep = Self::macos(std::env::var("HOME").ok().as_deref());
            sweep.native = true;
            sweep
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self {
                dirs: Vec::new(),
                suspicious: SUSPICIOUS_PREFIXES.iter().map(|s| s.to_string()).collect(),
                native: true,
            }
        }
    }

    /// The macOS launchd surfaces. `home` is the user's home directory (for `~/Library/LaunchAgents`
    /// and `~/Downloads`); when absent, the per-user agent directory is skipped.
    pub fn macos(home: Option<&str>) -> Self {
        let mut dirs: Vec<(PathBuf, bool)> = vec![
            (PathBuf::from("/Library/LaunchAgents"), false),
            (PathBuf::from("/Library/LaunchDaemons"), true),
        ];
        let mut suspicious: Vec<String> = SUSPICIOUS_PREFIXES.iter().map(|s| s.to_string()).collect();
        if let Some(home) = home {
            dirs.push((PathBuf::from(home).join("Library/LaunchAgents"), false));
            suspicious.push(format!("{home}/Downloads/"));
        }
        Self {
            dirs,
            suspicious,
            native: false,
        }
    }

    /// Construct a sweep over an explicit directory set (for tests and the proving ground).
    pub fn over(dirs: Vec<(PathBuf, bool)>, suspicious: Vec<String>) -> Self {
        Self {
            dirs,
            suspicious,
            native: false,
        }
    }

    /// Sweep every configured surface and return an alert per suspicious foothold found.
    pub fn scan(&self, now_ms: u64) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if self.native {
            #[cfg(target_os = "linux")]
            alerts.extend(scan_linux_persistence(now_ms));
            #[cfg(target_os = "windows")]
            alerts.extend(scan_windows_persistence(now_ms));
        }
        for (dir, is_daemon) in &self.dirs {
            let entries = match std::fs::read_dir(dir) {
                Ok(e) => e,
                // Unreadable (missing, or needs privilege) → skip, don't fail the whole sweep.
                Err(e) => {
                    debug!(dir = %dir.display(), error = %e, "persistence surface not readable");
                    continue;
                }
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                    continue;
                }
                let Some(item) = read_launch_item(&path) else {
                    continue;
                };
                if let Some(alert) = assess_launch_item(&item, *is_daemon, &self.suspicious, now_ms) {
                    alerts.push(alert);
                }
            }
        }
        alerts
    }
}

#[cfg(target_os = "linux")]
fn scan_linux_persistence(now_ms: u64) -> Vec<Alert> {
    let home = redoubt_core::home_dir();
    let directories = [
        home.join(".config/autostart"),
        home.join(".config/systemd/user"),
        PathBuf::from("/etc/systemd/system"),
        PathBuf::from("/etc/cron.d"),
        PathBuf::from("/var/spool/cron/crontabs"),
    ];
    let mut artifacts = Vec::new();
    for directory in directories {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.path().is_file() {
                artifacts.push(entry.path());
            }
        }
    }
    artifacts.extend([
        home.join(".bashrc"),
        home.join(".bash_profile"),
        home.join(".profile"),
        home.join(".zshrc"),
    ]);

    artifacts
        .into_iter()
        .filter_map(|path| {
            let metadata = std::fs::metadata(&path).ok()?;
            if metadata.len() > 1024 * 1024 {
                return None;
            }
            let content = std::fs::read_to_string(&path).ok()?;
            assess_native_persistence(
                "linux",
                &path.display().to_string(),
                &content,
                now_ms,
            )
        })
        .collect()
}

#[cfg(target_os = "windows")]
fn scan_windows_persistence(now_ms: u64) -> Vec<Alert> {
    use std::process::Command;

    let script = "$rows=@(); \
        Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | ForEach-Object { $rows += \"startup`t$($_.Name)`t$($_.Command)\" }; \
        Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { $name=$_.TaskName; $_.Actions | ForEach-Object { $rows += \"task`t$name`t$($_.Execute) $($_.Arguments)\" } }; \
        Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { $rows += \"service`t$($_.Name)`t$($_.PathName)\" }; \
        $rows";
    let output = match Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return Vec::new(),
    };
    parse_native_persistence_rows(&String::from_utf8_lossy(&output.stdout), now_ms)
}

#[cfg(any(target_os = "windows", test))]
fn parse_native_persistence_rows(text: &str, now_ms: u64) -> Vec<Alert> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.trim().splitn(3, '\t');
            let kind = fields.next()?;
            let name = fields.next()?;
            let command = fields.next()?;
            assess_native_persistence(kind, name, command, now_ms)
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn assess_native_persistence(
    kind: &str,
    name: &str,
    command: &str,
    now_ms: u64,
) -> Option<Alert> {
    let normalized = command.replace('\\', "/").to_ascii_lowercase();
    let suspicious = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/appdata/local/temp/",
        "/users/public/downloads/",
    ];
    let matched = suspicious.iter().find(|prefix| normalized.contains(**prefix))?;
    let mitre = match kind {
        "task" | "cron" => "T1053",
        "service" | "linux" => "T1543",
        _ => "T1547",
    };
    Some(Alert {
        ts_ms: now_ms,
        rule_id: "dormant_persistence_staging_dir".into(),
        title: "Persistence foothold runs from a staging directory".into(),
        severity: Severity::High,
        mitre: Some(mitre.into()),
        detail: format!(
            "{kind} persistence item '{name}' references a writable staging path ({matched}): {}",
            command.trim()
        ),
        pid: None,
    })
}

/// Parse a launchd plist (XML or binary) into the fields we care about. Returns `None` if the file
/// is not a readable plist dictionary.
fn read_launch_item(path: &Path) -> Option<LaunchItem> {
    let value = plist::Value::from_file(path).ok()?;
    let dict = value.as_dictionary()?;
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(String::from)
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string()
        });
    let program = dict
        .get("Program")
        .and_then(|v| v.as_string())
        .map(String::from)
        .or_else(|| {
            dict.get("ProgramArguments")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string())
                .map(String::from)
        });
    let run_at_load = dict
        .get("RunAtLoad")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    Some(LaunchItem {
        label,
        program,
        run_at_load,
    })
}

/// Judge one persistence entry. Returns an alert only for the two high-signal shapes: a program in
/// a world-writable staging directory, or an Apple-label masquerade. Everything else — the vast
/// majority of legitimate agents — is silent.
pub fn assess_launch_item(
    item: &LaunchItem,
    is_daemon: bool,
    suspicious_prefixes: &[String],
    now_ms: u64,
) -> Option<Alert> {
    if item.label == OWN_LABEL {
        return None; // never flag ourselves
    }

    // T1543.001 (per-user LaunchAgent) vs T1543.004 (system LaunchDaemon).
    let mitre = if is_daemon { "T1543.004" } else { "T1543.001" };

    // Signal 1: the program runs from a world-/user-writable staging directory.
    if let Some(program) = &item.program {
        if suspicious_prefixes.iter().any(|p| program.starts_with(p)) {
            let (severity, urgency) = if item.run_at_load {
                (Severity::Critical, "auto-runs at every login/boot")
            } else {
                (Severity::High, "is registered to run on demand")
            };
            return Some(Alert {
                ts_ms: now_ms,
                rule_id: "dormant_persistence_staging_dir".into(),
                title: "Persistence foothold in a staging directory".into(),
                severity,
                mitre: Some(mitre.into()),
                detail: format!(
                    "launchd item '{}' {} a program in a world-writable staging directory: {} — the \
                     classic shape of a dropped payload made persistent, possibly planted before \
                     Redoubt was installed",
                    item.label, urgency, program
                ),
                pid: None,
            });
        }
    }

    // Signal 2: a com.apple.* label living outside /System — impersonating a platform service.
    if item.label.starts_with("com.apple.") {
        return Some(Alert {
            ts_ms: now_ms,
            rule_id: "dormant_persistence_apple_masquerade".into(),
            title: "Persistence item impersonating an Apple service".into(),
            severity: Severity::High,
            mitre: Some(mitre.into()),
            detail: format!(
                "launchd item carries an Apple label '{}' but lives in a user/third-party launch \
                 directory — genuine Apple services live under /System. A common hide-in-plain-sight \
                 persistence trick{}",
                item.label,
                item.program
                    .as_deref()
                    .map(|p| format!(" (runs: {p})"))
                    .unwrap_or_default()
            ),
            pid: None,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(label: &str, program: Option<&str>, run_at_load: bool) -> LaunchItem {
        LaunchItem {
            label: label.into(),
            program: program.map(String::from),
            run_at_load,
        }
    }

    fn prefixes() -> Vec<String> {
        SUSPICIOUS_PREFIXES.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn flags_run_at_load_payload_in_tmp_as_critical() {
        let it = item("com.evil.helper", Some("/tmp/.hidden/payload"), true);
        let a = assess_launch_item(&it, false, &prefixes(), 1).expect("should flag");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(a.mitre.as_deref(), Some("T1543.001"));
    }

    #[test]
    fn flags_on_demand_staging_payload_as_high() {
        let it = item("com.evil.helper", Some("/Users/Shared/dropper"), false);
        let a = assess_launch_item(&it, true, &prefixes(), 1).expect("should flag");
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.mitre.as_deref(), Some("T1543.004")); // daemon
    }

    #[test]
    fn flags_apple_label_masquerade() {
        let it = item("com.apple.softwareupdate", Some("/Users/x/Library/x"), true);
        let a = assess_launch_item(&it, false, &prefixes(), 1).expect("should flag");
        assert_eq!(a.rule_id, "dormant_persistence_apple_masquerade");
    }

    #[test]
    fn does_not_flag_a_legitimate_agent() {
        // A signed app in /Applications, auto-running — the common legitimate case.
        let it = item("com.google.keystone", Some("/Applications/Foo.app/x"), true);
        assert!(assess_launch_item(&it, false, &prefixes(), 1).is_none());
    }

    #[test]
    fn does_not_flag_a_hidden_tool_dir_like_dot_local() {
        // Our installer and many dev tools live under ~/.local — a hidden component alone is NOT
        // suspicious, or we'd flag ourselves and half of Homebrew.
        let it = item("io.dev.tool", Some("/Users/x/.local/bin/tool"), true);
        assert!(assess_launch_item(&it, false, &prefixes(), 1).is_none());
    }

    #[test]
    fn never_flags_our_own_service() {
        let it = item(OWN_LABEL, Some("/tmp/whatever"), true);
        assert!(assess_launch_item(&it, false, &prefixes(), 1).is_none());
    }

    #[test]
    fn scans_a_real_plist_on_disk() {
        let dir = std::env::temp_dir().join(format!("redoubt-hunt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // A malicious-looking XML LaunchAgent pointing at /tmp with RunAtLoad.
        let plist = dir.join("com.evil.persist.plist");
        std::fs::write(
            &plist,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.evil.persist</string>
  <key>ProgramArguments</key><array><string>/tmp/payload</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>"#,
        )
        .unwrap();

        let sweep = PersistenceSweep::over(vec![(dir.clone(), false)], prefixes());
        let alerts = sweep.scan(42);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, Severity::Critical);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flags_linux_and_windows_style_native_persistence_commands() {
        assert!(assess_native_persistence(
            "linux",
            "evil.service",
            "ExecStart=/dev/shm/.cache/payload",
            1,
        )
        .is_some());
        assert!(assess_native_persistence(
            "task",
            "Updater",
            r#"C:\Users\Public\Downloads\payload.exe"#,
            1,
        )
        .is_some());
        assert!(assess_native_persistence(
            "service",
            "Legitimate",
            r#"C:\Program Files\Vendor\agent.exe"#,
            1,
        )
        .is_none());
    }

    #[test]
    fn parses_native_persistence_rows() {
        let rows = "task\tUpdater\tC:\\Users\\Public\\Downloads\\evil.exe\nservice\tGood\tC:\\Program Files\\Good\\good.exe\n";
        let alerts = parse_native_persistence_rows(rows, 1);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].mitre.as_deref(), Some("T1053"));
    }
}
