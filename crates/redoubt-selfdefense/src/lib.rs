//! # Protect the protector — self-defense and impact detection
//!
//! An autonomous attacker's first move is often to **blind the defender**: kill the agent, unload
//! its service, or tamper with its binary. A defender that dies to a plain `kill` and stays dead is
//! not credible. This crate gives Redoubt two integrity defenses that need no entitlement:
//!
//! * [`SelfDefense`] — fingerprints Redoubt's own critical files (the `redoubtd` binary, the
//!   LaunchAgent that keeps it running, the `redoubtctl` controller) and, on a periodic check,
//!   raises a **Critical** alert if any is modified or deleted. It also leaves a run *sentinel* so
//!   the next start can tell it was **force-killed** (a `SIGKILL` leaves no chance to clean up) — the
//!   LaunchAgent auto-restarts us, and we flag the unclean restart. (MITRE T1562 / T1489.)
//! * [`RansomwareCanary`] — watches the *rate* of file modifications; a burst of many files changed
//!   in seconds is the fingerprint of ransomware encrypting the filesystem, which per-launch scoring
//!   never sees. (MITRE T1486.)
//!
//! Both are honest about their limits (see each type). Neither phones home; everything is local.

use std::collections::VecDeque;
use std::io;
use std::path::{Path, PathBuf};

use redoubt_core::{Alert, Severity};
use tracing::info;

/// Stable 64-bit fingerprint of some bytes (single-process lifetime, so `DefaultHasher` is fine).
fn hash_bytes(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

fn hash_file(path: &Path) -> Option<u64> {
    std::fs::read(path).ok().map(|b| hash_bytes(&b))
}

/// One file Redoubt guards, with the fingerprint it had when we armed.
struct Guarded {
    path: PathBuf,
    /// Plain-language description of what the file is (for the alert).
    kind: &'static str,
    /// `None` if the file was absent at arm time.
    armed_hash: Option<u64>,
}

/// Guards Redoubt's own critical files and detects force-kill restarts.
pub struct SelfDefense {
    guarded: Vec<Guarded>,
    /// A file written while we run and removed on a clean shutdown; a lingering one means the last
    /// instance was terminated without cleanup (SIGKILL / crash).
    sentinel: PathBuf,
}

impl SelfDefense {
    /// Arm protection over Redoubt's real install: this running binary, its LaunchAgent plist, and
    /// the `redoubtctl` controller beside it. Missing files are noted (an attacker *creating* one
    /// later — e.g. re-writing a removed plist — is itself flagged).
    pub fn arm(runtime_dir: &Path) -> Self {
        let mut files: Vec<(PathBuf, &'static str)> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let ctl_name = if cfg!(windows) {
                    "redoubtctl.exe"
                } else {
                    "redoubtctl"
                };
                let ctl = dir.join(ctl_name);
                if ctl.exists() {
                    files.push((ctl, "the redoubtctl controller"));
                }
            }
            files.push((exe, "the redoubtd binary"));
        }

        // The service definition that keeps Redoubt alive — a launchd plist (macOS) or systemd unit
        // (Linux). On Windows the definition lives in the Task Scheduler / SCM store rather than a
        // fingerprintable file, so we guard the binaries only there.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let home = redoubt_core::home_dir();
            #[cfg(target_os = "macos")]
            files.push((
                home.join("Library/LaunchAgents/com.redoubt.redoubtd.plist"),
                "the LaunchAgent that keeps Redoubt running",
            ));
            #[cfg(target_os = "linux")]
            files.push((
                home.join(".config/systemd/user/redoubtd.service"),
                "the systemd unit that keeps Redoubt running",
            ));
        }

        let sd = Self::guarding(files, runtime_dir.join(".sentinel"));
        info!(guarded = sd.guarded.len(), "self-defense armed");
        sd
    }

    /// Arm over an explicit file set (used by [`SelfDefense::arm`], tests, and the proving ground).
    pub fn guarding(files: Vec<(PathBuf, &'static str)>, sentinel: PathBuf) -> Self {
        let guarded = files
            .into_iter()
            .map(|(path, kind)| Guarded {
                armed_hash: hash_file(&path),
                path,
                kind,
            })
            .collect();
        SelfDefense { guarded, sentinel }
    }

    /// The absolute paths under protection (so the caller can add their directories to the watcher).
    pub fn guarded_paths(&self) -> Vec<String> {
        self.guarded
            .iter()
            .map(|g| g.path.display().to_string())
            .collect()
    }

    /// Re-verify every guarded file. A change or disappearance is treated as an attempt to disable
    /// Redoubt — a Critical alert per affected file. Call periodically and at startup.
    pub fn check(&self, now_ms: u64) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for g in &self.guarded {
            let current = hash_file(&g.path);
            let how = match (g.armed_hash, current) {
                (Some(a), Some(c)) if a != c => Some("modified"),
                (Some(_), None) => Some("deleted"),
                (None, Some(_)) => Some("unexpectedly created"),
                _ => None,
            };
            if let Some(how) = how {
                alerts.push(Alert {
                    ts_ms: now_ms,
                    rule_id: "defense_tamper".into(),
                    title: "Redoubt self-defense tripped".into(),
                    severity: Severity::Critical,
                    // T1562.001 Impair Defenses: Disable or Modify Tools.
                    mitre: Some("T1562.001".into()),
                    detail: format!(
                        "{} was {} — an attacker may be trying to disable Redoubt's protection ({})",
                        g.kind,
                        how,
                        g.path.display()
                    ),
                    pid: None,
                });
            }
        }
        alerts
    }

    /// Write the run sentinel. A later start that still finds it knows the previous instance was
    /// terminated without a clean shutdown.
    pub fn mark_running(&self, pid: u32) -> io::Result<()> {
        if let Some(dir) = self.sentinel.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&self.sentinel, pid.to_string())
    }

    /// Remove the sentinel on a graceful shutdown (SIGTERM / Ctrl-C), so a normal stop is not
    /// mistaken for a force-kill.
    pub fn mark_clean_shutdown(&self) {
        let _ = std::fs::remove_file(&self.sentinel);
    }

    /// At startup, *before* [`mark_running`], a lingering sentinel means we did not shut down
    /// cleanly last time — the fingerprint of a `SIGKILL` (which cannot be caught) used to disable
    /// the agent. Returns a High alert to surface for review.
    ///
    /// Honest limit: a hard power loss or OOM-kill also leaves the sentinel, so this is a
    /// *review-worthy* signal, not proof of attack.
    pub fn check_unclean_restart(&self, now_ms: u64) -> Option<Alert> {
        if self.sentinel.exists() {
            Some(Alert {
                ts_ms: now_ms,
                rule_id: "unclean_restart".into(),
                title: "Redoubt restarted after an unclean shutdown".into(),
                severity: Severity::High,
                // T1489 Service Stop.
                mitre: Some("T1489".into()),
                detail: "the previous redoubtd instance ended without a clean shutdown — verify it \
                         was not force-killed to disable defenses (the LaunchAgent auto-restarted it)"
                    .into(),
                pid: None,
            })
        } else {
            None
        }
    }
}

/// Detects ransomware by the *rate* of file modifications: many files changed in a few seconds is
/// the fingerprint of mass encryption, which per-launch scoring never sees.
///
/// Honest limit (free / no entitlement): legitimate bulk operations — `git checkout`, `npm install`,
/// unarchiving — can also modify many files quickly. The threshold is set well above ordinary use,
/// one alert is raised per burst, and the clean discriminator (which process is doing it) needs ESF
/// file-access lineage — Phase 1. It watches whatever directories the sensor is pointed at.
pub struct RansomwareCanary {
    recent: VecDeque<u64>,
    window_ms: u64,
    threshold: usize,
    /// True once we've alerted for the current burst, so one burst is one alert.
    firing: bool,
}

impl Default for RansomwareCanary {
    fn default() -> Self {
        Self::new()
    }
}

impl RansomwareCanary {
    /// Default sensitivity: 40 file modifications within 5 seconds.
    pub fn new() -> Self {
        RansomwareCanary {
            recent: VecDeque::new(),
            window_ms: 5_000,
            threshold: 40,
            firing: false,
        }
    }

    /// Tune the burst detector: `threshold` modifications within `window_ms`.
    pub fn with_limits(threshold: usize, window_ms: u64) -> Self {
        RansomwareCanary {
            recent: VecDeque::new(),
            window_ms,
            threshold,
            firing: false,
        }
    }

    /// Feed one file-modification timestamp. Returns a Critical alert the moment a burst crosses the
    /// threshold (once per burst).
    pub fn observe(&mut self, path: &str, ts_ms: u64) -> Option<Alert> {
        self.recent.push_back(ts_ms);
        while let Some(&front) = self.recent.front() {
            if ts_ms.saturating_sub(front) > self.window_ms {
                self.recent.pop_front();
            } else {
                break;
            }
        }
        let n = self.recent.len();
        if n >= self.threshold {
            if self.firing {
                return None;
            }
            self.firing = true;
            return Some(Alert {
                ts_ms,
                rule_id: "ransomware_mass_modification".into(),
                title: "Possible ransomware — mass file modification".into(),
                severity: Severity::Critical,
                // T1486 Data Encrypted for Impact.
                mitre: Some("T1486".into()),
                detail: format!(
                    "{n} files modified within {}s — the fingerprint of ransomware encrypting the \
                     filesystem (latest: {path})",
                    self.window_ms / 1000
                ),
                pid: None,
            });
        }
        // Reset once activity clearly subsides, so a later burst re-alerts.
        if n <= self.threshold / 2 {
            self.firing = false;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("redoubt-selfdef-{}-{}", tag, std::process::id()))
    }

    #[test]
    fn flags_tampering_with_a_guarded_file() {
        let dir = tempdir("tamper");
        std::fs::create_dir_all(&dir).unwrap();
        let plist = dir.join("com.redoubt.redoubtd.plist");
        std::fs::write(&plist, b"<plist>original</plist>").unwrap();

        let sd = SelfDefense::guarding(
            vec![(plist.clone(), "the LaunchAgent plist")],
            dir.join(".sentinel"),
        );
        // Unchanged → no alert.
        assert!(sd.check(1).is_empty());

        // Attacker rewrites the plist to neuter the service → Critical alert.
        std::fs::write(&plist, b"<plist>disabled</plist>").unwrap();
        let a = sd.check(2);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].severity, Severity::Critical);
        assert_eq!(a[0].mitre.as_deref(), Some("T1562.001"));

        // Deleting it is also caught.
        std::fs::remove_file(&plist).unwrap();
        assert!(!sd.check(3).is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn detects_force_kill_via_sentinel() {
        let dir = tempdir("sentinel");
        std::fs::create_dir_all(&dir).unwrap();
        let sd = SelfDefense::guarding(vec![], dir.join(".sentinel"));

        // Fresh: nothing lingering.
        assert!(sd.check_unclean_restart(1).is_none());
        sd.mark_running(4242).unwrap();
        // A force-kill leaves the sentinel; the next start sees it.
        assert!(sd.check_unclean_restart(2).is_some());
        // A clean shutdown clears it.
        sd.mark_clean_shutdown();
        assert!(sd.check_unclean_restart(3).is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ransomware_burst_trips_once() {
        let mut canary = RansomwareCanary::with_limits(10, 5_000);
        let mut alerts = 0;
        for i in 0..25u64 {
            if canary
                .observe(&format!("/Users/x/Documents/f{i}.enc"), i * 100)
                .is_some()
            {
                alerts += 1;
            }
        }
        assert_eq!(alerts, 1, "a single burst should raise exactly one alert");
    }

    #[test]
    fn slow_file_activity_is_not_ransomware() {
        let mut canary = RansomwareCanary::with_limits(10, 5_000);
        // One file every 2s — ordinary editing, never a burst.
        for i in 0..20u64 {
            assert!(canary.observe("/Users/x/notes.md", i * 2_000).is_none());
        }
    }
}
