//! # Detection depth — the brain's richer senses (Phase 2)
//!
//! `redoubt-detect` sits between the raw sensor stream and the Decision Brain. For each event it:
//!
//! 1. **Enriches** it — most importantly, replaces the Phase-0 "unsigned = not under a trusted
//!    path" guess with a **real `codesign` verdict** ([`enrich`]), so the brain decides on the truth
//!    of a binary's provenance rather than a heuristic.
//! 2. **Detects** — runs the MITRE ATT&CK (macOS) [`rules`] engine (and, with the `yara` feature,
//!    a YARA content scan) to produce technique-tagged [`Alert`]s.
//!
//! The brain still owns the allow/deny *decision*; detection makes that decision better-informed and
//! gives incident correlation (Phase 3) and the Tier-2 strategist (Phase 5) something structured to
//! reason over. Nothing here needs an Apple entitlement — `codesign` and YARA are free and local.

use redoubt_core::{Alert, Event, EventKind, Policy};

pub mod enrich;
pub mod rules;

#[cfg(feature = "yara")]
pub mod yara;

use enrich::SignatureCache;

/// The detection engine. Holds the signature cache (and, with `yara`, the compiled ruleset) so the
/// expensive setup happens once. Cheap to share behind a reference across the event loop.
pub struct DetectionEngine {
    signatures: SignatureCache,
    #[cfg(feature = "yara")]
    yara: Option<yara::YaraScanner>,
}

impl Default for DetectionEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl DetectionEngine {
    pub fn new() -> Self {
        DetectionEngine {
            signatures: SignatureCache::new(),
            #[cfg(feature = "yara")]
            yara: yara::YaraScanner::with_builtin_rules()
                .map_err(|e| tracing::warn!(error = %e, "YARA rules failed to compile; scanning disabled"))
                .ok(),
        }
    }

    /// Fill in real signature status on a process-launch event, in place, before the brain sees it.
    /// A no-op for non-process events. Idempotent and cached.
    pub fn enrich(&self, event: &mut Event) {
        if let EventKind::ProcessLaunched(p) = &mut event.kind {
            if let Some(exe) = p.exe.clone() {
                let details = self.signatures.verify(&exe);
                p.signature = details.status;
                p.signer = details.signer;
            }
        }
    }

    /// Produce the technique-tagged alerts for an (already-enriched) event: the MITRE rule engine
    /// plus, when compiled with the `yara` feature, a YARA content scan of *suspect* executables.
    #[cfg_attr(not(feature = "yara"), allow(unused_mut))]
    pub fn detect(&self, event: &Event, policy: &Policy) -> Vec<Alert> {
        let mut alerts = rules::evaluate(event, policy);

        #[cfg(feature = "yara")]
        if let (Some(scanner), EventKind::ProcessLaunched(p)) = (&self.yara, &event.kind) {
            if let Some(exe) = &p.exe {
                // Bound YARA cost: only scan executables that already look suspect — untrusted
                // provenance, or run from a staging directory.
                let untrusted = matches!(
                    p.signature,
                    redoubt_core::SignatureStatus::Unsigned | redoubt_core::SignatureStatus::SignedInvalid
                );
                let from_staging = policy.suspicious_dirs.iter().any(|d| exe.starts_with(d.as_str()));
                if untrusted || from_staging {
                    alerts.extend(scanner.scan_path(exe, event, Some(p.pid)));
                }
            }
        }

        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::{ProcessInfo, SignatureStatus};

    /// A path inside a directory the default policy for the *running OS* treats as a suspicious
    /// staging area (`/tmp` on Unix, `%USERPROFILE%\Downloads` on Windows), so the detection
    /// engine flags it on every platform rather than only where `/tmp` happens to be suspicious.
    fn suspicious_exe(name: &str) -> String {
        let dir = Policy::default()
            .suspicious_dirs
            .into_iter()
            .next()
            .expect("default policy always lists at least one suspicious dir");
        let sep = if dir.contains('\\') { '\\' } else { '/' };
        format!("{dir}{sep}{name}")
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn enrich_fills_apple_signature_for_platform_binary() {
        let engine = DetectionEngine::new();
        let mut event = Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid: 1,
            ppid: 0,
            name: "ls".into(),
            exe: Some("/bin/ls".into()),
            cmd: vec!["/bin/ls".into()],
            parent_name: None,
            signature: SignatureStatus::Unknown,
            signer: None,
        }));
        engine.enrich(&mut event);
        if let EventKind::ProcessLaunched(p) = &event.kind {
            assert_eq!(p.signature, SignatureStatus::Apple);
        } else {
            panic!("wrong event kind");
        }
    }

    // An unsigned binary launched from a staging dir must raise a MITRE-tagged alert — on every OS.
    #[test]
    fn detect_tags_a_staging_dir_launch() {
        let engine = DetectionEngine::new();
        let exe = suspicious_exe("x");
        let event = Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid: 1,
            ppid: 0,
            name: "x".into(),
            exe: Some(exe.clone()),
            cmd: vec![exe],
            parent_name: None,
            signature: SignatureStatus::Unsigned,
            signer: None,
        }));
        let alerts = engine.detect(&event, &Policy::default());
        assert!(!alerts.is_empty());
        assert!(alerts.iter().any(|a| a.mitre.is_some()));
    }
}
