//! Response actions — the brain's enforcing hand.
//!
//! Phase 0 ships one action: terminate a process. It is deliberately isolated in its own crate
//! because this is the sharp edge of the system — the code that *acts* on a verdict. Keeping it
//! small and auditable matters, and it gives quarantine / network-isolation (Phase 3) a natural
//! home to grow into behind the same interface.
//!
//! [`evaluate_auto_response`] is the guardrail between a verdict and that sharp edge: it decides
//! whether the brain is *allowed* to autonomously kill on its own `Deny`. This is what makes
//! Redoubt an actual defender (not just an advisor) on a machine with no Apple entitlement — but
//! auto-killing the wrong process is far worse than missing one, so the guardrails are strict and
//! the default mode is monitor-only.

use anyhow::{bail, Result};
use redoubt_core::{Decision, EnforcementMode, Event, EventKind, Policy, Verdict};

/// Executable path prefixes that are never auto-killed, even on a `Deny`. Terminating a signed
/// system binary on a false positive is exactly the kind of self-inflicted damage that would make
/// an autonomous defender worse than none.
const NEVER_KILL_PREFIXES: &[&str] = &["/System/", "/usr/lib/", "/sbin/", "/usr/sbin/"];

/// The result of deciding whether to autonomously act on a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoResponse {
    /// Guardrails passed: terminate this pid. `reason` explains why acting was justified.
    Kill { pid: i32, reason: String },
    /// Do not act. `why` records which gate or guardrail stopped it (for the audit log).
    Skip { why: String },
}

/// Decide whether the brain may autonomously kill the process an event concerns.
///
/// Every gate is fail-safe: anything unclear resolves to [`AutoResponse::Skip`]. `self_pid` is the
/// daemon's own pid, which must never be a target. The order matters — cheap policy gates first,
/// then the identity/critical-process guardrails.
pub fn evaluate_auto_response(
    decision: &Decision,
    event: &Event,
    policy: &Policy,
    self_pid: i32,
) -> AutoResponse {
    let skip = |why: &str| AutoResponse::Skip { why: why.to_string() };

    // --- Policy gates ---
    if policy.enforcement != EnforcementMode::Enforce {
        return skip("monitor mode — not enforcing");
    }
    if decision.verdict != Verdict::Deny {
        return skip("verdict is not deny");
    }
    if decision.score < policy.auto_response_min_score {
        return skip("score below auto-response threshold");
    }

    // --- Target identification ---
    let proc = match &event.kind {
        EventKind::ProcessLaunched(p) => p,
        _ => return skip("event has no process to act on"),
    };
    let pid = proc.pid;
    let exe = proc.exe.clone().unwrap_or_default();

    // --- Safety guardrails ---
    if pid <= 1 {
        return skip("refusing to target a reserved pid");
    }
    if pid == self_pid {
        return skip("refusing to target redoubtd itself");
    }
    if policy.is_protected(&proc.name) {
        return skip("process is on the protected list");
    }
    if NEVER_KILL_PREFIXES.iter().any(|p| exe.starts_with(p)) {
        return skip("executable is a protected system path");
    }

    AutoResponse::Kill {
        pid,
        reason: format!(
            "autonomous response: score {:.2} ≥ {:.2} on a denied launch of {}",
            decision.score,
            policy.auto_response_min_score,
            if exe.is_empty() { &proc.name } else { &exe }
        ),
    }
}

/// The outcome of terminating a process, so callers can report precisely what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    /// Signal delivered; the process was asked to terminate.
    Signalled,
    /// No such process — it had already exited (treated as success by callers that wanted it gone).
    AlreadyGone,
}

/// Terminate `pid` with `SIGKILL`.
///
/// Refuses obviously dangerous targets (pids <= 1) so a stray command can never take down `init`
/// or sweep a whole process group. Returns [`KillOutcome::AlreadyGone`] if the process has already
/// exited, and an error only for a genuine failure (e.g. insufficient privileges).
pub fn kill_process(pid: i32) -> Result<KillOutcome> {
    if pid <= 1 {
        bail!("refusing to kill pid {pid}: reserved/unsafe target");
    }

    // SAFETY: `kill(2)` is a plain syscall with no memory effects; we only read `errno` after.
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    if rc == 0 {
        return Ok(KillOutcome::Signalled);
    }

    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(KillOutcome::AlreadyGone),
        Some(libc::EPERM) => bail!("not permitted to kill pid {pid} (try running redoubtd with more privilege)"),
        _ => bail!("failed to kill pid {pid}: {err}"),
    }
}

/// Executable path prefixes that are never quarantined — moving or disabling a system binary would
/// harm the OS far more than any payload. Mirrors the never-kill list in spirit.
const NEVER_QUARANTINE_PREFIXES: &[&str] =
    &["/System/", "/usr/", "/bin/", "/sbin/", "/Applications/", "/Library/Apple/"];

/// Move a suspicious file into the quarantine directory and strip its executable bits, so it can no
/// longer run but is preserved for inspection (reversible, unlike deletion).
///
/// Free and local — no entitlement. Refuses to touch system/Apple locations. Returns the path the
/// file was moved to. The daemon passes `~/.redoubt/quarantine` as `quarantine_dir`.
pub fn quarantine_file(path: &str, quarantine_dir: &std::path::Path) -> Result<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    if NEVER_QUARANTINE_PREFIXES.iter().any(|p| path.starts_with(p)) {
        bail!("refusing to quarantine a system path: {path}");
    }
    let src = std::path::Path::new(path);
    if !src.exists() {
        bail!("nothing to quarantine — {path} no longer exists");
    }

    std::fs::create_dir_all(quarantine_dir)?;
    // Derive a collision-resistant destination name from the file name plus its inode, so two
    // different payloads with the same basename don't clobber each other.
    let base = src.file_name().and_then(|s| s.to_str()).unwrap_or("payload");
    let ino = std::fs::metadata(src).map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.ino()
    })?;
    let dest = quarantine_dir.join(format!("{base}.{ino}.quarantined"));

    // Strip exec bits first (so it's inert even if the move is observed mid-flight), then move.
    if let Ok(meta) = std::fs::metadata(src) {
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() & !0o111);
        let _ = std::fs::set_permissions(src, perms);
    }
    std::fs::rename(src, &dest)
        .or_else(|_| {
            // rename fails across filesystems — fall back to copy + remove.
            std::fs::copy(src, &dest).and_then(|_| std::fs::remove_file(src))?;
            Ok::<(), std::io::Error>(())
        })
        .map_err(|e| anyhow::anyhow!("failed to quarantine {path}: {e}"))?;

    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use redoubt_core::{now_ms, DecisionSource, ProcessInfo};

    #[test]
    fn refuses_unsafe_pids() {
        assert!(kill_process(1).is_err());
        assert!(kill_process(0).is_err());
        assert!(kill_process(-1).is_err());
    }

    #[test]
    fn missing_process_reports_already_gone() {
        // A pid we are essentially certain is not live.
        let outcome = kill_process(2_000_000_000).unwrap();
        assert_eq!(outcome, KillOutcome::AlreadyGone);
    }

    fn deny(pid: i32, name: &str, exe: &str, score: f32) -> (Decision, Event) {
        let decision = Decision {
            ts_ms: now_ms(),
            verdict: Verdict::Deny,
            score,
            confidence: 0.5,
            reasons: vec![],
            source: DecisionSource::Model,
            escalate: false,
            pid: Some(pid),
        };
        let event = Event::new(EventKind::ProcessLaunched(ProcessInfo {
            pid,
            ppid: 100,
            name: name.into(),
            exe: Some(exe.into()),
            cmd: vec![exe.into()],
            parent_name: None,
            signature: redoubt_core::SignatureStatus::Unknown,
        }));
        (decision, event)
    }

    fn enforce_policy() -> Policy {
        Policy {
            enforcement: EnforcementMode::Enforce,
            ..Policy::default()
        }
    }

    #[test]
    fn monitor_mode_never_acts() {
        let (d, e) = deny(4242, "evil", "/tmp/evil", 0.99);
        let r = evaluate_auto_response(&d, &e, &Policy::default(), 999);
        assert!(matches!(r, AutoResponse::Skip { .. }));
    }

    #[test]
    fn enforce_kills_a_confident_deny() {
        let (d, e) = deny(4242, "evil", "/tmp/evil", 0.99);
        let r = evaluate_auto_response(&d, &e, &enforce_policy(), 999);
        assert_eq!(r, AutoResponse::Kill { pid: 4242, reason: match &r {
            AutoResponse::Kill { reason, .. } => reason.clone(),
            _ => unreachable!(),
        }});
    }

    #[test]
    fn enforce_skips_low_score() {
        let (d, e) = deny(4242, "evil", "/tmp/evil", 0.82); // deny, but below 0.90 auto-kill gate
        let r = evaluate_auto_response(&d, &e, &enforce_policy(), 999);
        assert!(matches!(r, AutoResponse::Skip { .. }));
    }

    #[test]
    fn quarantine_moves_and_disables_a_file() {
        let dir = std::env::temp_dir().join(format!("redoubt-quar-test-{}", std::process::id()));
        let payload = dir.join("payload");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&payload, b"#!/bin/sh\necho evil").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&payload, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let qdir = dir.join("quarantine");
        let dest = quarantine_file(payload.to_str().unwrap(), &qdir).unwrap();

        assert!(!payload.exists(), "original should be gone");
        assert!(dest.exists(), "quarantined copy should exist");
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0, "exec bits should be stripped");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn refuses_to_quarantine_system_paths() {
        let qdir = std::env::temp_dir().join("redoubt-quar-never");
        assert!(quarantine_file("/bin/ls", &qdir).is_err());
        assert!(quarantine_file("/usr/bin/whoami", &qdir).is_err());
    }

    #[test]
    fn never_kills_itself_or_protected_or_system() {
        // Own pid.
        let (d, e) = deny(999, "evil", "/tmp/evil", 0.99);
        assert!(matches!(evaluate_auto_response(&d, &e, &enforce_policy(), 999), AutoResponse::Skip { .. }));
        // Protected name.
        let (d, e) = deny(4242, "launchd", "/sbin/launchd", 0.99);
        assert!(matches!(evaluate_auto_response(&d, &e, &enforce_policy(), 999), AutoResponse::Skip { .. }));
        // Protected system path.
        let (d, e) = deny(4242, "somethingsigned", "/System/Library/x", 0.99);
        assert!(matches!(evaluate_auto_response(&d, &e, &enforce_policy(), 999), AutoResponse::Skip { .. }));
    }
}
