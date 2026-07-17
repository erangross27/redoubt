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
use redoubt_core::{
    Decision, EnforcementMode, Event, EventKind, Policy, QuarantineRecord, QuarantineState, Verdict,
};
use sha2::{Digest, Sha256};
use sysinfo::{Pid, System};
use uuid::Uuid;

/// Executable path prefixes that are never auto-killed, even on a `Deny`. Terminating a signed
/// system binary on a false positive is exactly the kind of self-inflicted damage that would make
/// an autonomous defender worse than none.
const NEVER_KILL_PREFIXES: &[&str] = &[
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/etc/",
    "/Applications/",
    "/Library/Apple/",
    "C:\\Windows",
    "C:\\Program Files",
];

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
    if is_protected_path(&exe) {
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

pub fn is_protected_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    NEVER_KILL_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(&prefix.to_ascii_lowercase()))
}

/// The process identity captured immediately before a manual termination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillTarget {
    pub pid: i32,
    pub name: String,
    pub executable: Option<String>,
}

/// Resolve and guardrail a manually requested kill before invoking the sharp `kill_process` edge.
///
/// Manual and remote commands must not bypass the self-process, protected-name, or protected-path
/// checks used by autonomous response. A missing process is reported before the action, and every
/// uncertain identity fails closed.
pub fn validate_manual_kill(pid: i32, policy: &Policy, self_pid: i32) -> Result<KillTarget> {
    if pid <= 1 {
        bail!("refusing to kill pid {pid}: reserved/unsafe target");
    }
    if pid == self_pid {
        bail!("refusing to target redoubtd itself");
    }

    let pid_value = u32::try_from(pid).map_err(|_| anyhow::anyhow!("invalid pid {pid}"))?;
    let mut system = System::new();
    let sys_pid = Pid::from_u32(pid_value);
    if !system.refresh_process(sys_pid) {
        bail!("pid {pid} was not running");
    }
    let process = system
        .process(sys_pid)
        .ok_or_else(|| anyhow::anyhow!("pid {pid} disappeared before identity verification"))?;
    let name = process.name().to_string();
    let executable = process.exe().map(|path| path.display().to_string());

    validate_manual_kill_identity(pid, &name, executable.as_deref(), policy, self_pid)?;
    Ok(KillTarget {
        pid,
        name,
        executable,
    })
}

/// Validate a manual target and immediately terminate it through the same guarded API.
pub fn guarded_manual_kill(
    pid: i32,
    policy: &Policy,
    self_pid: i32,
) -> Result<(KillTarget, KillOutcome)> {
    let target = validate_manual_kill(pid, policy, self_pid)?;
    let outcome = kill_process(pid)?;
    Ok((target, outcome))
}

fn validate_manual_kill_identity(
    pid: i32,
    name: &str,
    executable: Option<&str>,
    policy: &Policy,
    self_pid: i32,
) -> Result<()> {
    if pid <= 1 {
        bail!("refusing to kill pid {pid}: reserved/unsafe target");
    }
    if pid == self_pid {
        bail!("refusing to target redoubtd itself");
    }
    if policy.is_protected(name) {
        bail!("refusing to kill protected process {name} (pid {pid})");
    }
    let executable = executable
        .ok_or_else(|| anyhow::anyhow!("refusing to kill pid {pid}: executable identity unavailable"))?;
    if is_protected_path(executable) {
        bail!("refusing to kill protected system path {executable} (pid {pid})");
    }
    Ok(())
}

/// The outcome of terminating a process, so callers can report precisely what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    /// Signal delivered; the process was asked to terminate.
    Signalled,
    /// No such process — it had already exited (treated as success by callers that wanted it gone).
    AlreadyGone,
}

/// Terminate `pid` — `SIGKILL` on Unix, `TerminateProcess` (via `taskkill`) on Windows.
///
/// Refuses obviously dangerous targets (pids <= 1) so a stray command can never take down `init`
/// or sweep a whole process group. Returns [`KillOutcome::AlreadyGone`] if the process has already
/// exited, and an error only for a genuine failure (e.g. insufficient privileges).
pub fn kill_process(pid: i32) -> Result<KillOutcome> {
    if pid <= 1 {
        bail!("refusing to kill pid {pid}: reserved/unsafe target");
    }
    #[cfg(unix)]
    {
        kill_unix(pid)
    }
    #[cfg(windows)]
    {
        kill_windows(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        bail!("process termination is not supported on this platform")
    }
}

#[cfg(unix)]
fn kill_unix(pid: i32) -> Result<KillOutcome> {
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

/// Windows has no signals; `taskkill /F` maps to `TerminateProcess`. Exit code 128 means the pid was
/// not found (already gone); anything else non-zero is a real failure (usually access denied).
#[cfg(windows)]
fn kill_windows(pid: i32) -> Result<KillOutcome> {
    use std::process::Command;
    let out = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid.to_string()])
        .output()?;
    match out.status.code() {
        Some(0) => Ok(KillOutcome::Signalled),
        Some(128) => Ok(KillOutcome::AlreadyGone),
        _ => bail!(
            "failed to kill pid {pid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
    }
}

/// Executable path prefixes that are never quarantined — moving or disabling a system binary would
/// harm the OS far more than any payload. Mirrors the never-kill list in spirit. Covers all three
/// OSes; a prefix that can't occur on the running platform simply never matches.
const NEVER_QUARANTINE_PREFIXES: &[&str] = &[
    // macOS / Unix
    "/System/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/etc/",
    "/Applications/",
    "/Library/Apple/",
    // Windows (case-insensitive match handled below)
    "C:\\Windows",
    "C:\\Program Files",
];

/// Move a suspicious file into the quarantine directory and (on Unix) strip its executable bits, so
/// it can no longer run but is preserved for inspection (reversible, unlike deletion).
///
/// Free and local — no entitlement. Refuses to touch system locations. Returns the path the file
/// was moved to. The daemon passes `~/.redoubt/quarantine` as `quarantine_dir`.
#[derive(Debug, Clone)]
pub struct QuarantinedFile {
    pub id: String,
    pub original_path: std::path::PathBuf,
    pub quarantine_path: std::path::PathBuf,
    pub sha256: String,
    pub original_mode: Option<u32>,
}

pub fn quarantine_file(path: &str, quarantine_dir: &std::path::Path) -> Result<QuarantinedFile> {
    let path_cmp = path.to_ascii_lowercase();
    if NEVER_QUARANTINE_PREFIXES
        .iter()
        .any(|p| path_cmp.starts_with(&p.to_ascii_lowercase()))
    {
        bail!("refusing to quarantine a system path: {path}");
    }
    let src = std::path::Path::new(path);
    if !src.exists() {
        bail!("nothing to quarantine — {path} no longer exists");
    }
    let source_metadata = std::fs::symlink_metadata(src)?;
    if source_metadata.file_type().is_symlink() || !source_metadata.is_file() {
        bail!("refusing to quarantine a non-regular file: {path}");
    }

    std::fs::create_dir_all(quarantine_dir)?;
    // Derive a collision-resistant destination name from the file name plus an identity key, so two
    // different payloads with the same basename don't clobber each other.
    let base = src.file_name().and_then(|s| s.to_str()).unwrap_or("payload");
    let id = Uuid::new_v4().to_string();
    let dest = quarantine_dir.join(format!("{base}.{id}.quarantined"));
    let sha256 = sha256_file(src)?;
    #[cfg(unix)]
    let original_mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(source_metadata.permissions().mode())
    };
    #[cfg(not(unix))]
    let original_mode = None;

    // Strip exec bits first (so it's inert even if the move is observed mid-flight), then move.
    // Windows has no exec bit; the move alone removes it from its launch location.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(src) {
        use std::os::unix::fs::PermissionsExt;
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

    Ok(QuarantinedFile {
        id,
        original_path: src.to_path_buf(),
        quarantine_path: dest,
        sha256,
        original_mode,
    })
}

pub fn sha256_file(path: &std::path::Path) -> Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Restore a quarantined file to an explicit safe destination, leaving execute bits disabled.
pub fn restore_quarantined_file(
    record: &QuarantineRecord,
    destination: Option<&std::path::Path>,
) -> Result<std::path::PathBuf> {
    if record.state != QuarantineState::Quarantined {
        bail!("quarantine item {} is not active", record.id);
    }
    let source = std::path::Path::new(&record.quarantine_path);
    let metadata = std::fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("quarantine payload is not a regular file");
    }
    let actual_hash = sha256_file(source)?;
    if actual_hash != record.sha256 {
        bail!("quarantine payload hash mismatch; refusing restore");
    }

    let destination = destination
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from(&record.original_path));
    if !destination.is_absolute()
        || destination
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        bail!("restore destination must be an absolute path without '..'");
    }
    if is_protected_path(&destination.display().to_string()) {
        bail!("refusing to restore into a protected system path");
    }
    if destination.exists() {
        bail!("restore destination already exists: {}", destination.display());
    }
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("restore destination has no parent"))?;
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        bail!("restore parent must be an existing non-symlink directory");
    }

    std::fs::rename(source, &destination)
        .or_else(|_| {
            std::fs::copy(source, &destination).and_then(|_| std::fs::remove_file(source))?;
            Ok::<(), std::io::Error>(())
        })
        .map_err(|e| anyhow::anyhow!("failed to restore quarantine item {}: {e}", record.id))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let safe_mode = record.original_mode.unwrap_or(0o600) & !0o111;
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(safe_mode))?;
    }
    Ok(destination)
}

pub fn delete_quarantined_file(record: &QuarantineRecord) -> Result<()> {
    if record.state != QuarantineState::Quarantined {
        bail!("quarantine item {} is not active", record.id);
    }
    let path = std::path::Path::new(&record.quarantine_path);
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("quarantine payload is not a regular file");
    }
    if sha256_file(path)? != record.sha256 {
        bail!("quarantine payload hash mismatch; refusing delete");
    }
    std::fs::remove_file(path)?;
    Ok(())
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
            signer: None,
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

    #[cfg(unix)]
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
        let item = quarantine_file(payload.to_str().unwrap(), &qdir).unwrap();

        assert!(!payload.exists(), "original should be gone");
        assert!(item.quarantine_path.exists(), "quarantined copy should exist");
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&item.quarantine_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o111, 0, "exec bits should be stripped");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_restore_is_hash_checked_and_non_executable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "redoubt-quar-restore-test-{}-{}",
            std::process::id(),
            redoubt_core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = dir.join("payload");
        std::fs::write(&payload, b"test payload").unwrap();
        std::fs::set_permissions(&payload, std::fs::Permissions::from_mode(0o755)).unwrap();
        let item = quarantine_file(payload.to_str().unwrap(), &dir.join("quarantine")).unwrap();
        let record = QuarantineRecord {
            id: item.id,
            original_path: item.original_path.display().to_string(),
            quarantine_path: item.quarantine_path.display().to_string(),
            sha256: item.sha256,
            signature: redoubt_core::SignatureStatus::Unsigned,
            signer: None,
            quarantined_ms: now_ms(),
            updated_ms: now_ms(),
            incident_id: Some(1),
            decision_ts_ms: Some(1),
            original_mode: item.original_mode,
            state: QuarantineState::Quarantined,
            action_result: "test".into(),
        };
        let destination = dir.join("restored");
        let restored = restore_quarantined_file(&record, Some(&destination)).unwrap();
        assert_eq!(restored, destination);
        assert_eq!(std::fs::read(&restored).unwrap(), b"test payload");
        assert_eq!(
            std::fs::metadata(&restored).unwrap().permissions().mode() & 0o111,
            0
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn quarantine_restore_rejects_traversal_collision_and_replacement() {
        let dir = std::env::temp_dir().join(format!(
            "redoubt-quar-negative-test-{}-{}",
            std::process::id(),
            redoubt_core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = dir.join("payload");
        std::fs::write(&payload, b"original").unwrap();
        let item = quarantine_file(payload.to_str().unwrap(), &dir.join("quarantine")).unwrap();
        let record = QuarantineRecord {
            id: item.id,
            original_path: item.original_path.display().to_string(),
            quarantine_path: item.quarantine_path.display().to_string(),
            sha256: item.sha256,
            signature: redoubt_core::SignatureStatus::Unknown,
            signer: None,
            quarantined_ms: now_ms(),
            updated_ms: now_ms(),
            incident_id: None,
            decision_ts_ms: None,
            original_mode: item.original_mode,
            state: QuarantineState::Quarantined,
            action_result: "test".into(),
        };

        assert!(restore_quarantined_file(&record, Some(std::path::Path::new("relative"))).is_err());
        let traversal = dir.join("safe/../escape");
        assert!(restore_quarantined_file(&record, Some(&traversal)).is_err());
        let collision = dir.join("collision");
        std::fs::write(&collision, b"existing").unwrap();
        assert!(restore_quarantined_file(&record, Some(&collision)).is_err());

        std::fs::write(&record.quarantine_path, b"replaced").unwrap();
        assert!(restore_quarantined_file(&record, Some(&dir.join("restored"))).is_err());
        assert!(delete_quarantined_file(&record).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn quarantine_delete_removes_only_the_verified_payload() {
        let dir = std::env::temp_dir().join(format!(
            "redoubt-quar-delete-test-{}-{}",
            std::process::id(),
            redoubt_core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = dir.join("payload");
        std::fs::write(&payload, b"delete me").unwrap();
        let item = quarantine_file(payload.to_str().unwrap(), &dir.join("quarantine")).unwrap();
        let quarantine_path = item.quarantine_path.clone();
        let record = QuarantineRecord {
            id: item.id,
            original_path: item.original_path.display().to_string(),
            quarantine_path: item.quarantine_path.display().to_string(),
            sha256: item.sha256,
            signature: redoubt_core::SignatureStatus::Unknown,
            signer: None,
            quarantined_ms: now_ms(),
            updated_ms: now_ms(),
            incident_id: None,
            decision_ts_ms: None,
            original_mode: item.original_mode,
            state: QuarantineState::Quarantined,
            action_result: "test".into(),
        };
        delete_quarantined_file(&record).unwrap();
        assert!(!quarantine_path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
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

    #[test]
    fn manual_kill_uses_the_same_identity_guardrails() {
        let policy = enforce_policy();
        assert!(validate_manual_kill_identity(999, "evil", Some("/tmp/evil"), &policy, 999)
            .is_err());
        assert!(validate_manual_kill_identity(
            4242,
            "launchd",
            Some("/tmp/fake"),
            &policy,
            999
        )
        .is_err());
        assert!(validate_manual_kill_identity(
            4242,
            "not-launchd",
            Some("/usr/bin/whoami"),
            &policy,
            999
        )
        .is_err());
        validate_manual_kill_identity(4242, "evil", Some("/tmp/evil"), &policy, 999).unwrap();
    }
}
