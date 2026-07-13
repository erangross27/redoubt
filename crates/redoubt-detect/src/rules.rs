//! The MITRE ATT&CK (macOS) rule engine.
//!
//! Each rule inspects one enriched [`Event`] and may emit an [`Alert`] carrying a stable `rule_id`,
//! a severity, the mapped ATT&CK technique, and a human-readable detail. These alerts are the
//! explainable, technique-tagged layer: the brain still makes the allow/deny *decision*, but the
//! alerts are what a responder correlates into incidents (Phase 3) and what an analyst (or the
//! Tier-2 strategist) reads to understand a killchain.
//!
//! Rules here use only signals the entitlement-free sensors actually produce — process launches
//! (with real signature status) and persistence-file writes. Techniques that need Endpoint Security
//! (`DYLD` env, file-access, TCC) are deliberately left for Phase 1 rather than faked.

use redoubt_core::{Alert, Event, EventKind, Policy, ProcessInfo, Severity, SignatureStatus};

/// Parent process names whose spawning of a child signals a download-and-run chain. Deliberately
/// *excludes* interactive shells (`bash`/`sh`/`zsh`): a shell spawning programs is the normal case,
/// and flagging it buries real signal under noise. These are network fetchers and interpreters that
/// spawning a child genuinely warrants a second look at.
const DOWNLOADERS: &[&str] = &[
    "curl", "wget", "fetch", "osascript", "nc", "ncat",
];

/// Evaluate every rule against an enriched event and collect the alerts that fired.
pub fn evaluate(event: &Event, policy: &Policy) -> Vec<Alert> {
    let mut alerts = Vec::new();
    match &event.kind {
        EventKind::ProcessLaunched(p) => {
            rule_suspicious_dir(event, p, policy, &mut alerts);
            rule_downloader_parent(event, p, &mut alerts);
            rule_unsigned_execution(event, p, &mut alerts);
            rule_high_entropy_payload(event, p, policy, &mut alerts);
        }
        EventKind::FileCreated { path } | EventKind::FileModified { path } => {
            rule_persistence_write(event, path, &mut alerts);
            rule_cron_or_login_item(event, path, &mut alerts);
        }
    }
    alerts
}

fn alert(
    event: &Event,
    rule_id: &str,
    title: &str,
    severity: Severity,
    mitre: &str,
    detail: String,
    pid: Option<i32>,
) -> Alert {
    Alert {
        ts_ms: event.ts_ms,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        severity,
        mitre: Some(mitre.to_string()),
        detail,
        pid,
    }
}

/// T1204 — User Execution: a binary run from a staging directory (`/tmp`, `~/Downloads`).
fn rule_suspicious_dir(event: &Event, p: &ProcessInfo, policy: &Policy, out: &mut Vec<Alert>) {
    let exe = p.exe.clone().unwrap_or_default();
    if policy.suspicious_dirs.iter().any(|d| exe.starts_with(d.as_str())) {
        out.push(alert(
            event,
            "exec_from_suspicious_dir",
            "Execution from a staging directory",
            Severity::Medium,
            "T1204",
            format!("{exe} was launched from a suspicious directory"),
            Some(p.pid),
        ));
    }
}

/// T1059 — Command and Scripting Interpreter: a downloader/interpreter spawned this process
/// (the classic `curl … | sh`).
fn rule_downloader_parent(event: &Event, p: &ProcessInfo, out: &mut Vec<Alert>) {
    if let Some(parent) = p.parent_name.as_deref() {
        if DOWNLOADERS.contains(&parent.to_ascii_lowercase().as_str()) {
            out.push(alert(
                event,
                "downloader_spawned_process",
                "Spawned by a downloader/interpreter",
                Severity::Medium,
                "T1059",
                format!("parent process `{parent}` spawned {} — download-and-run pattern", p.name),
                Some(p.pid),
            ));
        }
    }
}

/// T1553 — Subvert Trust Controls: running a binary with no valid signer. Uses the real signature
/// verdict when enriched; falls back to nothing (the path heuristic lives in the brain, not here).
fn rule_unsigned_execution(event: &Event, p: &ProcessInfo, out: &mut Vec<Alert>) {
    let (title, detail, severity) = match p.signature {
        SignatureStatus::Unsigned => (
            "Unsigned binary executed",
            "binary has no identifiable code signer (unsigned or ad-hoc)",
            Severity::Low,
        ),
        SignatureStatus::SignedInvalid => (
            "Invalid code signature",
            "binary has a signature that failed verification — possible tampering",
            Severity::High,
        ),
        _ => return,
    };
    out.push(alert(
        event,
        "untrusted_signature",
        title,
        severity,
        "T1553",
        format!("{}: {detail}", p.exe.clone().unwrap_or_else(|| p.name.clone())),
        Some(p.pid),
    ));
}

/// T1027 — Obfuscated Files or Information: a high-entropy (random-looking) name for a binary run
/// from a staging directory — a dropped payload's fingerprint.
fn rule_high_entropy_payload(event: &Event, p: &ProcessInfo, policy: &Policy, out: &mut Vec<Alert>) {
    let exe = p.exe.clone().unwrap_or_default();
    let from_staging = policy.suspicious_dirs.iter().any(|d| exe.starts_with(d.as_str()));
    if from_staging && name_entropy_bits(&p.name) >= 3.2 {
        out.push(alert(
            event,
            "high_entropy_dropped_payload",
            "High-entropy payload name",
            Severity::Medium,
            "T1027",
            format!("`{}` has a random-looking name and runs from a staging directory", p.name),
            Some(p.pid),
        ));
    }
}

/// T1543.001 / T1543.004 — Create or Modify System Process: a LaunchAgent/LaunchDaemon plist write.
fn rule_persistence_write(event: &Event, path: &str, out: &mut Vec<Alert>) {
    let is_plist = (path.contains("/LaunchAgents/") || path.contains("/LaunchDaemons/"))
        && path.ends_with(".plist");
    if is_plist {
        let daemon = path.contains("/LaunchDaemons/");
        out.push(alert(
            event,
            "launch_item_persistence",
            "LaunchAgent/Daemon persistence",
            if daemon { Severity::High } else { Severity::Medium },
            if daemon { "T1543.004" } else { "T1543.001" },
            format!("persistence artifact written: {path}"),
            None,
        ));
    }
}

/// T1053 (cron) / T1547 (login items): writes to other classic persistence surfaces.
fn rule_cron_or_login_item(event: &Event, path: &str, out: &mut Vec<Alert>) {
    let (technique, what) = if path.contains("/var/at/") || path.starts_with("/etc/periodic/")
        || path.contains("/cron")
    {
        ("T1053", "scheduled-task (cron/at) artifact")
    } else if path.contains("/Library/LaunchAgents/") {
        return; // already covered by the plist rule
    } else if path.ends_with("com.apple.loginitems.plist") || path.contains("/LoginItems/") {
        ("T1547", "login-item persistence artifact")
    } else {
        return;
    };
    out.push(alert(
        event,
        "scheduled_or_login_persistence",
        "Scheduled-task or login-item persistence",
        Severity::Medium,
        technique,
        format!("{what} written: {path}"),
        None,
    ));
}

/// Shannon entropy of a name in bits/char — a compact "is this a random string" measure.
fn name_entropy_bits(name: &str) -> f32 {
    let bytes = name.as_bytes();
    if bytes.len() < 2 {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f32;
    let mut entropy = 0.0f32;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f32 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(name: &str, exe: &str, parent: Option<&str>, sig: SignatureStatus) -> ProcessInfo {
        ProcessInfo {
            pid: 42,
            ppid: 1,
            name: name.into(),
            exe: Some(exe.into()),
            cmd: vec![exe.into()],
            parent_name: parent.map(|s| s.into()),
            signature: sig,
            signer: None,
        }
    }

    fn launch(p: ProcessInfo) -> Event {
        Event::new(EventKind::ProcessLaunched(p))
    }

    /// A path inside a directory the default policy for the *running OS* treats as a suspicious
    /// staging area (`/tmp` on Unix, `%USERPROFILE%\Downloads` on Windows), so the rule fires on
    /// every platform — a hardcoded `/tmp/...` silently matches nothing on Windows.
    fn suspicious_exe(name: &str) -> String {
        let dir = Policy::default()
            .suspicious_dirs
            .into_iter()
            .next()
            .expect("default policy always lists at least one suspicious dir");
        let sep = if dir.contains('\\') { '\\' } else { '/' };
        format!("{dir}{sep}{name}")
    }

    #[test]
    fn tmp_launch_maps_to_t1204() {
        let e = launch(proc("x", &suspicious_exe("x"), None, SignatureStatus::Unknown));
        let alerts = evaluate(&e, &Policy::default());
        assert!(alerts.iter().any(|a| a.mitre.as_deref() == Some("T1204")));
    }

    #[test]
    fn tampered_signature_is_high_severity_t1553() {
        let e = launch(proc("x", "/opt/x", None, SignatureStatus::SignedInvalid));
        let alerts = evaluate(&e, &Policy::default());
        let a = alerts.iter().find(|a| a.mitre.as_deref() == Some("T1553")).unwrap();
        assert_eq!(a.severity, Severity::High);
    }

    #[test]
    fn apple_binary_raises_no_signature_alert() {
        let e = launch(proc("ls", "/bin/ls", None, SignatureStatus::Apple));
        let alerts = evaluate(&e, &Policy::default());
        assert!(!alerts.iter().any(|a| a.rule_id == "untrusted_signature"));
    }

    #[test]
    fn launchdaemon_plist_is_t1543_004_high() {
        let e = Event::new(EventKind::FileCreated {
            path: "/Library/LaunchDaemons/com.evil.plist".into(),
        });
        let alerts = evaluate(&e, &Policy::default());
        let a = alerts.iter().find(|a| a.rule_id == "launch_item_persistence").unwrap();
        assert_eq!(a.mitre.as_deref(), Some("T1543.004"));
        assert_eq!(a.severity, Severity::High);
    }
}
