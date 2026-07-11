//! Feature extraction: turn a raw [`Event`] into the numeric [`Features`] vector the brain scores.
//!
//! Extraction is where the host baseline enters the picture (via `path_rarity`), so the same
//! binary looks progressively less anomalous the more this host runs it. Everything here is cheap
//! and allocation-light — it sits on the path toward the eventual sub-millisecond `AUTH` budget.

use redoubt_core::{Event, EventKind, Features, Policy, ProcessInfo};

use crate::{exe_path, HostBaseline};

/// Directories whose binaries we treat as trusted provenance (Phase-0 proxy for "code-signed").
/// A real signature check (Security.framework / `codesign`) replaces this in Phase 1.
const TRUSTED_PREFIXES: &[&str] = &[
    "/usr/",
    "/bin/",
    "/sbin/",
    "/System/",
    "/Applications/",
    "/Library/Apple/",
];

/// Parent process names that, when they spawn something, signal a download-and-run chain.
const DOWNLOADERS: &[&str] = &[
    "curl", "wget", "fetch", "osascript", "python", "python3", "ruby", "perl", "nc", "ncat",
];

/// Extract the feature vector for `event`, given the active `policy` and the learned `baseline`.
pub fn extract(event: &Event, policy: &Policy, baseline: &HostBaseline) -> Features {
    let mut f = Features {
        launch_hour_norm: ((event.ts_ms / 3_600_000) % 24) as f32 / 23.0,
        ..Features::default()
    };

    match &event.kind {
        EventKind::ProcessLaunched(p) => process_features(p, policy, baseline, &mut f),
        EventKind::FileCreated { path } | EventKind::FileModified { path } => {
            f.is_persistence_write = if is_persistence_path(path) { 1.0 } else { 0.0 };
            // File events carry no host-rarity signal yet; leave rarity neutral.
            f.path_rarity = 0.5;
        }
    }
    f
}

fn process_features(p: &ProcessInfo, policy: &Policy, baseline: &HostBaseline, f: &mut Features) {
    let exe = exe_path(p);

    f.from_suspicious_dir = if policy
        .suspicious_dirs
        .iter()
        .any(|d| exe.starts_with(d.as_str()))
    {
        1.0
    } else {
        0.0
    };

    // Prefer a real code-signature verdict (Phase-2 enrichment) when we have one; otherwise fall
    // back to the path heuristic. This is what stops a developer Mac full of legitimately-unsigned
    // Homebrew/cargo binaries from all reading as suspicious.
    f.unsigned_or_unknown = match p.signature.is_untrusted() {
        Some(true) => 1.0,
        Some(false) => 0.0,
        None => {
            if is_trusted_path(&exe) {
                0.0
            } else {
                1.0
            }
        }
    };

    f.parent_is_downloader = match p.parent_name.as_deref() {
        Some(name) if DOWNLOADERS.contains(&name.to_ascii_lowercase().as_str()) => 1.0,
        _ => 0.0,
    };

    f.path_rarity = baseline.path_rarity(&exe);
    f.name_entropy = normalized_name_entropy(&p.name);
}

/// Whether a path lives under a trusted system/app prefix.
fn is_trusted_path(path: &str) -> bool {
    TRUSTED_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
}

/// A macOS persistence artefact: a `.plist` under a LaunchAgents/LaunchDaemons directory.
fn is_persistence_path(path: &str) -> bool {
    (path.contains("/LaunchAgents/") || path.contains("/LaunchDaemons/"))
        && path.ends_with(".plist")
}

/// Shannon entropy of a process name, normalized to roughly 0..1. Random-looking names
/// (dropped payloads like `x9f3ka`) score high; ordinary names (`bash`, `Safari`) score low.
fn normalized_name_entropy(name: &str) -> f32 {
    let bytes = name.as_bytes();
    let len = bytes.len();
    if len < 2 {
        return 0.0;
    }

    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }

    let len_f = len as f32;
    let mut entropy = 0.0f32;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f32 / len_f;
            entropy -= p * p.log2();
        }
    }

    // Normalize by 8 bits/byte so ordering tracks *absolute* randomness: a longer, more varied
    // name (a dropped payload like `x9f3kaQ7zL`) outscores a short dictionary word (`bash`),
    // instead of every all-unique string saturating to 1.0.
    (entropy / 8.0).clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_names_score_higher_than_dictionary_names() {
        let low = normalized_name_entropy("bash");
        let high = normalized_name_entropy("x9f3kaQ7zL");
        assert!(high > low, "high={high} should exceed low={low}");
    }

    #[test]
    fn trusted_paths_recognized() {
        assert!(is_trusted_path("/bin/ls"));
        assert!(is_trusted_path("/Applications/Safari.app/Contents/MacOS/Safari"));
        assert!(!is_trusted_path("/tmp/payload"));
    }

    #[test]
    fn persistence_paths_recognized() {
        assert!(is_persistence_path(
            "/Users/x/Library/LaunchAgents/com.evil.plist"
        ));
        assert!(!is_persistence_path("/Users/x/Documents/notes.txt"));
    }
}
