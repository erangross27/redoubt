//! Enrichment — turning a raw observation into something the brain can reason about better.
//!
//! The headline enrichment is a **real code-signature verdict** via `codesign(1)` (a stock system
//! tool — no entitlement, no cost), replacing the Phase-0 path heuristic. On a developer Mac that
//! matters a lot: Apple platform binaries and Developer-ID-signed apps are recognized as trusted
//! wherever they live, while ad-hoc and unsigned binaries — the dropped-payload shape — stay
//! flagged. Results are cached per `(path, mtime)` so the `codesign` subprocess runs at most once
//! per binary version, keeping it off the decision's critical path.

use std::collections::HashMap;
use std::sync::Mutex;

use redoubt_core::SignatureStatus;
use tracing::trace;

/// A per-path signature cache keyed by modification time, so a replaced binary is re-verified.
#[derive(Default)]
pub struct SignatureCache {
    inner: Mutex<HashMap<String, (u64, SignatureStatus)>>,
}

impl SignatureCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify (or recall) the signature status of the executable at `path`.
    pub fn verify(&self, path: &str) -> SignatureStatus {
        let mtime = file_mtime(path);

        if let Ok(cache) = self.inner.lock() {
            if let Some((cached_mtime, status)) = cache.get(path) {
                if *cached_mtime == mtime {
                    return *status;
                }
            }
        }

        let status = verify_signature(path);
        trace!(path, ?status, "signature verified");
        if let Ok(mut cache) = self.inner.lock() {
            cache.insert(path.to_string(), (mtime, status));
        }
        status
    }
}

/// Modification time of a file in whole seconds since the epoch (0 if unavailable).
fn file_mtime(path: &str) -> u64 {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Classify the code-signature of the executable at `path`. Not cached — callers should use
/// [`SignatureCache`].
///
/// On macOS this shells out to `codesign` (a stock tool, no entitlement). On other platforms there
/// is no universal, free signature oracle yet, so it returns [`SignatureStatus::Unknown`] and the
/// brain falls back to its provenance-by-path heuristic. (Windows Authenticode / `WinVerifyTrust`
/// and Linux package provenance are the natural slot-ins.)
#[cfg(not(target_os = "macos"))]
pub fn verify_signature(_path: &str) -> SignatureStatus {
    SignatureStatus::Unknown
}

/// Run `codesign` and classify the result (macOS).
///
/// Two calls are needed: `codesign -dvvv <path>` prints the signer info (Authority/flags) but
/// combining it with `--verify` suppresses that display, so validity is checked with a separate
/// `codesign --verify <path>`. Both are cheap and this runs at most once per binary version.
#[cfg(target_os = "macos")]
pub fn verify_signature(path: &str) -> SignatureStatus {
    use std::process::Command;
    // --- Display pass: who signed it (if anyone)? ---
    let display = match Command::new("/usr/bin/codesign")
        .args(["-dvvv", path])
        .output()
    {
        Ok(o) => o,
        Err(_) => return SignatureStatus::Unknown, // codesign unrunnable — fall back to heuristic
    };
    // codesign splits output across streams and the split varies by macOS version — read both.
    let mut info = String::from_utf8_lossy(&display.stderr).into_owned();
    info.push_str(&String::from_utf8_lossy(&display.stdout));

    if !display.status.success() || info.contains("not signed at all") || info.contains("is not signed")
    {
        return SignatureStatus::Unsigned;
    }
    // Ad-hoc signatures carry no identifiable signer — no real provenance (all of Homebrew is here).
    if info.contains("(adhoc)") || info.contains("Signature=adhoc") {
        return SignatureStatus::Unsigned;
    }

    let is_apple = info.contains("Authority=Apple") || info.contains("Authority=Software Signing");
    let has_authority = info.contains("Authority=");

    // --- Verify pass: does that signature actually check out (not tampered)? ---
    let verified = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", path])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !verified {
        return SignatureStatus::SignedInvalid;
    }
    if is_apple {
        SignatureStatus::Apple
    } else if has_authority {
        SignatureStatus::SignedValid
    } else {
        SignatureStatus::Unsigned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn apple_platform_binary_is_apple() {
        // /bin/ls is an Apple platform binary on every mac.
        assert_eq!(verify_signature("/bin/ls"), SignatureStatus::Apple);
    }

    #[test]
    fn missing_binary_is_unsigned_or_unknown() {
        // A nonexistent path: codesign reports it is not signed / cannot read it.
        let s = verify_signature("/tmp/redoubt-nonexistent-xyz");
        assert!(matches!(
            s,
            SignatureStatus::Unsigned | SignatureStatus::SignedInvalid | SignatureStatus::Unknown
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cache_returns_same_verdict() {
        let cache = SignatureCache::new();
        let a = cache.verify("/bin/ls");
        let b = cache.verify("/bin/ls"); // second hit comes from cache
        assert_eq!(a, b);
        assert_eq!(a, SignatureStatus::Apple);
    }
}
