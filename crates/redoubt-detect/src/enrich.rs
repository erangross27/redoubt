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

#[derive(Debug, Clone)]
pub struct SignatureDetails {
    pub status: SignatureStatus,
    pub signer: Option<String>,
}

/// A per-path signature cache keyed by modification time, so a replaced binary is re-verified.
#[derive(Default)]
pub struct SignatureCache {
    inner: Mutex<HashMap<String, (u64, SignatureDetails)>>,
}

impl SignatureCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Verify (or recall) the signature status of the executable at `path`.
    pub fn verify(&self, path: &str) -> SignatureDetails {
        let mtime = file_mtime(path);

        if let Ok(cache) = self.inner.lock() {
            if let Some((cached_mtime, status)) = cache.get(path) {
                if *cached_mtime == mtime {
                    return status.clone();
                }
            }
        }

        let details = verify_signature_details(path);
        trace!(path, status = ?details.status, signer = ?details.signer, "signature verified");
        if let Ok(mut cache) = self.inner.lock() {
            cache.insert(path.to_string(), (mtime, details.clone()));
        }
        details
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
/// Platform implementations use stock OS trust tools: `codesign` on macOS, Authenticode through
/// PowerShell on Windows, and package-database verification (`dpkg`/`rpm`) on Linux.
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn verify_signature(_path: &str) -> SignatureStatus {
    SignatureStatus::Unknown
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub fn verify_signature_details(_path: &str) -> SignatureDetails {
    SignatureDetails {
        status: SignatureStatus::Unknown,
        signer: None,
    }
}

#[cfg(target_os = "windows")]
pub fn verify_signature(path: &str) -> SignatureStatus {
    verify_signature_details(path).status
}

#[cfg(target_os = "windows")]
pub fn verify_signature_details(path: &str) -> SignatureDetails {
    use std::process::Command;

    // The path is a positional argument, never interpolated into PowerShell source.
    let script = "$s=Get-AuthenticodeSignature -LiteralPath $args[0]; \
                  Write-Output $s.Status; \
                  if ($null -ne $s.SignerCertificate) { Write-Output $s.SignerCertificate.Thumbprint }";
    let output = match Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script, path])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => {
            return SignatureDetails {
                status: SignatureStatus::Unknown,
                signer: None,
            }
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines().map(str::trim);
    let status = lines.next().unwrap_or_default();
    let thumbprint = lines.next().filter(|value| !value.is_empty());
    authenticode_details(status, thumbprint)
}

#[cfg(any(target_os = "windows", test))]
fn authenticode_details(status: &str, thumbprint: Option<&str>) -> SignatureDetails {
    let status = match status.trim().to_ascii_lowercase().as_str() {
        "valid" => SignatureStatus::SignedValid,
        "notsigned" => SignatureStatus::Unsigned,
        "hashmismatch" | "nottrusted" | "publishermismatch" => SignatureStatus::SignedInvalid,
        _ => SignatureStatus::Unknown,
    };
    let signer = thumbprint
        .filter(|_| status == SignatureStatus::SignedValid)
        .map(|value| format!("authenticode:{}", value.to_ascii_lowercase()));
    SignatureDetails { status, signer }
}

#[cfg(target_os = "linux")]
pub fn verify_signature(path: &str) -> SignatureStatus {
    verify_signature_details(path).status
}

#[cfg(target_os = "linux")]
pub fn verify_signature_details(path: &str) -> SignatureDetails {
    linux_package_details(path).unwrap_or(SignatureDetails {
        status: SignatureStatus::Unknown,
        signer: None,
    })
}

#[cfg(target_os = "linux")]
fn linux_package_details(path: &str) -> Option<SignatureDetails> {
    use std::process::Command;

    if let Ok(owner) = Command::new("dpkg-query").args(["-S", path]).output() {
        if owner.status.success() {
            let text = String::from_utf8_lossy(&owner.stdout);
            let package = text.lines().next()?.split_once(':')?.0.trim();
            if !package.is_empty() {
                let verify = Command::new("dpkg").args(["--verify", package]).output().ok()?;
                let changed = String::from_utf8_lossy(&verify.stdout)
                    .lines()
                    .any(|line| line.contains(path));
                return Some(SignatureDetails {
                    status: if verify.status.success() && !changed {
                        SignatureStatus::SignedValid
                    } else {
                        SignatureStatus::SignedInvalid
                    },
                    signer: Some(format!("package:dpkg:{package}")),
                });
            }
        }
    }

    if let Ok(owner) = Command::new("rpm").args(["-qf", path]).output() {
        if owner.status.success() {
            let package = String::from_utf8_lossy(&owner.stdout).trim().to_string();
            if !package.is_empty() {
                let verify = Command::new("rpm").args(["-Vf", path]).output().ok()?;
                return Some(SignatureDetails {
                    status: if verify.status.success() && verify.stdout.is_empty() {
                        SignatureStatus::SignedValid
                    } else {
                        SignatureStatus::SignedInvalid
                    },
                    signer: Some(format!("package:rpm:{package}")),
                });
            }
        }
    }
    None
}

/// Run `codesign` and classify the result (macOS).
///
/// Two calls are needed: `codesign -dvvv <path>` prints the signer info (Authority/flags) but
/// combining it with `--verify` suppresses that display, so validity is checked with a separate
/// `codesign --verify <path>`. Both are cheap and this runs at most once per binary version.
#[cfg(target_os = "macos")]
pub fn verify_signature(path: &str) -> SignatureStatus {
    verify_signature_details(path).status
}

#[cfg(target_os = "macos")]
pub fn verify_signature_details(path: &str) -> SignatureDetails {
    use std::process::Command;
    // --- Display pass: who signed it (if anyone)? ---
    let display = match Command::new("/usr/bin/codesign")
        .args(["-dvvv", path])
        .output()
    {
        Ok(o) => o,
        Err(_) => {
            return SignatureDetails {
                status: SignatureStatus::Unknown,
                signer: None,
            }
        }
    };
    // codesign splits output across streams and the split varies by macOS version — read both.
    let mut info = String::from_utf8_lossy(&display.stderr).into_owned();
    info.push_str(&String::from_utf8_lossy(&display.stdout));

    if !display.status.success() || info.contains("not signed at all") || info.contains("is not signed")
    {
        return SignatureDetails {
            status: SignatureStatus::Unsigned,
            signer: None,
        };
    }
    // Ad-hoc signatures carry no identifiable signer — no real provenance (all of Homebrew is here).
    if info.contains("(adhoc)") || info.contains("Signature=adhoc") {
        return SignatureDetails {
            status: SignatureStatus::Unsigned,
            signer: None,
        };
    }

    let is_apple = info.contains("Authority=Apple") || info.contains("Authority=Software Signing");
    let has_authority = info.contains("Authority=");
    let team = info.lines().find_map(|line| {
        line.trim()
            .strip_prefix("TeamIdentifier=")
            .filter(|value| !value.is_empty() && *value != "not set")
            .map(|value| format!("team:{value}"))
    });
    let authority = info.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Authority=")
            .filter(|value| !value.is_empty())
            .map(|value| format!("authority:{value}"))
    });
    let signer = if is_apple {
        Some("apple".to_string())
    } else {
        team.or(authority)
    };

    // --- Verify pass: does that signature actually check out (not tampered)? ---
    let verified = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", path])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !verified {
        return SignatureDetails {
            status: SignatureStatus::SignedInvalid,
            signer,
        };
    }
    let status = if is_apple {
        SignatureStatus::Apple
    } else if has_authority {
        SignatureStatus::SignedValid
    } else {
        SignatureStatus::Unsigned
    };
    SignatureDetails { status, signer }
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

    #[test]
    fn authenticode_status_mapping_is_fail_closed() {
        let valid = authenticode_details("Valid", Some("ABC123"));
        assert_eq!(valid.status, SignatureStatus::SignedValid);
        assert_eq!(valid.signer.as_deref(), Some("authenticode:abc123"));
        assert_eq!(
            authenticode_details("HashMismatch", Some("ABC")).status,
            SignatureStatus::SignedInvalid
        );
        assert_eq!(
            authenticode_details("NotSigned", None).status,
            SignatureStatus::Unsigned
        );
        assert_eq!(
            authenticode_details("Unexpected", None).status,
            SignatureStatus::Unknown
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn cache_returns_same_verdict() {
        let cache = SignatureCache::new();
        let a = cache.verify("/bin/ls");
        let b = cache.verify("/bin/ls"); // second hit comes from cache
        assert_eq!(a.status, b.status);
        assert_eq!(a.status, SignatureStatus::Apple);
    }
}
