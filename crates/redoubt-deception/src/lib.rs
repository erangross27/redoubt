//! # Active deception — honeytokens (the "doubt" in Redoubt, made concrete)
//!
//! Redoubt plants **decoy credential files** — fake AWS keys, SSH keys, a `.env` of secrets — in a
//! controlled location, then watches them. Nothing legitimate ever touches these files, because
//! Redoubt is the only thing that knows they are bait. So any change to one is, by construction, a
//! high-confidence signal: either an attacker rummaging for credentials and staging/altering them,
//! or ransomware encrypting the filesystem (the decoy is a canary). A red team cannot tell which of
//! the credential files on the host is real and which is a trap — every one they touch might trip
//! the wire.
//!
//! **Honest scope (free / no entitlement):** FSEvents reports *changes* (modify/create), not
//! *reads*. So this detects **tampering/encryption/re-creation** of a honeytoken for free — a real
//! ransomware-canary and staging signal — but pure credential *reads* (the classic exfil action)
//! need Endpoint Security file-access events (T1552), which is Phase 1. The framework here lights up
//! the moment that sensor exists; until then it catches the write-side of the attack.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use redoubt_core::{Alert, Event, EventKind, Severity};
use tracing::info;

/// One planted decoy.
#[derive(Debug, Clone)]
pub struct Honeytoken {
    /// Absolute path of the decoy file.
    pub path: String,
    /// What it masquerades as (for the alert detail).
    pub kind: &'static str,
    /// Hash of the contents we planted. A trip fires only when the file's bytes differ from this,
    /// so our *own* creation write (and any FSEvents historical replay of it at watcher start-up)
    /// is content-identical and therefore suppressed — only real tampering/encryption/re-creation,
    /// which changes the bytes, is a signal.
    planted_hash: u64,
}

/// Stable 64-bit hash of some bytes, used to fingerprint a decoy's planted contents. Computed and
/// compared within a single daemon lifetime, so `DefaultHasher` (not stable across releases) is fine.
fn hash_bytes(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// The decoy files to plant: (filename, kind, contents). Contents are obviously-fake but plausibly
/// shaped, so an automated scraper treats them as real loot.
const DECOYS: &[(&str, &str, &str)] = &[
    (
        "aws_credentials",
        "AWS credentials",
        "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
    ),
    (
        "id_rsa",
        "SSH private key",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA(redoubt-decoy-do-not-use)AAAA\n-----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        ".env",
        "environment secrets",
        "DATABASE_URL=postgres://admin:S3cr3tP@ss@db.internal:5432/prod\nAPI_TOKEN=rdbt_decoy_0000000000000000\n",
    ),
    (
        "vault_password.txt",
        "vault password",
        "prod-vault-master: correct-horse-battery-staple-DECOY\n",
    ),
];

/// The planted honeytokens plus a fast lookup set. Also owns which directory they live in.
pub struct Deception {
    dir: PathBuf,
    tokens: Vec<Honeytoken>,
    index: HashSet<String>,
}

impl Deception {
    /// Plant the decoy set into `dir` (created if needed), overwriting any prior decoys so the
    /// canary starts from a known-good baseline. Returns the registry.
    ///
    /// Call this **before** the file sensor starts watching, so our own creation writes aren't
    /// mistaken for tampering.
    pub fn plant(dir: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        // Canonicalize once, up front, so the paths we store match exactly what the file sensor
        // will report. macOS FSEvents delivers *realpath-resolved* paths, so if `$HOME` (or any
        // ancestor) is a symlink — `/tmp` → `/private/tmp`, a home on an external volume, etc. — an
        // un-normalized token path would never string-match the event and the trap would silently
        // never fire. Resolving here (not per-event) keeps `inspect()` a cheap exact lookup.
        let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let dir = dir.as_path();
        let mut tokens = Vec::new();
        let mut index = HashSet::new();

        for (name, kind, body) in DECOYS {
            let path = dir.join(name);
            std::fs::write(&path, body)?;
            // Make them read-only so a casual/scripted change is even less likely to be legitimate,
            // and mark exec off. (An attacker can still chmod; that too is a change we'd see.)
            if let Ok(meta) = std::fs::metadata(&path) {
                let mut perms = meta.permissions();
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(0o400);
                let _ = std::fs::set_permissions(&path, perms);
            }
            let path_str = path.display().to_string();
            index.insert(path_str.clone());
            tokens.push(Honeytoken {
                path: path_str,
                kind,
                planted_hash: hash_bytes(body.as_bytes()),
            });
        }

        info!(count = tokens.len(), dir = %dir.display(), "planted honeytokens");
        Ok(Deception {
            dir: dir.to_path_buf(),
            tokens,
            index,
        })
    }

    /// The directory to add to the sensor's watch list.
    pub fn watch_dir(&self) -> &Path {
        &self.dir
    }

    /// All planted honeytokens.
    pub fn tokens(&self) -> &[Honeytoken] {
        &self.tokens
    }

    /// If `event` concerns a planted honeytoken, return the critical alert it warrants.
    ///
    /// Any file event on a decoy is treated as malicious — legitimate software has no reason to
    /// touch a file only Redoubt knows exists.
    pub fn inspect(&self, event: &Event) -> Option<Alert> {
        let path = match &event.kind {
            EventKind::FileCreated { path } | EventKind::FileModified { path } => path,
            _ => return None,
        };
        let token = self.tokens.iter().find(|t| &t.path == path)?;
        // Fire only if the bait's *contents* changed from what we planted. This suppresses our own
        // plant write (and its FSEvents historical replay at start-up), which is byte-identical, so
        // the daemon never raises a spurious critical on itself at boot. If the file can no longer be
        // read (deleted, or an attacker `chmod 000`'d it), treat that as tampering — fail safe.
        let tampered = match std::fs::read(path) {
            Ok(bytes) => hash_bytes(&bytes) != token.planted_hash,
            Err(_) => true,
        };
        if !tampered {
            return None;
        }
        Some(Alert {
            ts_ms: event.ts_ms,
            rule_id: "honeytoken_touched".to_string(),
            title: "Honeytoken accessed".to_string(),
            severity: Severity::Critical,
            // T1552 Unsecured Credentials — a decoy credential file was touched.
            mitre: Some("T1552".to_string()),
            detail: format!(
                "decoy {} file was modified: {} — nothing legitimate touches this bait (possible \
                 credential theft staging or ransomware)",
                token.kind, token.path
            ),
            pid: None,
        })
    }

    /// Whether a path is a planted honeytoken (for callers that want a cheap membership test).
    pub fn is_honeytoken(&self, path: &str) -> bool {
        self.index.contains(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("redoubt-decoy-{}-{}", tag, std::process::id()))
    }

    /// Make a decoy writable and overwrite its contents, as an attacker or ransomware would.
    fn tamper(path: &str, contents: &[u8]) {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    #[test]
    fn plants_decoys_and_flags_tampering() {
        let dir = tempdir("plant");
        let decep = Deception::plant(&dir).unwrap();
        assert!(!decep.tokens().is_empty());
        // Every decoy file exists on disk.
        for t in decep.tokens() {
            assert!(Path::new(&t.path).exists(), "missing decoy {}", t.path);
        }

        let victim = decep.tokens()[0].path.clone();

        // A modify event on an *unchanged* decoy — this is exactly what our own plant write (and its
        // FSEvents historical replay at start-up) looks like — must NOT trip. Otherwise the daemon
        // screams a critical incident about itself every boot.
        let noop = Event::new(EventKind::FileModified { path: victim.clone() });
        assert!(
            decep.inspect(&noop).is_none(),
            "an unchanged decoy must not be treated as tampered"
        );

        // Now actually tamper with the bait's contents → a critical T1552 alert.
        tamper(&victim, b"stolen-by-attacker");
        let ev = Event::new(EventKind::FileModified { path: victim.clone() });
        let alert = decep.inspect(&ev).expect("should flag tampered honeytoken");
        assert_eq!(alert.severity, Severity::Critical);
        assert_eq!(alert.mitre.as_deref(), Some("T1552"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ignores_unrelated_files() {
        let dir = tempdir("ignore");
        let decep = Deception::plant(&dir).unwrap();
        let ev = Event::new(EventKind::FileModified {
            path: "/Users/x/Documents/notes.txt".into(),
        });
        assert!(decep.inspect(&ev).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
