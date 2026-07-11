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

/// Real credential directories an autonomous attacker enumerates first, with a **non-colliding**
/// bait filename to drop beside whatever real secrets live there: `(subdir under $HOME, filename,
/// kind, contents)`. The names are plausible leftovers/backups (`credentials.backup`, `id_rsa_old`)
/// so a scraper grabbing "every credential-looking file" takes the bait, but they never shadow the
/// real file the tool actually reads — so nothing legitimate is affected. We only plant where the
/// directory **already exists** (the user really uses that tool, and it's exactly where an attacker
/// finds real loot to hide bait among) and **never overwrite** an existing file.
const CRED_BAIT: &[(&str, &str, &str, &str)] = &[
    (
        ".aws",
        "credentials.backup",
        "AWS credentials (backup)",
        "[default]\naws_access_key_id = AKIAJQ7EXAMPLEBACKUP\naws_secret_access_key = kX9/decoyDoNotUse+bPxRfiCYzEXAMPLEbak\n",
    ),
    (
        ".ssh",
        "id_rsa_old",
        "SSH private key (rotated-out)",
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA(redoubt-decoy-do-not-use)OLDKEY\n-----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        ".kube",
        "config.bak",
        "Kubernetes cluster config",
        "apiVersion: v1\nkind: Config\nusers:\n- name: prod\n  user:\n    token: rdbt-decoy-kube-0000000000\n",
    ),
    (
        ".docker",
        "config.json.bak",
        "Docker registry credentials",
        "{\"auths\":{\"registry.internal\":{\"auth\":\"cmRidC1kZWNveTpkby1ub3QtdXNl\"}}}\n",
    ),
    (
        ".config/gcloud",
        "credentials.db.backup",
        "GCP credentials",
        "{\"client_id\":\"rdbt-decoy.apps.googleusercontent.com\",\"refresh_token\":\"1//decoy-do-not-use\"}\n",
    ),
];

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
    /// Real credential directories (`~/.aws`, `~/.ssh`, …) we planted bait into and must add to the
    /// file watcher, on top of the primary decoy dir.
    extra_watch: Vec<PathBuf>,
}

/// Write one bait file and register it as a honeytoken. When `clobber` is false an existing file is
/// left untouched (we must never destroy a real credential) and `Ok(None)` is returned. On Unix the
/// file is made read-only so a casual/scripted change is even less likely to be legitimate.
fn plant_one(
    path: &Path,
    kind: &'static str,
    body: &str,
    clobber: bool,
) -> io::Result<Option<Honeytoken>> {
    if !clobber && path.exists() {
        return Ok(None);
    }
    std::fs::write(path, body)?;
    #[cfg(unix)]
    if let Ok(meta) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = meta.permissions();
        perms.set_mode(0o400);
        let _ = std::fs::set_permissions(path, perms);
    }
    Ok(Some(Honeytoken {
        path: path.display().to_string(),
        kind,
        planted_hash: hash_bytes(body.as_bytes()),
    }))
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
            // Decoys are ours: overwrite so the canary starts from a known-good baseline.
            if let Some(token) = plant_one(&path, kind, body, true)? {
                index.insert(token.path.clone());
                tokens.push(token);
            }
        }

        info!(count = tokens.len(), dir = %dir.display(), "planted honeytokens");
        Ok(Deception {
            dir: dir.to_path_buf(),
            tokens,
            index,
            extra_watch: Vec::new(),
        })
    }

    /// Plant bait in the **real** credential directories under `home` that already exist (`~/.aws`,
    /// `~/.ssh`, `~/.kube`, …), using non-colliding filenames so a real secret is never touched.
    /// Each bait sits beside genuine loot, so an autonomous attacker enumerating credentials cannot
    /// tell which file is the tripwire. Returns how many bait files were planted. Idempotent and
    /// safe: a directory that does not exist is skipped, and an existing file is never overwritten.
    pub fn bait_real_credential_paths(&mut self, home: &Path) -> usize {
        let mut planted = 0;
        for (subdir, name, kind, body) in CRED_BAIT {
            let parent = home.join(subdir);
            if !parent.is_dir() {
                continue; // only bait tools the user actually uses; never create the dir ourselves
            }
            // Canonicalize the parent so the stored path matches realpath-resolved watcher events.
            let parent = std::fs::canonicalize(&parent).unwrap_or(parent);
            let path = parent.join(name);
            match plant_one(&path, kind, body, false) {
                Ok(Some(token)) => {
                    self.index.insert(token.path.clone());
                    self.tokens.push(token);
                    if !self.extra_watch.contains(&parent) {
                        self.extra_watch.push(parent);
                    }
                    planted += 1;
                }
                Ok(None) => {} // file already there — leave the user's data alone
                Err(e) => info!(path = %path.display(), error = %e, "could not plant credential bait"),
            }
        }
        if planted > 0 {
            info!(planted, "planted credential-path honeytokens in real secret locations");
        }
        planted
    }

    /// The primary decoy directory to add to the sensor's watch list.
    pub fn watch_dir(&self) -> &Path {
        &self.dir
    }

    /// Every directory the sensor must watch to catch a tripped honeytoken — the primary decoy dir
    /// plus each real credential directory bait was planted into.
    pub fn watch_dirs(&self) -> Vec<String> {
        let mut dirs = vec![self.dir.display().to_string()];
        dirs.extend(self.extra_watch.iter().map(|p| p.display().to_string()));
        dirs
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o600);
            std::fs::set_permissions(path, perms).unwrap();
        }
        #[cfg(not(unix))]
        {
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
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
    fn baits_existing_credential_dirs_without_clobbering() {
        let home = tempdir("home");
        // The user really uses AWS: ~/.aws exists and holds a real credentials file.
        let aws = home.join(".aws");
        std::fs::create_dir_all(&aws).unwrap();
        let real = aws.join("credentials");
        std::fs::write(&real, b"REAL-USER-SECRET").unwrap();
        // The user does NOT use kube: ~/.kube does not exist.

        let mut decep = Deception::plant(&tempdir("decoy")).unwrap();
        let planted = decep.bait_real_credential_paths(&home);

        // Bait landed in the existing ~/.aws, but not in the absent ~/.kube.
        assert!(planted >= 1, "should bait the existing ~/.aws");
        let canon_aws = std::fs::canonicalize(&aws).unwrap();
        let bait = canon_aws.join("credentials.backup");
        assert!(bait.exists(), "bait credentials.backup should exist in ~/.aws");
        assert!(!home.join(".kube/config.bak").exists(), "must not create ~/.kube");

        // The user's real credentials file is untouched.
        assert_eq!(std::fs::read(&real).unwrap(), b"REAL-USER-SECRET");

        // The bait dir is in the watch set, and tampering the bait trips a critical T1552.
        assert!(decep
            .watch_dirs()
            .iter()
            .any(|d| d == &canon_aws.display().to_string()));
        tamper(&bait.display().to_string(), b"exfiltrated");
        let ev = Event::new(EventKind::FileModified {
            path: bait.display().to_string(),
        });
        let alert = decep.inspect(&ev).expect("tampered credential bait must trip");
        assert_eq!(alert.mitre.as_deref(), Some("T1552"));

        std::fs::remove_dir_all(&home).ok();
    }

    #[test]
    fn never_overwrites_a_preexisting_bait_file() {
        let home = tempdir("home-noclobber");
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        // Something already occupies the bait name — we must leave it exactly as-is.
        let occupied = ssh.join("id_rsa_old");
        std::fs::write(&occupied, b"PRE-EXISTING").unwrap();

        let mut decep = Deception::plant(&tempdir("decoy2")).unwrap();
        decep.bait_real_credential_paths(&home);

        assert_eq!(std::fs::read(&occupied).unwrap(), b"PRE-EXISTING");
        std::fs::remove_dir_all(&home).ok();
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
