//! Agent identity — the minimal enrollment/fleet-identity primitive.
//!
//! On first cloud connect the agent mints a stable id, persists it, and presents it in the
//! [`crate::Upstream::Hello`] frame so the control plane can recognize this endpoint across
//! reconnects. A production enrollment would bind this to an mTLS client certificate issued at
//! join time; this is the identity that certificate would attest.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result};
use redoubt_core::now_ms;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A persisted, stable identifier for this agent within a fleet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentity {
    /// Stable per-endpoint id, e.g. `agent-3f9c1a2b`.
    pub agent_id: String,
    /// When this identity was first minted (ms since epoch).
    pub enrolled_ms: u64,
}

impl AgentIdentity {
    /// Load the persisted identity, or mint and persist a new one on first run.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    anyhow::bail!("identity path must be a regular non-symlink file: {}", path.display());
                }
                let bytes = std::fs::read(path)
                    .with_context(|| format!("reading agent identity {}", path.display()))?;
                let identity: AgentIdentity = serde_json::from_slice(&bytes)
                    .with_context(|| format!("parsing agent identity {}", path.display()))?;
                if !identity.agent_id.starts_with("agent-") || identity.agent_id.len() > 64 {
                    anyhow::bail!("agent identity is invalid: {}", path.display());
                }
                return Ok(identity);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let identity = AgentIdentity::mint();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let bytes = serde_json::to_vec_pretty(&identity)?;
        let temp_path = path.with_extension(format!("tmp-{}", Uuid::new_v4()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temp_path)
            .with_context(|| format!("creating agent identity {}", temp_path.display()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp_path, path)?;
        Ok(identity)
    }

    /// Mint a cryptographically random endpoint identifier.
    fn mint() -> Self {
        AgentIdentity {
            agent_id: format!("agent-{}", Uuid::new_v4()),
            enrolled_ms: now_ms(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("redoubt-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.json");

        let a = AgentIdentity::load_or_create(&path).unwrap();
        let b = AgentIdentity::load_or_create(&path).unwrap(); // second call must return the same id
        assert_eq!(a.agent_id, b.agent_id);
        assert!(a.agent_id.starts_with("agent-"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_identity_fails_closed_instead_of_silently_rotating() {
        let dir = std::env::temp_dir().join(format!("redoubt-id-corrupt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.json");
        std::fs::write(&path, b"not-json").unwrap();
        assert!(AgentIdentity::load_or_create(&path).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
