//! Agent identity — the minimal enrollment/fleet-identity primitive.
//!
//! On first cloud connect the agent mints a stable id, persists it, and presents it in the
//! [`crate::Upstream::Hello`] frame so the control plane can recognize this endpoint across
//! reconnects. A production enrollment would bind this to an mTLS client certificate issued at
//! join time; this is the identity that certificate would attest.

use std::hash::{Hash, Hasher};
use std::path::Path;

use redoubt_core::now_ms;
use serde::{Deserialize, Serialize};

/// A persisted, stable identifier for this agent within a fleet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentIdentity {
    /// Stable per-endpoint id, e.g. `agent-3f9c1a2b`.
    pub agent_id: String,
    /// When this identity was first minted (ms since epoch).
    pub enrolled_ms: u64,
}

impl AgentIdentity {
    /// Load the persisted identity, or mint and persist a new one on first run.
    pub fn load_or_create(path: &Path) -> Self {
        if let Some(existing) = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<AgentIdentity>(&b).ok())
        {
            return existing;
        }
        let identity = AgentIdentity::mint();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(&identity) {
            let _ = std::fs::write(path, bytes);
        }
        identity
    }

    /// Mint a fresh identity from host, time, and process entropy — no external `uuid`/`rand` crate.
    fn mint() -> Self {
        let now = now_ms();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        now.hash(&mut hasher);
        std::process::id().hash(&mut hasher);
        std::env::var("HOME").unwrap_or_default().hash(&mut hasher);
        hostname().hash(&mut hasher);
        AgentIdentity {
            agent_id: format!("agent-{:08x}", hasher.finish() as u32),
            enrolled_ms: now,
        }
    }
}

/// Best-effort hostname for identity entropy (not security-critical).
fn hostname() -> String {
    std::process::Command::new("/bin/hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_persists_and_reloads() {
        let dir = std::env::temp_dir().join(format!("redoubt-id-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("identity.json");

        let a = AgentIdentity::load_or_create(&path);
        let b = AgentIdentity::load_or_create(&path); // second call must return the same id
        assert_eq!(a.agent_id, b.agent_id);
        assert!(a.agent_id.starts_with("agent-"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
