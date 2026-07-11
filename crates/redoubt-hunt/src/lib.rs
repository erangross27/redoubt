//! # Proactive threat hunting — find what is *already* here
//!
//! The live sensor + brain judge things as they happen. But an attacker (or an autonomous agent)
//! may have established a foothold **before** Redoubt was installed — a LaunchAgent that re-runs a
//! payload every login, a cron line, a beacon already phoning home. Nothing new *launches*, so the
//! event stream never sees it. This crate sweeps the host's standing state for those dormant
//! footholds and raises the same [`Alert`]s the rest of the system already understands.
//!
//! Two hunts, both entitlement-free:
//!
//! * [`persistence`] — scan the OS auto-run surfaces (LaunchAgents/Daemons on macOS) for entries
//!   whose target lives in a world-writable staging directory or that impersonate an Apple label.
//!   (MITRE T1543 / T1547.)
//! * [`net`] — poll established outbound connections and flag a suspicious process beaconing to a
//!   raw IP on a non-standard port (coarse C2/exfil). (MITRE T1071 / T1041.)
//!
//! Both are **hunts**, not real-time blocks: they run at start-up and on a slow timer. Honest limits
//! live on each type.

pub mod net;
pub mod persistence;

pub use net::{BeaconScan, Connection};
pub use persistence::{LaunchItem, PersistenceSweep};
