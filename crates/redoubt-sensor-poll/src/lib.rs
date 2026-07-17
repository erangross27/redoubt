//! Phase-0 sensor — the brain's eyes, without an Apple entitlement.
//!
//! Two entitlement-free sources feed a single [`Event`] stream:
//!
//! * **Process launches** — [`sysinfo`] is polled on a short interval; pids that appear between
//!   snapshots are emitted as [`EventKind::ProcessLaunched`].
//! * **File changes** — [`notify`] (FSEvents on macOS) watches the policy's persistence
//!   directories and emits [`EventKind::FileCreated`] / [`EventKind::FileModified`].
//!
//! Polling has an honest limitation: a process that starts *and exits* inside one interval can be
//! missed. That gap is exactly what the Phase-1 Endpoint Security sensor closes with real-time
//! `EXEC` events — this sensor exists so there is something real to feed the brain on day one.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use anyhow::Result;
use notify::{EventKind as NotifyKind, RecursiveMode, Watcher};
use redoubt_core::{Event, EventKind, Policy, ProcessInfo};
use sysinfo::{Pid, System};
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// How often the process poller samples the process table.
const POLL_INTERVAL: Duration = Duration::from_millis(400);

/// Buffer depth for the event channel before the daemon must catch up.
const CHANNEL_DEPTH: usize = 1024;

/// Start both sub-sensors and return the receiving end of the merged [`Event`] stream.
///
/// The spawned tasks run for the lifetime of the process; dropping the returned receiver causes
/// them to notice the closed channel and stop.
pub fn spawn(policy: &Policy) -> Result<mpsc::Receiver<Event>> {
    let (tx, rx) = mpsc::channel(CHANNEL_DEPTH);

    tokio::spawn(process_poller(tx.clone()));
    spawn_file_watcher(policy.watch_dirs.clone(), tx)?;

    Ok(rx)
}

/// Poll the process table and emit an event for every newly appeared pid.
async fn process_poller(tx: mpsc::Sender<Event>) {
    let mut sys = System::new();
    let mut known: HashSet<u32> = HashSet::new();

    // Prime the set: everything already running when we start is "known", so we only ever emit
    // genuinely new launches rather than a flood on startup.
    sys.refresh_processes();
    for pid in sys.processes().keys() {
        known.insert(pid.as_u32());
    }
    debug!(baseline_procs = known.len(), "process poller primed");

    let mut ticker = tokio::time::interval(POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        ticker.tick().await;
        sys.refresh_processes();
        let procs = sys.processes();

        for (pid, proc_) in procs {
            let pid_u = pid.as_u32();
            if !known.insert(pid_u) {
                continue; // already seen
            }

            let ppid = proc_.parent();
            let parent_name = ppid
                .and_then(|pp| procs.get(&pp))
                .map(|pp| pp.name().to_string());

            let info = ProcessInfo {
                pid: pid_u as i32,
                ppid: ppid.map(|p| p.as_u32() as i32).unwrap_or(0),
                name: proc_.name().to_string(),
                exe: proc_.exe().map(|p| p.display().to_string()),
                cmd: proc_.cmd().to_vec(),
                parent_name,
                // Left Unknown here; the daemon's detection engine enriches it before the brain.
                signature: redoubt_core::SignatureStatus::Unknown,
                signer: None,
            };

            if tx
                .send(Event::new(EventKind::ProcessLaunched(info)))
                .await
                .is_err()
            {
                return; // receiver dropped — daemon is shutting down
            }
        }

        // Bound memory: forget pids that are no longer live so the set can't grow unbounded on a
        // long-lived, churny host.
        known.retain(|k| procs.contains_key(&Pid::from_u32(*k)));
    }
}

/// Watch the policy's directories for file create/modify and forward them as events.
///
/// `notify` calls back on its own OS thread, so we own the watcher inside a blocking task and
/// bridge into the async channel with `blocking_send`.
fn spawn_file_watcher(watch_dirs: Vec<String>, tx: mpsc::Sender<Event>) -> Result<()> {
    let (raw_tx, raw_rx) = std::sync::mpsc::channel();

    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = raw_tx.send(res);
    })?;

    let mut watched = 0usize;
    for dir in &watch_dirs {
        let path = Path::new(dir);
        match watcher.watch(path, RecursiveMode::Recursive) {
            Ok(()) => watched += 1,
            // A missing persistence dir is normal (e.g. no ~/Library/LaunchAgents yet); note it and
            // move on rather than failing the whole sensor.
            Err(e) => debug!(dir, error = %e, "not watching directory"),
        }
    }
    debug!(watched, requested = watch_dirs.len(), "file watcher started");

    tokio::task::spawn_blocking(move || {
        // Hold the watcher for the lifetime of this task; dropping it stops the FSEvents stream.
        let _watcher = watcher;
        for res in raw_rx {
            let ev = match res {
                Ok(ev) => ev,
                Err(e) => {
                    warn!(error = %e, "file watch error");
                    continue;
                }
            };

            for path in ev.paths {
                let path_str = path.display().to_string();
                let kind = match ev.kind {
                    NotifyKind::Create(_) => EventKind::FileCreated { path: path_str },
                    NotifyKind::Modify(_) => EventKind::FileModified { path: path_str },
                    // Access/Remove/Other carry no create-or-modify signal for Phase-0 rules.
                    _ => continue,
                };
                if tx.blocking_send(Event::new(kind)).is_err() {
                    return; // receiver dropped
                }
            }
        }
    });

    Ok(())
}
