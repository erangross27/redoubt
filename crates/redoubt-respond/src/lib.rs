//! Response actions — the brain's enforcing hand.
//!
//! Phase 0 ships one action: terminate a process. It is deliberately isolated in its own crate
//! because this is the sharp edge of the system — the code that *acts* on a verdict. Keeping it
//! small and auditable matters, and it gives quarantine / network-isolation (Phase 3) a natural
//! home to grow into behind the same interface.

use anyhow::{bail, Result};

/// The outcome of terminating a process, so callers can report precisely what happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    /// Signal delivered; the process was asked to terminate.
    Signalled,
    /// No such process — it had already exited (treated as success by callers that wanted it gone).
    AlreadyGone,
}

/// Terminate `pid` with `SIGKILL`.
///
/// Refuses obviously dangerous targets (pids <= 1) so a stray command can never take down `init`
/// or sweep a whole process group. Returns [`KillOutcome::AlreadyGone`] if the process has already
/// exited, and an error only for a genuine failure (e.g. insufficient privileges).
pub fn kill_process(pid: i32) -> Result<KillOutcome> {
    if pid <= 1 {
        bail!("refusing to kill pid {pid}: reserved/unsafe target");
    }

    // SAFETY: `kill(2)` is a plain syscall with no memory effects; we only read `errno` after.
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    if rc == 0 {
        return Ok(KillOutcome::Signalled);
    }

    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Ok(KillOutcome::AlreadyGone),
        Some(libc::EPERM) => bail!("not permitted to kill pid {pid} (try running redoubtd with more privilege)"),
        _ => bail!("failed to kill pid {pid}: {err}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_unsafe_pids() {
        assert!(kill_process(1).is_err());
        assert!(kill_process(0).is_err());
        assert!(kill_process(-1).is_err());
    }

    #[test]
    fn missing_process_reports_already_gone() {
        // A pid we are essentially certain is not live.
        let outcome = kill_process(2_000_000_000).unwrap();
        assert_eq!(outcome, KillOutcome::AlreadyGone);
    }
}
