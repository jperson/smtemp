//! SIGTERM/SIGINT, and the graceful shutdown they start: stop
//! accepting, tell the sessions, wait for them up to the grace period.

use super::*;

/// Stop accepting (close `listeners`), tell every session through
/// `shutdown_tx`, and wait up to the grace period for them to finish (a
/// second signal skips the wait).
pub(super) async fn graceful_shutdown(
    config: &ServerConfig,
    global_capacity: &tokio::sync::Semaphore,
    listeners: Listeners,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    signal: &'static str,
    signals: &mut ShutdownSignals,
) {
    // Graceful shutdown. Stop accepting: closing the listener makes
    // the kernel refuse new connections, and other MXs or a later retry
    // take the mail. Then tell every session: idle ones get 421 now, and
    // sessions mid-message finish it, get their reply, then the 421.
    drop(listeners);
    let _ = shutdown_tx.send(true);
    let max = config.max_connections;
    let active = |capacity: &tokio::sync::Semaphore| max as usize - capacity.available_permits();
    info!(
        signal,
        active_sessions = active(global_capacity),
        grace_ms = config.shutdown_grace_ms,
        "shutdown: stopped accepting; waiting for sessions to finish"
    );
    // Every session holds one permit of the global capacity, so having
    // them all back means every session has ended. A second signal skips
    // the wait.
    let grace = Duration::from_millis(config.shutdown_grace_ms);
    tokio::select! {
        finished = tokio::time::timeout(grace, global_capacity.acquire_many(max)) => match finished {
            Ok(_) => info!("shutdown complete: all sessions finished"),
            Err(_) => warn!(
                remaining_sessions = active(global_capacity),
                "shutdown grace period over; closing the remaining sessions"
            ),
        },
        second = signals.recv() => warn!(
            signal = second,
            remaining_sessions = active(global_capacity),
            "second signal during shutdown; exiting now"
        ),
    }
}

/// SIGTERM and SIGINT: the requests for a graceful shutdown. Registered
/// once, so a signal that arrives while the server is busy is not lost.
pub(crate) struct ShutdownSignals {
    /// The SIGTERM stream.
    term: tokio::signal::unix::Signal,
    /// The SIGINT stream.
    int: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    /// Install the handlers.
    ///
    /// # Errors
    ///
    /// The OS refuses to install a signal handler.
    pub(super) fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(ShutdownSignals {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
        })
    }

    /// Wait for the next SIGTERM or SIGINT.
    ///
    /// Returns the signal's name (`"SIGTERM"` or `"SIGINT"`).
    pub(super) async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.term.recv() => "SIGTERM",
            _ = self.int.recv() => "SIGINT",
        }
    }
}
