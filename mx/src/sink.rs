//! Where accepted mail goes: the [`DeliverySink`] seam and its
//! implementations.
//!
//! - [`MaildirSink`] writes one copy per envelope recipient into the
//!   routing mailbox's maildir (`{root}/{domain}/{local}/new`);
//! - [`RoutingSink`] sends each mailbox domain to a sink of its own.
//!
//! Implementations MUST be idempotent per (envelope address, queue_id):
//! the session attempts immediate delivery for low latency, and the drain
//! loop ([`crate::drain`]) re-attempts queued messages periodically. Both
//! paths may race, and a retry after a partial failure must never
//! duplicate mail.

use anyhow::Result;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::spool::SpoolRcpt;

mod maildir;
mod routing;

pub use maildir::{MaildirSink, spawn_debris_sweep, sweep_sink_debris};
pub use routing::RoutingSink;

/// The future a [`DeliverySink`] method returns: boxed, so the trait can
/// be used as `dyn DeliverySink`, and `Send`, so callers can hold it
/// across an `.await` in a spawned task.
pub type SinkFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Where accepted mail goes: a maildir, object storage, another server.
///
/// The methods are asynchronous and run on the server's runtime, so an
/// implementation must not block in them: blocking work (filesystem
/// calls, a synchronous client) belongs on the blocking pool
/// (`tokio::task::spawn_blocking`), as [`MaildirSink`] does.
pub trait DeliverySink: Send + Sync {
    /// Returns the backend name for logs (e.g. `"maildir"`).
    fn name(&self) -> &str;

    /// Deliver one copy of `message` (the stored payload, delivered
    /// verbatim) for the envelope recipient `rcpt` of the queued message
    /// `queue_id`: into `rcpt.mailbox`, recording `rcpt.address` as the
    /// copy's delivery metadata.
    ///
    /// Idempotency contract: for a given (envelope address, queue_id)
    /// pair this MUST deliver at most once — calling again after success
    /// (or racing a concurrent attempt) returns `Ok` without duplicating
    /// mail. Two envelope addresses routed to one mailbox (catch-all) are
    /// two copies.
    ///
    /// The future resolves to an error when delivery failed; the message
    /// stays queued and the drain loop retries.
    fn deliver<'a>(
        &'a self,
        rcpt: &'a SpoolRcpt,
        queue_id: &'a str,
        message: Arc<[u8]>,
    ) -> SinkFuture<'a, ()>;

    /// Returns the bytes stored for the routing mailbox `mailbox`, for the
    /// quota check at RCPT (0 for a mailbox with nothing stored yet). May
    /// come from a short-lived cache, so it can lag deletions slightly.
    ///
    /// The future resolves to an error when the mailbox name is unusable
    /// or its storage can't be measured (the recipient is deferred).
    fn usage<'a>(&'a self, mailbox: &'a str) -> SinkFuture<'a, u64>;
}

/// Run the blocking `work` on the blocking pool and return its result. A
/// panic in `work` becomes an error.
pub(crate) async fn on_blocking_pool<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| anyhow::anyhow!("blocking task failed: {e}"))?
}
