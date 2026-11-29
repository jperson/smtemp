//! The queue drain: the retry engine between the spool and the sink. Each
//! pass scans the committed spool, delivers each stored payload verbatim
//! to each recipient, removes fully delivered messages, retries failures
//! with exponential backoff, and dead-letters messages still
//! undeliverable after [`MAX_QUEUE_LIFETIME`] (5 days).

use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;

use crate::fsutil::DEBRIS_MIN_AGE;
use crate::sink::{DeliverySink, on_blocking_pool};
use crate::spool::SpoolQueue;

/// What one drain pass did, for logging.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DrainStats {
    /// Messages fully delivered to every recipient and removed from the
    /// queue.
    pub delivered: usize,
    /// Messages still queued after failed (or partially failed)
    /// delivery attempts.
    pub retrying: usize,
    /// Messages moved to the dead-letter directory after failing for
    /// [`MAX_QUEUE_LIFETIME`].
    pub dead_lettered: usize,
    /// Messages left untouched because their next retry is not due yet.
    pub deferred: usize,
    /// Uncommitted crash-debris files removed by the sweep (see
    /// [`SpoolQueue::sweep_debris`]).
    pub debris_removed: usize,
}

/// The first retry interval after a failed delivery attempt. Each further
/// failure doubles it, up to [`RETRY_MAX`].
pub const RETRY_BASE: Duration = Duration::from_secs(60);

/// The longest interval between retries.
pub const RETRY_MAX: Duration = Duration::from_secs(60 * 60);

/// How long a message keeps being retried, counted from its first failed
/// delivery attempt, before it is dead-lettered. Five days is the usual MTA
/// queue lifetime (Postfix's `maximal_queue_lifetime`; RFC 5321 §4.5.4.1
/// suggests 4–5 days). Mail that got a `250` must survive any realistic
/// outage of the delivery backend.
pub const MAX_QUEUE_LIFETIME: Duration = Duration::from_secs(5 * 24 * 60 * 60);

/// Returns the wait before the next attempt after `attempts` failed
/// ones: 1, 2, 4, 8 … minutes (1 minute for 0 or 1), capped at
/// [`RETRY_MAX`].
pub fn retry_delay(attempts: u32) -> Duration {
    let doublings = attempts.saturating_sub(1).min(16);
    RETRY_BASE.saturating_mul(1u32 << doublings).min(RETRY_MAX)
}

/// [`drain_at`] now: one drain pass over `spool` into `sink`.
///
/// # Errors
///
/// As [`drain_at`].
pub async fn drain_once<Q>(spool: &Arc<Q>, sink: &dyn DeliverySink) -> Result<DrainStats>
where
    Q: SpoolQueue + 'static,
{
    drain_at(spool, sink, crate::clock::unix_now()).await
}

/// Run `op` on `spool` on the blocking pool (spool calls do file I/O).
async fn spool_op<Q, T, F>(spool: &Arc<Q>, op: F) -> Result<T>
where
    Q: SpoolQueue + 'static,
    T: Send + 'static,
    F: FnOnce(&Q) -> Result<T> + Send + 'static,
{
    let spool = Arc::clone(spool);
    on_blocking_pool(move || op(&spool)).await
}

/// Run one pass of the queue drain over `spool` into `sink` at `now`
/// (Unix seconds).
///
/// First, crash debris older than [`DEBRIS_MIN_AGE`] is swept (see
/// [`SpoolQueue::sweep_debris`]); each removed item is logged at `warn`,
/// and a sweep failure is logged without failing the pass.
///
/// Then, for each committed message:
/// - not yet due (its last failure was less than [`retry_delay`] ago):
///   skipped, and its payload is not read;
/// - payload unreadable (removed by a concurrent fast-path dequeue, or
///   damaged): logged and skipped for this pass;
/// - due: the stored payload is delivered verbatim to every recipient
///   (idempotent per recipient, so recipients that already have their
///   copy are not duplicated). A message delivered to every recipient is
///   dequeued.
/// - otherwise a failed attempt is recorded. If the message has been
///   failing for [`MAX_QUEUE_LIFETIME`], it is dead-lettered and logged
///   at `error`.
///
/// The spool calls run on the blocking pool; deliveries are awaited one
/// copy at a time. Delivery failures are logged and leave the message
/// queued; they never fail the pass.
///
/// Returns what the pass did.
///
/// # Errors
///
/// Spool I/O fails: listing the queue, removing a delivered message,
/// recording an attempt, or dead-lettering. The pass stops at that
/// message; the caller logs the error and the next pass retries.
pub async fn drain_at<Q>(spool: &Arc<Q>, sink: &dyn DeliverySink, now: u64) -> Result<DrainStats>
where
    Q: SpoolQueue + 'static,
{
    let mut stats = DrainStats::default();
    match spool_op(spool, move |s| s.sweep_debris(now, DEBRIS_MIN_AGE)).await {
        Ok(removed) => {
            for item in &removed {
                tracing::warn!(file = %item, "removed uncommitted spool file (crash debris)");
            }
            stats.debris_removed = removed.len();
        }
        // Debris only costs disk space; never let it stop deliveries.
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "spool debris sweep failed"),
    }
    for queued in spool_op(spool, |s| s.list()).await? {
        let queued = Arc::new(queued);
        let meta = &queued.meta;
        if let Some(last) = queued.last_failure
            && now < last.saturating_add(retry_delay(queued.attempts).as_secs())
        {
            stats.deferred += 1;
            continue;
        }
        // Loaded only now, for a message that is due.
        let payload: Arc<[u8]> = match spool_op(spool, {
            let queued = Arc::clone(&queued);
            move |s| s.load_payload(&queued)
        })
        .await
        {
            Ok(payload) => payload.into(),
            Err(e) => {
                // Removed by a concurrent fast-path dequeue, or damaged.
                // Either way there is nothing to deliver this pass.
                tracing::warn!(queue_id = %meta.queue_id, error = %e, "queued payload unreadable; skipped");
                continue;
            }
        };
        let mut all_delivered = true;
        for rcpt in &meta.rcpt_to {
            // The stored payload is the final message (trace headers
            // included): deliver it as is.
            if let Err(e) = sink
                .deliver(rcpt, &meta.queue_id, Arc::clone(&payload))
                .await
            {
                all_delivered = false;
                tracing::warn!(
                    queue_id = %meta.queue_id,
                    recipient = %rcpt.address,
                    mailbox = %rcpt.mailbox,
                    error = %e,
                    "delivery failed; message stays queued"
                );
            }
        }

        if all_delivered {
            spool_op(spool, {
                let queued = Arc::clone(&queued);
                move |s| s.dequeue(&queued)
            })
            .await?;
            stats.delivered += 1;
            tracing::info!(queue_id = %meta.queue_id, "message delivered and dequeued");
            continue;
        }

        let record = spool_op(spool, {
            let queued = Arc::clone(&queued);
            move |s| s.record_attempt(&queued, now)
        })
        .await?;
        let failing_for = now.saturating_sub(record.first_failure.unwrap_or(now));
        if failing_for >= MAX_QUEUE_LIFETIME.as_secs() {
            spool_op(spool, {
                let queued = Arc::clone(&queued);
                move |s| s.dead_letter(&queued)
            })
            .await?;
            stats.dead_lettered += 1;
            // Accepted mail is leaving the queue undelivered: an operator
            // must see this (alert on it) and can requeue it once the cause
            // is fixed (move `.eml`, then `.json`, back to `new/` and delete
            // `.attempts`).
            tracing::error!(
                queue_id = %meta.queue_id,
                attempts = record.attempts,
                failing_for_secs = failing_for,
                recipients = meta.rcpt_to.len(),
                "accepted message undeliverable for the queue lifetime; dead-lettered"
            );
        } else {
            stats.retrying += 1;
            tracing::info!(
                queue_id = %meta.queue_id,
                attempts = record.attempts,
                next_attempt_in_secs = retry_delay(record.attempts).as_secs(),
                "delivery deferred"
            );
        }
    }
    Ok(stats)
}

/// Start the queue drain over `spool` into `sink`, as a task on the
/// current runtime.
pub fn spawn_drain<Q>(spool: Arc<Q>, sink: Arc<dyn DeliverySink>)
where
    Q: SpoolQueue + 'static,
{
    // The drain is the retry engine: it delivers whatever the fast path
    // could not (crashes, sink failures), removes fully delivered
    // messages, retries failures with backoff, and dead-letters messages
    // still failing after the queue lifetime; each pass also sweeps old
    // uncommitted crash debris from the spool (the maildirs' debris is
    // swept separately: `spawn_debris_sweep`). The first pass runs
    // immediately at startup (recovering anything queued before a
    // restart); later passes run every 60 s. Delivery failures inside a
    // pass leave the message queued; a spool I/O error ends that pass,
    // is logged here, and the next pass retries.
    {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                // Each pass is a task of its own, so a panic in a sink
                // ends that pass, not the drain.
                let pass = tokio::spawn({
                    let (spool, sink) = (Arc::clone(&spool), Arc::clone(&sink));
                    async move { drain_once(&spool, &*sink).await }
                })
                .await;
                match pass {
                    // Logged whenever the queue is not empty, so a backlog
                    // (a delivery outage) is visible every pass and can be
                    // alerted on (`queued` > 0 for a sustained period).
                    Ok(Ok(stats))
                        if stats.delivered
                            + stats.retrying
                            + stats.dead_lettered
                            + stats.deferred
                            + stats.debris_removed
                            > 0 =>
                    {
                        tracing::info!(
                            delivered = stats.delivered,
                            retrying = stats.retrying,
                            deferred = stats.deferred,
                            dead_lettered = stats.dead_lettered,
                            debris_removed = stats.debris_removed,
                            queued = stats.retrying + stats.deferred,
                            "drain pass"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::warn!(error = %e, "drain pass failed"),
                    Err(e) => tracing::warn!(error = %e, "drain task panicked"),
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::{MaildirSink, SinkFuture};
    use crate::spool::{DiskSpool, SpoolMeta, SpoolRcpt, SpoolWriter as _};
    use crate::testutil::sample_meta;

    /// drain_once delivers every recipient copy of a queued message and
    /// removes it from the spool; a second pass finds nothing.
    #[tokio::test]
    async fn drain_delivers_and_dequeues() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Arc::new(DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink = MaildirSink::open(dir.path().join("maildir")).unwrap();

        let raw = b"Subject: hi\r\n\r\nbody\r\n".to_vec();
        spool
            .write(
                SpoolMeta {
                    rcpt_to: vec![
                        SpoolRcpt {
                            address: "a@example.org".into(),
                            mailbox: "a@example.org".into(),
                            user: Some("alice".into()),
                            public_key: None,
                            key_generation: None,
                        },
                        SpoolRcpt {
                            address: "b@example.org".into(),
                            mailbox: "b@example.org".into(),
                            user: Some("bob".into()),
                            public_key: None,
                            key_generation: None,
                        },
                    ],
                    ..sample_meta()
                },
                raw.clone(),
            )
            .unwrap();

        let stats = drain_once(&spool, &sink).await.unwrap();
        assert_eq!(
            stats,
            DrainStats {
                delivered: 1,
                ..DrainStats::default()
            }
        );

        // Both copies exist, each exactly the stored payload (the drain
        // adds nothing); the queue is empty.
        for rcpt in ["a", "b"] {
            let path = dir.path().join(format!("maildir/example.org/{rcpt}/new"));
            let mut rd = tokio::fs::read_dir(&path).await.unwrap();
            let mut names = Vec::new();
            while let Some(e) = rd.next_entry().await.unwrap() {
                names.push(e.file_name().to_string_lossy().into_owned());
            }
            assert_eq!(names.len(), 1, "{path:?}: {names:?}");
            let bytes = std::fs::read(path.join(&names[0])).unwrap();
            assert_eq!(bytes, raw, "delivered verbatim");
        }
        assert!(spool.list().unwrap().is_empty());

        // Second pass is a no-op.
        let stats = drain_once(&spool, &sink).await.unwrap();
        assert_eq!(stats, DrainStats::default());
    }

    /// A sink that fails while `failing` is set, then delivers.
    struct FlakySink {
        /// Whether `deliver` currently fails.
        failing: std::sync::atomic::AtomicBool,
        /// Number of `deliver` calls so far.
        calls: std::sync::atomic::AtomicUsize,
    }

    impl FlakySink {
        /// A sink that starts out failing.
        fn failing() -> Self {
            FlakySink {
                failing: true.into(),
                calls: 0.into(),
            }
        }

        /// Returns the number of `deliver` calls so far.
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl DeliverySink for FlakySink {
        fn name(&self) -> &str {
            "flaky"
        }

        fn deliver<'a>(
            &'a self,
            _r: &'a SpoolRcpt,
            _q: &'a str,
            _m: Arc<[u8]>,
        ) -> SinkFuture<'a, ()> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let failing = self.failing.load(std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                if failing {
                    Err(anyhow::anyhow!("disk on fire"))
                } else {
                    Ok(())
                }
            })
        }

        fn usage<'a>(&'a self, _mailbox: &'a str) -> SinkFuture<'a, u64> {
            Box::pin(async { Ok(0) })
        }
    }

    /// The retry interval doubles per failure and stops at `RETRY_MAX`.
    #[test]
    fn retry_schedule_backs_off_to_the_cap() {
        let mins = |a| retry_delay(a).as_secs() / 60;
        assert_eq!([1, 2, 3, 4, 5, 6, 7].map(mins), [1, 2, 4, 8, 16, 32, 60]);
        assert_eq!(retry_delay(10_000), RETRY_MAX, "no overflow");
    }

    /// A day-long delivery outage loses nothing. Retries back off (a
    /// message isn't touched before it is due), and the message is
    /// delivered once the sink recovers, a day later.
    #[tokio::test]
    async fn long_outage_is_retried_with_backoff_then_delivered() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Arc::new(DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink = FlakySink::failing();
        spool.write(sample_meta(), b"payload".to_vec()).unwrap();
        let t0: u64 = 1_700_000_000;

        // First failure, then nothing is attempted until the backoff ends.
        let stats = drain_at(&spool, &sink, t0).await.unwrap();
        assert_eq!((stats.retrying, stats.deferred), (1, 0));
        let calls = sink.calls();
        let stats = drain_at(&spool, &sink, t0 + 59).await.unwrap();
        assert_eq!((stats.retrying, stats.deferred), (0, 1));
        assert_eq!(sink.calls(), calls, "not due: no delivery attempt");

        // Keep failing for a day, one pass per minute: far fewer attempts
        // than passes (backoff), and never dead-lettered.
        let day = 24 * 60 * 60;
        let mut now = t0;
        while now < t0 + day {
            now += 60;
            let stats = drain_at(&spool, &sink, now).await.unwrap();
            assert_eq!(stats.dead_lettered, 0);
        }
        let queued = &spool.list().unwrap()[0];
        assert!(
            queued.attempts < 40,
            "backoff: {} attempts in a day",
            queued.attempts
        );
        assert_eq!(queued.first_failure, Some(t0));

        // The backend recovers: the next due pass delivers and dequeues.
        sink.failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let due = queued.last_failure.unwrap() + retry_delay(queued.attempts).as_secs();
        let stats = drain_at(&spool, &sink, due).await.unwrap();
        assert_eq!(stats.delivered, 1);
        assert!(spool.list().unwrap().is_empty());
    }

    /// A message still failing after MAX_QUEUE_LIFETIME is dead-lettered
    /// with all three files preserved, so it can be inspected and requeued.
    #[tokio::test]
    async fn dead_letters_only_after_the_queue_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Arc::new(DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink = FlakySink::failing();
        let queue_id = spool
            .write(sample_meta(), b"payload".to_vec())
            .unwrap()
            .queue_id;
        let t0: u64 = 1_700_000_000;
        let lifetime = MAX_QUEUE_LIFETIME.as_secs();

        drain_at(&spool, &sink, t0).await.unwrap();
        // Due, still failing, just inside the lifetime: kept.
        let stats = drain_at(&spool, &sink, t0 + lifetime - 1).await.unwrap();
        assert_eq!((stats.retrying, stats.dead_lettered), (1, 0));
        // Due again past the lifetime: dead-lettered.
        let stats = drain_at(&spool, &sink, t0 + lifetime + RETRY_MAX.as_secs())
            .await
            .unwrap();
        assert_eq!(
            stats,
            DrainStats {
                dead_lettered: 1,
                ..DrainStats::default()
            }
        );
        assert!(spool.list().unwrap().is_empty());

        let dead = dir.path().join("spool/dead-letter");
        let mut names = Vec::new();
        let mut rd = tokio::fs::read_dir(&dead).await.unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        assert_eq!(
            names,
            vec![
                format!("{queue_id}.attempts"),
                format!("{queue_id}.eml"),
                format!("{queue_id}.json"),
            ]
        );

        // The requeue procedure: move .eml then .json back to new/ and
        // delete .attempts. The message is due at once, with a fresh
        // lifetime.
        let new = dir.path().join("spool/new");
        for ext in ["eml", "json"] {
            std::fs::rename(
                dead.join(format!("{queue_id}.{ext}")),
                new.join(format!("{queue_id}.{ext}")),
            )
            .unwrap();
        }
        std::fs::remove_file(dead.join(format!("{queue_id}.attempts"))).unwrap();
        sink.failing
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let stats = drain_at(&spool, &sink, t0 + 2 * lifetime).await.unwrap();
        assert_eq!(stats.delivered, 1);
    }
}
