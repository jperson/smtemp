//! The spool: durable staging of accepted messages until delivery.
//!
//! On end-of-data acceptance the session writes the message (with its
//! trace headers already prepended) plus its envelope/verdict metadata to
//! a [`SpoolWriter`] backend, and the SMTP `250` is only returned after a
//! successful write — accepted mail is never silently dropped by a failed
//! write. The stored payload is exactly what every recipient receives:
//! nothing modifies it afterwards, so it can be sealed by a
//! [`PayloadEncryptor`] before any bytes reach storage. Metadata stays
//! plaintext so the queue can always be routed and expired.
//!
//! The queue drain works through the [`SpoolQueue`] trait (list, load,
//! record attempt, dequeue, dead-letter, debris sweep), so a second
//! backend (object storage) only has to implement the two traits.
//!
//! The default backend is [`DiskSpool`], a maildir-style queue directory:
//! everything is written under `tmp/` first, fsynced, and then renamed into
//! `new/`, with the metadata file renamed **last**. A `{id}.json` in `new/`
//! is therefore the commit point: a payload without metadata is an
//! incomplete write from a crashed process, which [`SpoolQueue::list`]
//! ignores and [`SpoolQueue::sweep_debris`] deletes once it is old enough.

use anyhow::Result;
use serde::Serialize;
use std::time::Duration;
use uuid::Uuid;

use crate::verdict::{DkimSummary, DmarcSummary};

mod disk;

pub use disk::DiskSpool;

/// Returns a new queue ID: the Unix time in seconds as 12 hex digits (so
/// lexical order is roughly arrival order), a dot, and a random UUID (so
/// IDs are unique across processes and hosts without coordination).
///
/// Callers that need the ID before the message is written (for the
/// `Received:` header) take one from here and set
/// [`SpoolMeta::queue_id`]; otherwise [`SpoolWriter::write`] calls it.
pub fn new_queue_id() -> String {
    format!(
        "{:012x}.{}",
        jiff::Timestamp::now().as_second(),
        Uuid::new_v4().simple()
    )
}

/// A message as stored by [`SpoolWriter::write`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    /// The message's queue ID.
    pub queue_id: String,
    /// The payload exactly as stored (sealed, if an encryptor is
    /// configured): what every recipient's copy is made of.
    pub payload: Vec<u8>,
}

/// The write side of the message queue, used by sessions.
///
/// Methods are deliberately **blocking** (fsync now, object-storage
/// uploads later); callers run them on a blocking thread pool. A queue ID
/// is the storage key, the log correlation ID, and (later) the
/// idempotency key for replication.
pub trait SpoolWriter: Send + Sync {
    /// Returns the backend name for logs and metadata (e.g. `"disk"`).
    fn name(&self) -> &str;

    /// Durably store one accepted message: its `meta`data and its
    /// `payload` (the final message, trace headers included). The message
    /// is stored under `meta.queue_id` when set (it must then come from
    /// [`new_queue_id`]), otherwise under a new ID. The backend sets
    /// [`SpoolMeta::encryption`] when it seals the payload.
    ///
    /// Takes the payload by value, so a backend that stores it as given
    /// hands the same buffer back instead of copying it.
    ///
    /// Returns the queue ID and the stored payload once the message is
    /// committed.
    ///
    /// # Errors
    ///
    /// The message could not be stored. On error no complete message may
    /// be observable through the backend (partial staging files are
    /// acceptable debris, a committed message is not). Callers treat
    /// `Err` as a temporary failure and refuse the message with `451`.
    fn write(&self, meta: SpoolMeta, payload: Vec<u8>) -> Result<StoredMessage>;

    /// Remove the fully handled message `queue_id` from the backend (all
    /// recipients delivered).
    ///
    /// Removing a queue ID that no longer exists is **not** an error —
    /// the inline delivery fast path and the drain loop race, and either
    /// may remove first.
    ///
    /// # Errors
    ///
    /// Removal genuinely fails (I/O error); the message then stays
    /// queued and is retried later.
    fn remove(&self, queue_id: &str) -> Result<()>;
}

/// The read side of the message queue, used by the drain
/// ([`crate::drain::drain_at`]). Blocking, like [`SpoolWriter`].
pub trait SpoolQueue: Send + Sync {
    /// List all committed messages, oldest queue ID first, with their
    /// metadata and delivery-attempt record. Payloads are **not** loaded:
    /// mail can stay queued for days during an outage, and loading the
    /// whole backlog every pass would turn that into an out-of-memory
    /// crash. Incomplete or malformed entries are skipped (crash debris).
    ///
    /// # Errors
    ///
    /// The queue can't be listed.
    fn list(&self) -> Result<Vec<QueuedMessage>>;

    /// Load the payload of `queued`, as stored (sealed, if an encryptor
    /// was configured at write time).
    ///
    /// # Errors
    ///
    /// The payload can't be read (e.g. a concurrent fast-path dequeue
    /// removed it).
    fn load_payload(&self, queued: &QueuedMessage) -> Result<Vec<u8>>;

    /// Record one failed delivery attempt for `queued` at `now` (Unix
    /// seconds), building on the attempt state `queued` was listed with.
    ///
    /// Returns the updated record, which must survive restarts.
    ///
    /// # Errors
    ///
    /// The record can't be stored durably.
    fn record_attempt(&self, queued: &QueuedMessage, now: u64) -> Result<AttemptRecord>;

    /// Remove the fully delivered message `queued`. A message that is
    /// already gone is not an error (the fast path may have removed it).
    ///
    /// # Errors
    ///
    /// Removal genuinely fails; the message stays queued.
    fn dequeue(&self, queued: &QueuedMessage) -> Result<()>;

    /// Move `queued`, which exhausted its delivery budget, out of the
    /// queue into dead-letter storage, preserving it for an operator.
    ///
    /// # Errors
    ///
    /// The move fails.
    fn dead_letter(&self, queued: &QueuedMessage) -> Result<()>;

    /// Remove uncommitted debris (parts of writes that never completed)
    /// older than `min_age` at `now` (Unix seconds). Committed messages and
    /// dead letters are never touched.
    ///
    /// Returns a description (for disk, the path) of each item removed.
    ///
    /// # Errors
    ///
    /// The storage can't be listed, or debris can't be removed.
    fn sweep_debris(&self, now: u64, min_age: Duration) -> Result<Vec<String>>;
}

/// Encrypts a message payload before it reaches the spool backend.
///
/// The plaintext never touches storage: the backend stores exactly the
/// bytes `encrypt` returns, and the fast path and drain deliver exactly
/// those bytes (nothing is added to a stored payload, which is why the
/// trace headers are prepended before the write). Decryption is *not*
/// part of this trait: with user-held keys the server can't decrypt. The
/// trait seals the payload once per message and has no recipient
/// parameter yet (the planned multi-recipient container needs the
/// recipients' keys, which [`SpoolRcpt`] already carries).
///
/// Production configures no encryptor.
pub trait PayloadEncryptor: Send + Sync {
    /// Returns the identifier stored in the message metadata (algorithm +
    /// key id) so readers can tell how a payload was sealed and which key
    /// rotation generation applies.
    fn id(&self) -> String;

    /// Seal `payload`.
    ///
    /// Returns the bytes to store in place of the plaintext.
    ///
    /// # Errors
    ///
    /// Encryption cannot be performed (e.g. key unavailable); the message
    /// is then refused with a temporary error rather than stored in the
    /// clear.
    fn encrypt(&self, payload: &[u8]) -> Result<Vec<u8>>;
}

/// One accepted recipient with its authority-resolved routing target. The
/// identity is resolved at RCPT time and travels with the message through
/// the queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct SpoolRcpt {
    /// Envelope address exactly as the client sent it. It is never written
    /// into the message; the sink records it as delivery metadata (for
    /// maildir, in the file name).
    pub address: String,
    /// Routing mailbox chosen by the authority: the addressed mailbox
    /// itself, or the designated inbox under catch-all. This is where
    /// delivery goes.
    pub mailbox: String,
    /// Owning account (platform user), when the authority knows one.
    pub user: Option<String>,
    /// Public key registered for this mailbox. Carried, not used yet.
    pub public_key: Option<String>,
    /// Key-rotation generation for [`SpoolRcpt::public_key`].
    pub key_generation: Option<u32>,
}

/// Envelope and verdict metadata for one accepted message.
#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct SpoolMeta {
    /// The queue identity of this message (see [`new_queue_id`]).
    pub queue_id: String,
    /// The SMTP session that accepted the message.
    pub session_id: String,
    /// The server's own domain for this connection (the `by` clause of
    /// the `Received:` header).
    pub server_domain: String,
    /// RFC 3339 reception timestamp.
    pub received_at: String,
    /// The connected peer (`ip:port`).
    pub peer: String,
    /// HELO/EHLO identity, if given.
    pub helo: Option<String>,
    /// Envelope sender, brackets removed; `Some("")` for the null sender.
    /// Always set for a spooled message (a transaction cannot reach DATA
    /// without an accepted MAIL FROM).
    pub mail_from: Option<String>,
    /// Accepted envelope recipients with their authority-resolved
    /// routing targets.
    pub rcpt_to: Vec<SpoolRcpt>,
    /// SPF verdict for the MAIL FROM identity; `None` for authenticated
    /// submissions, where SPF is skipped.
    pub spf_result: Option<spf::SpfResult>,
    /// SPF verdict for the HELO/EHLO identity.
    pub spf_helo: Option<spf::SpfResult>,
    /// Per-signature DKIM verdicts for this message.
    pub dkim: Vec<DkimSummary>,
    /// DMARC verdict, if a From-domain was determinable.
    pub dmarc: Option<DmarcSummary>,
    /// Authenticated submitter, if any.
    pub authenticated: Option<String>,
    /// Whether the message arrived over TLS.
    pub tls_active: bool,
    /// The size in bytes of the message the SMTP client sent (without the
    /// trace headers, and independent of any encryption at rest).
    pub message_size: usize,
    /// [`PayloadEncryptor::id`] of the provider that sealed the payload,
    /// or None when stored in the clear.
    pub encryption: Option<String>,
    /// Domains the From display name (or a comment) names that belong to
    /// none of the message's authors (see
    /// [`crate::headers::display_name_claims`]); empty when none. Absent
    /// in spool files from before this field existed.
    #[serde(default)]
    pub display_name_claims: Vec<String>,
    /// `Some(n)` when `display_name_claims` was cut to its bound: `n`
    /// addresses at other organizations' domains were found in all (see
    /// [`crate::headers::Claims::truncated`]). `None` when nothing was
    /// left out, and in spool files from before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name_claims_truncated: Option<usize>,
}

/// One committed message in the queue, as returned by
/// [`SpoolQueue::list`]. Backend-neutral: the backend locates the stored
/// parts from `queue_id`.
#[derive(Debug, Clone)]
pub struct QueuedMessage {
    /// Queue identity.
    pub queue_id: String,
    /// Parsed acceptance metadata.
    pub meta: SpoolMeta,
    /// Recorded failed delivery attempts (0 if none).
    pub attempts: u32,
    /// When the first failed attempt happened (Unix seconds), if recorded.
    /// The queue lifetime is measured from here.
    pub first_failure: Option<u64>,
    /// When the latest failed attempt happened (Unix seconds), if recorded.
    /// The next retry is due a backoff interval after this.
    pub last_failure: Option<u64>,
}

/// A message's delivery-attempt record, as kept in its `{id}.attempts`
/// sidecar: `count first_failure last_failure` (Unix seconds).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AttemptRecord {
    /// Failed delivery attempts so far.
    pub attempts: u32,
    /// Time of the first failed attempt.
    pub first_failure: Option<u64>,
    /// Time of the latest failed attempt.
    pub last_failure: Option<u64>,
}

impl AttemptRecord {
    /// Parse sidecar contents `s`; never fails.
    ///
    /// Unparseable fields are treated as absent (a count of 0): a damaged
    /// record makes a message due now and restarts its lifetime clock, so
    /// it can only delay giving up, never lose mail early.
    pub fn parse(s: &str) -> Self {
        let mut fields = s.split_ascii_whitespace();
        AttemptRecord {
            attempts: fields.next().and_then(|f| f.parse().ok()).unwrap_or(0),
            first_failure: fields.next().and_then(|f| f.parse().ok()),
            last_failure: fields.next().and_then(|f| f.parse().ok()),
        }
    }
}

impl std::fmt::Display for AttemptRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.attempts)?;
        if let (Some(first), Some(last)) = (self.first_failure, self.last_failure) {
            write!(f, " {first} {last}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Metadata written by an older version (verdicts as Rust variant
    /// names, no `display_name_claims`, DKIM without `temporary`) still
    /// loads, and is written back under the stable names.
    #[test]
    fn metadata_from_older_versions_loads() {
        let old = r#"{
            "queue_id": "0000000064f1.0123456789abcdef", "session_id": "s",
            "server_domain": "mail.test", "received_at": "2026-11-20T00:00:00Z",
            "peer": "192.0.2.1:25", "helo": "h.example", "mail_from": "a@b.example",
            "rcpt_to": [], "spf_result": "SoftFail", "spf_helo": "Pass",
            "dkim": [{"domain": "b.example", "selector": "s", "body_hash_ok": true,
                      "signature_ok": false, "verified": false, "error": "x"}],
            "dmarc": {"from_domain": "b.example", "policy": "Reject", "spf_aligned": false,
                      "dkim_aligned": false, "pass": false, "action": "Quarantine"},
            "authenticated": null, "tls_active": true, "message_size": 10, "encryption": null
        }"#;
        let meta: SpoolMeta = serde_json::from_str(old).unwrap();
        assert_eq!(meta.spf_result, Some(spf::SpfResult::SoftFail));
        assert_eq!(meta.spf_helo, Some(spf::SpfResult::Pass));
        assert!(!meta.dkim[0].temporary);
        assert!(meta.display_name_claims.is_empty());
        let dmarc = meta.dmarc.as_ref().unwrap();
        assert_eq!(
            (dmarc.policy, dmarc.action),
            (dmarc::DmarcPolicy::Reject, dmarc::Action::Quarantine)
        );

        let new = serde_json::to_value(&meta).unwrap();
        assert_eq!(new["spf_result"], "softfail");
        assert_eq!(new["dmarc"]["policy"], "reject");
        assert_eq!(new["dmarc"]["action"], "quarantine");
    }

    /// Sidecars round-trip, and a count-only sidecar still loads (the
    /// message is due now and its lifetime clock starts at the next failure).
    #[test]
    fn attempt_record_formats() {
        let r = AttemptRecord {
            attempts: 3,
            first_failure: Some(10),
            last_failure: Some(20),
        };
        assert_eq!(r.to_string(), "3 10 20");
        assert_eq!(AttemptRecord::parse("3 10 20\n"), r);
        assert_eq!(
            AttemptRecord::parse("5"),
            AttemptRecord {
                attempts: 5,
                ..AttemptRecord::default()
            }
        );
        assert_eq!(AttemptRecord::parse("garbage"), AttemptRecord::default());
    }
}
