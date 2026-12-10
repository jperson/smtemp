//! Recipient authority: the seam between the SMTP server and the external
//! system that knows which domains are hosted, which addresses belong to
//! which users, and how each domain treats recipients it does not know.
//!
//! The SMTP server is deliberately thin here: it asks one question per
//! RCPT command ("may this address receive mail right now, and where
//! does the mail route?") and enforces the answer. All product policy —
//! who owns which domain, who owns which address, whether addresses
//! expire — lives behind the [`RecipientResolver`] trait.
//!
//! **Contract semantics:**
//!
//! - **Fail-closed**: an authority that cannot be consulted (unreachable,
//!   timed out, unusable answer) means mail is refused with `451` —
//!   never accepted-and-later-failed. Accepting mail the platform can't
//!   route would mean bouncing it later (backscatter).
//! - **Cache successes only**: the session caches *accepted* resolutions
//!   per connection; refusals always reach the authority, giving the
//!   invariant *every refusal is observed by the authority exactly
//!   once* — the console platform is the system of record for the
//!   per-domain refusal event stream.
//! - **One reply for every refusal**: expired and nonexistent addresses
//!   get the same SMTP reply (distinguishing them to senders would leak
//!   which addresses once existed); the reason is recorded in the
//!   structured refusal log instead.
//! - **Keys ride the lookup**: the resolution carries the owning user
//!   and mailbox public key, so payload encryption (not implemented yet)
//!   can have its recipient key set at write time without a second lookup.
//!
//! Implementations: [`FileAuthority`] (a JSON file re-read on reload, the
//! console's first API contract) and [`StaticAuthority`] (every
//! local-part at a list of domains; testing only).

use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use thiserror::Error;

mod file;
mod fixed;

pub use file::FileAuthority;
pub use fixed::StaticAuthority;

/// The authority could not be consulted: unreachable, timed out, or it
/// returned an unusable answer. Always transient from the caller's
/// perspective — the session replies `451` and the client retries. This
/// is never used for "no such mailbox": that is
/// [`Resolution::Refuse`].
#[derive(Debug, Error)]
#[error("authority unavailable: {0}")]
pub struct AuthorityUnavailable(pub String);

/// How a hosted domain treats recipients it does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyMode {
    /// Only known, unexpired addresses are accepted.
    Reject,
    /// Any address routes to a designated inbox.
    CatchAll,
    /// Expired addresses keep accepting for a grace period.
    Grace,
}

/// Why an address on a hosted domain cannot receive mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RefusalReason {
    /// No mailbox with this address exists.
    NoSuchMailbox,
    /// The mailbox exists but its expiry has passed (and any grace
    /// period, when the domain grants one).
    Expired,
}

/// The resolved routing target for an accepted recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Recipient {
    /// The owning account (platform user). `None` only for the static
    /// fallback authority, which knows domains but not users.
    pub user: Option<String>,
    /// The mailbox mail routes to: the addressed mailbox itself, or the
    /// designated inbox under catch-all.
    pub mailbox: String,
    /// Public key registered for this mailbox. Carried, not used yet.
    pub public_key: Option<String>,
    /// Key-rotation generation for [`Recipient::public_key`].
    pub key_generation: Option<u32>,
    /// The hosted domain's own message size limit, in bytes
    /// (`max-message-bytes`), if it set one. The session enforces the
    /// lower of this and the server-wide `max-data-bytes`.
    pub max_message_bytes: Option<usize>,
    /// The routing mailbox's storage quota in bytes, from the authority:
    /// `None` when the authority sets none (the server's
    /// `mailbox-quota-bytes` applies), `Some(0)` for no quota.
    pub quota_bytes: Option<u64>,
}

/// What the authority answered for one candidate recipient.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum Resolution {
    /// The domain is not hosted here at all (the session replies with
    /// the relay-denied policy).
    NotHosted,
    /// Accept: mail routes to the described recipient.
    Accept(Recipient),
    /// The domain is hosted, but this address cannot receive mail.
    Refuse {
        /// The domain's policy mode, for the refusal event stream.
        mode: PolicyMode,
        /// Why, for the refusal event stream (never revealed to the
        /// sender — the SMTP reply is identical for every reason).
        reason: RefusalReason,
    },
}

/// The future [`RecipientResolver::resolve`] returns: boxed, so the trait
/// can be used as `dyn RecipientResolver`, and `Send`, so the session can
/// hold it across an `.await`.
pub type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Resolution, AuthorityUnavailable>> + Send + 'a>>;

/// The recipient authority: consulted at RCPT time for every address.
///
/// [`resolve`](RecipientResolver::resolve) is asynchronous and runs on the
/// server's runtime, so an implementation must not block in it: a network
/// authority awaits its client, and blocking work belongs on the blocking
/// pool (`tokio::task::spawn_blocking`). [`FileAuthority`] never blocks
/// here: it answers from memory, and reads its file only when reloaded.
/// The caller
/// applies its own timeout, and maps both an elapsed timeout and `Err` to
/// the fail-closed `451`.
pub trait RecipientResolver: Send + Sync {
    /// Returns the backend name for logs (e.g. `"file"`, `"static"`).
    fn name(&self) -> &str;

    /// Resolve one candidate recipient `address`, a full address
    /// (`local@domain`), matched case-insensitively.
    ///
    /// The future resolves to the authority's [`Resolution`]; "cannot
    /// receive mail" is a [`Resolution::Refuse`], never an error. It
    /// resolves to [`AuthorityUnavailable`] when the authority itself
    /// cannot be consulted, or for a malformed address (no `@`), though
    /// the session pre-checks syntax before calling.
    fn resolve<'a>(&'a self, address: &'a str) -> ResolveFuture<'a>;
}
