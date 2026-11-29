//! `mx`: the parts of a receiving mail server, for a server crate (like
//! `mailserv`) to compose:
//!
//! - [`session`]: the built-in SMTP policy, [`UserSession`], and its
//!   settings, [`SessionConfig`];
//! - [`spool`] and [`delivery`]: the queue every accepted message is
//!   written to ([`DiskSpool`]), the sinks it is delivered into
//!   ([`MaildirSink`]), and the drain between them ([`spawn_drain`]);
//! - [`authority`]: which recipients exist and where their mail goes;
//! - [`auth`]: AUTH credentials and sender grants;
//! - [`limit`] and [`quota`]: per-IP limits, and mailbox and disk
//!   limits;
//! - [`address`] and [`headers`]: envelope syntax and the raw header
//!   checks, public so they can be fuzzed (`fuzz/`). They hold no state
//!   and do no I/O;
//! - [`verdict`]: the DKIM and DMARC summaries kept with each message;
//! - [`fsutil`]: file helpers (owned directories, permission checks).

pub mod address;
pub mod auth;
pub mod authority;
mod clock;
pub mod delivery;
pub mod fsutil;
pub mod headers;
pub mod limit;
mod locks;
pub mod quota;
pub mod session;
pub mod spool;
#[cfg(any(test, feature = "test-util"))]
pub mod testutil;
pub mod verdict;

pub use authority::RecipientResolver;
pub use delivery::{DeliverySink, MaildirSink, spawn_drain};
pub use session::{SessionConfig, UserSession};
pub use spool::{DiskSpool, SpoolWriter};
