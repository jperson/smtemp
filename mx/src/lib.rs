//! `mx`: the parts of a receiving mail server, for a server crate (like
//! `mailserv`) to compose:
//!
//! - [`session`]: the built-in SMTP policy, [`UserSession`], and its
//!   settings, [`SessionConfig`];
//! - [`spool`]: the queue every accepted message is written to
//!   ([`DiskSpool`]);
//! - [`sink`]: where mail is delivered ([`MaildirSink`], [`RoutingSink`]);
//! - [`drain`]: the retry engine between them ([`spawn_drain`]);
//! - [`trace`]: the trace headers added when a message is accepted;
//! - [`authority`]: which recipients exist and where their mail goes;
//! - [`auth`]: AUTH credentials and sender grants;
//! - [`limit`] and [`quota`]: per-IP limits, and mailbox and disk
//!   limits;
//! - [`address`] and [`headers`]: envelope syntax and the raw header
//!   checks, public so they can be fuzzed (`fuzz/`). They hold no state
//!   and do no I/O;
//! - [`verdict`]: the DKIM and DMARC summaries kept with each message;
//! - [`fsutil`]: file helpers (owned directories, permission checks);
//! - [`reload`]: [`Reloadable`](reload::Reloadable), the snapshot swap
//!   the stores that reload on `SIGHUP` share.

pub mod address;
pub mod auth;
pub mod authority;
mod clock;
pub mod drain;
pub mod fsutil;
pub mod headers;
pub mod limit;
mod locks;
pub mod quota;
pub mod reload;
pub mod session;
pub mod sink;
pub mod spool;
#[cfg(any(test, feature = "test-util"))]
pub mod testutil;
pub mod trace;
pub mod verdict;

pub use authority::RecipientResolver;
pub use drain::spawn_drain;
pub use session::{SessionConfig, UserSession};
pub use sink::{DeliverySink, MaildirSink, RoutingSink};
pub use spool::{DiskSpool, SpoolWriter};
