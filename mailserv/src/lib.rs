//! `mailserv`: a receive-only SMTP server for hosted domains (with optional
//! submission ports). The binary (`main.rs`) composes the server from the
//! parts here:
//!
//! - [`load_config`]: command-line and config-file settings;
//! - [`Startup`] and [`Server`]: the privileged startup, the privilege
//!   drop, then the listeners, the accept loop, signals, and the
//!   per-connection driver. [`Server::run`] takes a closure that returns
//!   the session for each connection: any [`smtp::SmtpSession`];
//! - [`UserSession`]: the built-in SMTP policy for one connection;
//!   [`mx_session_config`] builds its settings from the configuration and
//!   the [`Stores`];
//! - the stores: [`DiskSpool`], [`MaildirSink`] (with the drain,
//!   [`spawn_drain`]), and the recipient authority
//!   ([`authority_from_config`]);
//! - [`address`] and [`headers`]: envelope syntax and the raw header
//!   checks, public so they can be fuzzed (`fuzz/`). They hold no state and
//!   do no I/O;
//! - `tls`: certificates and handshakes;
//! - `auth`, `authority`, `spool`, `delivery`, `limit`, `quota`: AUTH,
//!   recipient policy, storage, delivery and rate limits.

pub mod address;
pub mod headers;

mod auth;
pub mod authority;
mod clock;
mod compose;
pub mod config;
pub mod delivery;
mod fsutil;
mod hashpw;
mod limit;
mod locks;
mod privdrop;
mod quota;
mod server;
mod session;
pub mod spool;
#[cfg(test)]
mod testutil;
mod tls;
pub mod verdict;

pub use authority::RecipientResolver;
pub use compose::{Stores, authority_from_config, mx_session_config};
pub use config::{Args, Command, Config, load as load_config};
pub use delivery::{DeliverySink, MaildirSink, spawn_drain};
pub use server::{Server, Startup};
pub use session::{SessionConfig, UserSession};
pub use spool::{DiskSpool, SpoolWriter};

/// Run the `hash-password` utility: read a password from stdin and print
/// its argon2id hash.
///
/// # Errors
///
/// stdin can't be read, or the password is empty.
pub fn hash_password() -> anyhow::Result<()> {
    hashpw::run()
}
