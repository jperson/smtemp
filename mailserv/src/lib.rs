//! `mailserv`: a receive-only SMTP server for hosted domains (with optional
//! submission ports). The binary (`main.rs`) only parses arguments and sets
//! up logging; everything else is here:
//!
//! - `config`: command-line and config-file settings;
//! - `server`: startup, listeners, the accept loop, signals, and the
//!   per-connection driver;
//! - `session`: the SMTP policy for one connection;
//! - [`address`] and [`headers`]: envelope syntax and the raw header
//!   checks, public so they can be fuzzed (`fuzz/`). They hold no state and
//!   do no I/O;
//! - `tls`: certificates and handshakes;
//! - `auth`, `authority`, `spool`, `delivery`, `limit`, `quota`: AUTH,
//!   recipient policy, storage, delivery and rate limits.

pub mod address;
pub mod headers;

mod auth;
mod authority;
mod clock;
mod config;
mod delivery;
mod fsutil;
mod hashpw;
mod limit;
mod locks;
mod privdrop;
mod quota;
mod server;
mod session;
mod spool;
#[cfg(test)]
mod testutil;
mod tls;
mod verdict;

pub use config::{Args, Command};

/// Run the `hash-password` utility: read a password from stdin and print
/// its argon2id hash.
///
/// # Errors
///
/// stdin can't be read, or the password is empty.
pub fn hash_password() -> anyhow::Result<()> {
    hashpw::run()
}

/// Run the server: make new files private (umask), resolve the
/// configuration from `args` and the config file it names, and serve until
/// a shutdown signal. Logging must already be set up.
///
/// # Errors
///
/// An unreadable or invalid config file, an invalid configuration, or a
/// startup failure (TLS files, binding, privilege drop, storage).
pub async fn serve(args: Args) -> anyhow::Result<()> {
    // Anything created without an explicit mode is private to the service
    // user. The spool and maildirs also set 0600/0700 explicitly.
    privdrop::restrict_umask();
    let config = config::load(args).await?;
    server::run(config).await
}
