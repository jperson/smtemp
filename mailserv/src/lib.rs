//! `mailserv`: the server that hosts the [`mx`] components: a
//! receive-only SMTP server for hosted domains (with optional submission
//! ports). The binary (`main.rs`) composes it:
//!
//! - [`load_config`]: command-line and config-file settings;
//! - [`Startup`] and [`Server`]: the privileged startup, the privilege
//!   drop, then the listeners, the accept loop, signals, and the
//!   per-connection driver. [`Server::run`] takes a closure that returns
//!   the session for each connection: any [`smtp::SmtpSession`];
//! - [`load_auth`], [`prepare_storage`], [`Stores`],
//!   [`authority_from_config`], [`mx_session_config`] and
//!   [`credentials_reloader`]: the stock wiring of [`mx::UserSession`]
//!   from the configuration (the server itself knows nothing of `mx`);
//! - `tls` and `privdrop`: certificates and handshakes, and dropping
//!   root after binding.

mod admission;
mod compose;
pub mod config;
mod hashpw;
mod privdrop;
mod server;
mod tls;

pub use compose::{
    Stores, authority_from_config, credentials_reloader, load_auth, mx_session_config,
    prepare_storage,
};
pub use config::{Args, Command, Config, MxConfig, ServerConfig, Settings, load as load_config};
pub use server::{Server, Startup};

/// Run the `hash-password` utility: read a password from stdin and print
/// its argon2id hash.
///
/// # Errors
///
/// stdin can't be read, or the password is empty.
pub fn hash_password() -> anyhow::Result<()> {
    hashpw::run()
}
