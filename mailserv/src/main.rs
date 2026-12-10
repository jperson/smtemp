//! The `mailserv` binary: parse the command line, set up logging, and
//! compose the server: the stores, the session policy, and the listeners.
//!
//! This is the place to customize the server. Swap a store (say, a sink
//! that writes some domains elsewhere), wrap the built-in [`UserSession`],
//! or have the closure given to [`Server::run`] return any other
//! [`smtp::SmtpSession`].
//!
//! [`UserSession`]: mx::UserSession
//! [`Server::run`]: mailserv::Server::run

use anyhow::Result;
use clap::Parser as _;
use std::sync::Arc;
use tracing_bunyan_formatter::{BunyanFormattingLayer, JsonStorageLayer};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{EnvFilter, Registry};

/// Parse the command line and run: the `hash-password` utility, or the
/// server with JSON logging (`RUST_LOG` filters; `info` by default).
///
/// # Errors
///
/// Whatever [`mailserv::hash_password`] returns, or a configuration or
/// startup failure.
#[tokio::main]
async fn main() -> Result<()> {
    let args = mailserv::Args::parse();
    // Utilities run before logging is set up, so stdout carries only
    // their output.
    if let Some(mailserv::Command::HashPassword) = args.command {
        return mailserv::hash_password();
    }

    let app_name = concat!(env!("CARGO_PKG_NAME"), "-", env!("CARGO_PKG_VERSION")).to_string();
    let (non_blocking_writer, _guard) = tracing_appender::non_blocking(std::io::stdout());
    let bunyan_formatting_layer = BunyanFormattingLayer::new(app_name, non_blocking_writer);
    // RUST_LOG wins; INFO is the default (e.g. RUST_LOG=debug,
    // RUST_LOG=mailserv=trace).
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("INFO"));
    let subscriber = Registry::default()
        .with(filter)
        .with(JsonStorageLayer)
        .with(bunyan_formatting_layer);
    tracing::subscriber::set_global_default(subscriber)?;

    // Privileged: the server reads the TLS key and binds the ports; the
    // policy reads the credentials and creates its storage directories
    // for the service user.
    let config = mailserv::load_config(args).await?;
    let startup = mailserv::Startup::prepare(config.server.clone()).await?;
    let auth = mailserv::load_auth(&config)?;
    mailserv::prepare_storage(&startup, &config)?;
    let server = startup.drop_privileges()?;

    // Unprivileged from here: the stores belong to the service user.
    let reload_credentials = mailserv::credentials_reloader(&config, auth.clone());
    let spool = Arc::new(mx::DiskSpool::open(&config.mx.spool_dir, None)?);
    let maildir = Arc::new(mx::MaildirSink::open(&config.mx.maildir_dir)?);
    mx::sink::spawn_debris_sweep(Arc::clone(&maildir));
    // The drain starts with the stores, over this spool into this sink.
    let (authority, reload_authority) = mailserv::authority_from_config(&config)?;
    let stores = mailserv::Stores::start(authority, spool, maildir);
    let cfg = Arc::new(mailserv::mx_session_config(&config, &server, stores, auth));

    server
        .on_reload(reload_credentials)
        .on_reload(reload_authority)
        .run(move |connection| mx::UserSession::new(connection, Arc::clone(&cfg)))
        .await
}
