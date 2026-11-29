//! The `mailserv` binary: parse the command line, set up logging, and hand
//! over to the library ([`mailserv::serve`]).

use anyhow::Result;
use clap::Parser as _;
use tracing_bunyan_formatter::{BunyanFormattingLayer, JsonStorageLayer};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{EnvFilter, Registry};

/// Parse the command line and run: the `hash-password` utility, or the
/// server with JSON logging (`RUST_LOG` filters; `info` by default).
///
/// # Errors
///
/// Whatever [`mailserv::hash_password`] or [`mailserv::serve`] returns.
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

    mailserv::serve(args).await
}
