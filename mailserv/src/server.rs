//! The server: [`Startup`] (the privileged phase: TLS, DNS, the
//! listeners) and the privilege drop, then [`Server`], which runs. It
//! runs any [`smtp::SmtpSession`], made for each connection by the
//! closure given to [`Server::run`]; it doesn't build sessions, open
//! stores or load credentials itself, and knows nothing of the policy
//! (`mx`).
//!
//! - `accept`: the accept loop, with the connection limits of
//!   [`crate::admission`] and SIGHUP's reload hooks;
//! - `shutdown`: SIGTERM/SIGINT and the graceful shutdown;
//! - `connection`: [`handle_connection`], one session driven over its
//!   connection (TCP, implicit TLS, or STARTTLS).

use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::BufReader;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::admission::Admission;
use crate::config::ServerConfig;
use crate::privdrop;
use crate::tls::{build_tls_acceptor, load_resolver_ca, tls_handshake};
use smtp::ListenerMode;
use smtp::SmtpSession;

mod accept;
mod connection;
mod shutdown;

use accept::accept_loop;
pub(crate) use connection::handle_connection;
use shutdown::{ShutdownSignals, graceful_shutdown};

/// A server in its privileged startup phase: the configuration is
/// resolved, the TLS acceptor and the DNS client (with its resolver CA)
/// are loaded and every listener is bound, all with the starting
/// privileges. [`Startup::drop_privileges`] gives the [`Server`] that
/// runs.
///
/// Between the two, the caller does its own privileged work: reading
/// files only root may read (AUTH credentials) and creating the
/// directories its stores will write ([`Startup::create_owned_dirs`]).
/// The stores themselves are opened after the drop, so that they belong
/// to the service user.
pub struct Startup {
    /// The resolved configuration.
    config: ServerConfig,
    /// What was read and bound with the starting privileges.
    privileged: Privileged,
}

impl Startup {
    /// Make new files private (umask), then do the privileged startup
    /// work for `config`: TLS files, the resolver CA, the credentials
    /// file, the privilege plan, and binding every listener.
    ///
    /// # Errors
    ///
    /// Unreadable or invalid TLS or CA files; an unknown service user; a
    /// failed bind.
    pub async fn prepare(config: ServerConfig) -> Result<Self> {
        // Anything created without an explicit mode is private to the
        // service user. The spool and maildirs also set 0600/0700
        // explicitly.
        privdrop::restrict_umask();
        let privileged = prepare_privileged(&config).await?;
        info!(
            resolver = %config.resolver,
            resolver_ca = config.resolver_ca.as_deref().unwrap_or("(public roots only)"),
            connections = privileged.dns_client.connections(),
            max_in_flight = privileged.dns_client.max_in_flight(),
            spf_deadline_ms = u64::try_from(spf::EVALUATION_DEADLINE.as_millis()).unwrap_or(u64::MAX),
            "DNS-over-TLS client ready (pipelined connections, TTL cache)"
        );
        Ok(Startup { config, privileged })
    }

    /// The resolved configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Create each of `dirs` (and missing parents) owned by the service
    /// user the server will drop to, private (`0700`), so the unprivileged
    /// process can write the stores it opens there. Directories that
    /// already exist are left alone. Without a privilege drop (not
    /// running as root) nothing is done: the stores create their own
    /// directories as the current user.
    ///
    /// # Errors
    ///
    /// A directory can't be created or handed over.
    pub fn create_owned_dirs(&self, dirs: &[&std::path::Path]) -> Result<()> {
        let Some(id) = &self.privileged.drop_to else {
            return Ok(());
        };
        for dir in dirs {
            privdrop::create_owned_dir_all(dir, id.uid, id.gid).map_err(|e| {
                anyhow::anyhow!("cannot create {} for user {}: {e}", dir.display(), id.user)
            })?;
        }
        Ok(())
    }

    /// Drop to the service user (when running as root). Everything after
    /// this runs without root.
    ///
    /// # Errors
    ///
    /// The drop fails.
    pub fn drop_privileges(self) -> Result<Server> {
        let Startup { config, privileged } = self;
        let Privileged {
            acceptor,
            dns_client,
            drop_to,
            listeners,
        } = privileged;
        drop_privileges(drop_to.as_ref())?;
        Ok(Server {
            config,
            acceptor,
            dns_client,
            listeners,
            reload_hooks: Vec::new(),
        })
    }
}

/// A hook run on SIGHUP (see [`Server::on_reload`]).
type ReloadHook = Box<dyn Fn() + Send + Sync>;

/// A server past its privilege drop: bound, and ready to serve the
/// sessions it is given ([`Server::run`]). What startup loaded is
/// available to configure them with.
pub struct Server {
    /// The resolved configuration.
    config: ServerConfig,
    /// The TLS acceptor, when a certificate is configured.
    acceptor: Option<Arc<TlsAcceptor>>,
    /// The shared DNS client.
    dns_client: Arc<dns::DnsClient>,
    /// The bound listeners.
    listeners: Listeners,
    /// What SIGHUP runs, in the order given ([`Server::on_reload`]).
    reload_hooks: Vec<ReloadHook>,
}

impl Server {
    /// The resolved configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// The shared DNS client (DNS-over-TLS, pipelined, with a TTL cache).
    pub fn dns(&self) -> &Arc<dns::DnsClient> {
        &self.dns_client
    }

    /// Run `hook` on every SIGHUP (after the hooks given before it), for
    /// whatever the caller reloads: credentials, certificates, a store's
    /// configuration. The hook runs in the accept loop, so it must return
    /// at once: blocking work belongs in a task it spawns. Without any
    /// hook, SIGHUP is logged and otherwise ignored (it never terminates
    /// the server).
    #[must_use]
    pub fn on_reload(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.reload_hooks.push(Box::new(hook));
        self
    }

    /// Accept connections until SIGTERM/SIGINT, each served by the
    /// session `new_session` returns for it, then shut down gracefully.
    /// The server-wide and per-IP connection limits apply before
    /// `new_session` is called. It runs in the connection's own task, not
    /// in the accept loop. SIGHUP runs the reload hooks
    /// ([`Server::on_reload`]).
    ///
    /// # Errors
    ///
    /// A signal handler can't be installed. Once accepting,
    /// per-connection errors are logged, not returned.
    pub async fn run<F, S>(self, new_session: F) -> Result<()>
    where
        F: Fn(smtp::Connection) -> S + Send + Sync + 'static,
        S: SmtpSession + Send + 'static,
    {
        let admission = Admission::new(&self.config);
        log_listening(&self.config);

        // Graceful shutdown: SIGTERM or SIGINT stops the accept loop;
        // sessions are told through `shutdown_rx` (see `shutdown_signal`).
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let mut signals = ShutdownSignals::new()?;
        // SIGHUP runs the reload hooks. Installing the handler also stops
        // SIGHUP from terminating the process.
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

        let signal = accept_loop(
            &self,
            &admission,
            Arc::new(new_session),
            &shutdown_rx,
            &mut signals,
            &mut hup,
        )
        .await;
        let Server {
            config, listeners, ..
        } = self;
        graceful_shutdown(
            &config,
            &admission.global_capacity,
            listeners,
            shutdown_tx,
            signal,
            &mut signals,
        )
        .await;
        // Returning drops the runtime, which still waits for blocking
        // work already running (an fsync in a spool write or a delivery),
        // so files are never left half-written.
        Ok(())
    }
}

/// The listening sockets: the MX port, and the optional submission ports.
pub(crate) struct Listeners {
    /// The MX listener (`port`, normally 25).
    mx: TcpListener,
    /// `submission-port` (587, STARTTLS), if set.
    submission: Option<TcpListener>,
    /// `submissions-port` (465, implicit TLS), if set.
    submissions: Option<TcpListener>,
}

/// What startup reads and binds while it still has its starting
/// privileges, and the identity to drop to afterwards.
struct Privileged {
    /// The TLS acceptor, when a certificate is configured.
    acceptor: Option<Arc<TlsAcceptor>>,
    /// The shared DNS client (its resolver CA read here).
    dns_client: Arc<dns::DnsClient>,
    /// The service user, when running as root.
    drop_to: Option<privdrop::Identity>,
    /// The bound listeners (ports below 1024 need the privileges).
    listeners: Listeners,
}

/// Startup's privileged phase: TLS files, the resolver CA, the privilege
/// plan, and binding every listener. Nothing here runs after the
/// privilege drop.
///
/// # Errors
///
/// Unreadable or invalid TLS or CA files; an unknown service user; a
/// failed bind.
async fn prepare_privileged(config: &ServerConfig) -> Result<Privileged> {
    let acceptor = match (&config.tls_cert, &config.tls_key) {
        (Some(cert), Some(key)) => {
            let a = build_tls_acceptor(cert, key).await?;
            info!("STARTTLS available");
            Some(Arc::new(a))
        }
        (None, None) => {
            info!("STARTTLS disabled (no certificate configured)");
            None
        }
        _ => {
            anyhow::bail!("--tls-cert and --tls-key must be given together");
        }
    };

    // One shared DNS client for the whole process: pipelined DNS-over-TLS
    // connections and a TTL result cache serve SPF, DKIM, and DMARC
    // alike. Built before the listener binds, so a bad --resolver-ca file
    // stops startup instead of surfacing as DNS failures in sessions. The
    // CA is added to the public roots, so public resolvers keep working
    // with it set.
    let dns_client = dns::DnsClient::new(config.resolver).with_connections(config.dns_connections);
    let dns_client = Arc::new(match &config.resolver_ca {
        Some(path) => {
            let roots = load_resolver_ca(path).await?;
            info!(
                resolver_ca = %path,
                certificates = roots.len(),
                "resolver CA loaded (trusted in addition to the public roots)"
            );
            dns_client
                .with_extra_roots(&roots)
                .map_err(|e| anyhow::anyhow!("invalid resolver CA file {path}: {e:#}"))?
        }
        None => dns_client,
    });

    // Privileges. Decide before binding, so a misconfiguration (root
    // without --user, an unknown user) stops startup without touching the
    // port.
    let target = match &config.user {
        Some(user) => Some(privdrop::lookup(user, config.group.as_deref())?),
        None => None,
    };
    let drop_to = privdrop::plan(privdrop::effective_uid(), target)?;

    // Bind while still privileged: ports 25, 465 and 587 need root or
    // CAP_NET_BIND_SERVICE. The TLS key, resolver CA and config file were
    // read above, also with the starting privileges.
    let listener = bind(&config.host, config.port).await?;
    let submission = match config.submission_port {
        Some(port) => Some(bind(&config.host, port).await?),
        None => None,
    };
    let submissions = match config.submissions_port {
        Some(port) => Some(bind(&config.host, port).await?),
        None => None,
    };
    Ok(Privileged {
        acceptor,
        dns_client,
        drop_to,
        listeners: Listeners {
            mx: listener,
            submission,
            submissions,
        },
    })
}

/// Drop to the service user `drop_to` (when running as root). Everything
/// after this runs without root.
///
/// # Errors
///
/// The drop fails.
fn drop_privileges(drop_to: Option<&privdrop::Identity>) -> Result<()> {
    if let Some(id) = &drop_to {
        privdrop::drop_to(id)
            .map_err(|e| anyhow::anyhow!("could not drop root privileges: {e:#}"))?;
        info!(
            user = %id.user,
            uid = id.uid,
            gid = id.gid,
            "privileges dropped after binding the port"
        );
    }
    // Everything from here on (authority, spool, maildirs, every
    // connection) runs without root.
    Ok(())
}

/// Log the effective listener and limit settings.
fn log_listening(config: &ServerConfig) {
    info!(
        host = %config.host,
        port = config.port,
        submission_port = ?config.submission_port,
        submissions_port = ?config.submissions_port,
        domain = %config.domain,
        resolver = %config.resolver,
        max_connections = config.max_connections,
        max_conn_per_ip = config.max_conn_per_ip,
        max_conn_rate_per_ip = config.max_conn_rate_per_ip,
        "listening"
    );
}

/// Bind a TCP listener on `host`:`port`.
///
/// # Errors
///
/// The address can't be bound (in use, or a privileged port without the
/// privilege); the message names the address.
pub(crate) async fn bind(host: &str, port: u16) -> Result<TcpListener> {
    TcpListener::bind(format!("{host}:{port}"))
        .await
        .map_err(|e| anyhow::anyhow!("cannot listen on {host}:{port}: {e}"))
}
