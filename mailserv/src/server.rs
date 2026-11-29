//! The server: startup (TLS, DNS, AUTH, authority, spool and delivery),
//! the listeners and privilege drop, the accept loop and its connection
//! limits, signal handling (graceful shutdown, credentials reload), and
//! [`handle_connection`], which drives one session over its connection.

use anyhow::Result;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::BufReader;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

use crate::authority::RecipientResolver as _;
use crate::config::Config;
use crate::session::{END_OF_DATA_DNS_DEADLINE, ListenerMode, SessionConfig, UserSession};
use crate::tls::{build_tls_acceptor, load_resolver_ca, tls_handshake};
use crate::{auth, authority, delivery, fsutil, limit, privdrop, quota, spool};
use smtp::SmtpSession as _;

/// Drain passes (one a minute) between sweeps of the maildirs' crash
/// debris: hourly.
const SINK_SWEEP_EVERY_PASSES: u64 = 60;

/// How long past its `max-conn-duration-ms` deadline a connection task
/// may run before it is dropped. The session ends itself at the deadline
/// (at its next read); this only catches a task stuck in a write or a
/// handshake. It must exceed the longest end-of-data processing (the DNS
/// deadline plus storage), or the drop could fall between a spool commit
/// and its reply.
pub(crate) const CONNECTION_BACKSTOP_GRACE: Duration = Duration::from_secs(120);

/// Fast-path deliveries that may run at once, server-wide, after their
/// replies were sent. Beyond this the drain delivers.
pub(crate) const MAX_FAST_PATH_DELIVERIES: usize = 64;

/// How often the DNS client's metrics are logged.
pub(crate) const DNS_STATS_INTERVAL: Duration = Duration::from_secs(60);

/// Log the metrics of DNS client `dns` once per [`DNS_STATS_INTERVAL`]
/// while it is being used, together with the counters of `dns_limit`
/// (DESIGN §9: the signals for sizing `--dns-connections` and
/// `--max-dns-per-ip`). Counters are cumulative; the peaks cover the
/// interval just ended. Quiet intervals (no new queries) are skipped.
/// Runs forever; spawn it as a task.
pub(crate) async fn report_dns_stats(dns: Arc<dns::DnsClient>, dns_limit: Arc<limit::DnsLimiter>) {
    let mut ticker = tokio::time::interval(DNS_STATS_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // the first tick fires immediately
    let mut last_queries = 0;
    loop {
        ticker.tick().await;
        let s = dns.stats();
        let l = dns_limit.stats();
        dns.reset_peaks();
        if s.queries == last_queries {
            continue;
        }
        last_queries = s.queries;
        let misses = s.queries - s.cache_hits;
        info!(
            queries = s.queries,
            cache_hits = s.cache_hits,
            connects = s.connects,
            connect_failures = s.connect_failures,
            exchanges_ok = s.exchanges_ok,
            exchange_errors = s.exchange_errors,
            timeouts = s.timeouts,
            late_replies = s.late_replies,
            waits = s.waits,
            wait_mean_us = s.wait_total_us.checked_div(misses).unwrap_or(0),
            wait_max_us = s.wait_max_us,
            waiting = s.waiting,
            in_flight = s.in_flight,
            peak_in_flight = s.peak_in_flight,
            connections = dns.connections(),
            max_in_flight = dns.max_in_flight(),
            ip_limit_waits = l.waits,
            ip_limit_refusals = l.refusals,
            ip_limit_active_ips = l.active_ips,
            max_dns_per_ip = dns_limit.per_ip(),
            "dns stats"
        );
    }
}

/// Run the server with `config`: build the TLS acceptor and DNS client,
/// load the credentials, bind the listeners (dropping root privileges
/// right after), open the authority, spool and maildirs, start the drain
/// and DNS-stats tasks, then accept connections until SIGTERM/SIGINT and
/// shut down gracefully. SIGHUP reloads the credentials file.
///
/// # Errors
///
/// Any startup failure: an unreadable or invalid TLS certificate,
/// resolver CA, credentials or authority file; a failed bind or privilege
/// drop; or a spool or maildir that cannot be created. Once accepting,
/// per-connection errors are logged, not returned.
pub(crate) async fn run(config: Config) -> Result<()> {
    let Privileged {
        acceptor,
        dns_client,
        auth,
        local_domains,
        drop_to,
        listeners,
    } = prepare_privileged(&config).await?;
    drop_privileges(&config, drop_to.as_ref())?;

    let authority = open_authority(&config, &local_domains)?;
    let (disk_spool, spool, sink) = open_storage(&config)?;
    spawn_drain(disk_spool, Arc::clone(&sink));
    let svc = Services::build(&config, acceptor, dns_client, auth, authority, spool, sink);
    log_listening(&config);

    // Graceful shutdown: SIGTERM or SIGINT stops the accept loop;
    // sessions are told through `shutdown_rx` (see `shutdown_signal`).
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut signals = ShutdownSignals::new()?;
    // SIGHUP reloads the credentials file. Installing the handler also
    // stops SIGHUP from terminating the process.
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    let signal = accept_loop(
        &config,
        &svc,
        &listeners,
        &shutdown_rx,
        &mut signals,
        &mut hup,
    )
    .await;
    graceful_shutdown(&config, &svc, listeners, shutdown_tx, signal, &mut signals).await;
    // Returning drops the runtime, which still waits for blocking work
    // already running (an fsync in a spool write or a delivery), so files
    // are never left half-written.
    Ok(())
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
    /// AUTH credentials and grants (the file may be root-only).
    auth: Option<Arc<auth::AuthConfig>>,
    /// `domain` plus `local-domains`, lowercased.
    local_domains: HashSet<String>,
    /// The service user, when running as root.
    drop_to: Option<privdrop::Identity>,
    /// The bound listeners (ports below 1024 need the privileges).
    listeners: Listeners,
}

/// Startup's privileged phase: TLS files, the resolver CA, the
/// credentials file, the privilege plan, and binding every listener.
/// Nothing here runs after the privilege drop.
///
/// # Errors
///
/// Unreadable or invalid TLS, CA or credentials files; `--auth-senders`
/// without credentials; an unknown service user; a failed bind.
async fn prepare_privileged(config: &Config) -> Result<Privileged> {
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

    // AUTH credentials are read here, while still privileged, so the file
    // can be root-owned and private.
    let auth = match &config.auth_users_file {
        Some(path) => {
            let path = std::path::Path::new(path);
            let auth = auth::AuthConfig::load(path, config.auth_senders.as_deref())?;
            info!(
                file = %path.display(),
                "AUTH PLAIN/LOGIN available ({} user(s))",
                auth.user_count()
            );
            log_login_warnings(&auth);
            Some(Arc::new(auth))
        }
        _ => {
            if config
                .auth_senders
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            {
                anyhow::bail!("--auth-senders needs --auth-users-file");
            }
            None
        }
    };

    let mut local_domains: HashSet<String> = match &config.local_domains {
        Some(spec) if !spec.is_empty() => spec
            .split(',')
            .map(|d| d.trim().to_ascii_lowercase())
            .collect(),
        _ => HashSet::new(),
    };
    local_domains.insert(config.domain.to_ascii_lowercase());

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
    if auth.is_some() && submission.is_none() && submissions.is_none() {
        warn!(
            "auth-users-file is set but no submission port is: AUTH is only offered on \
             submission-port/submissions-port, so these logins can't be used"
        );
    }

    Ok(Privileged {
        acceptor,
        dns_client,
        auth,
        local_domains,
        drop_to,
        listeners: Listeners {
            mx: listener,
            submission,
            submissions,
        },
    })
}

/// Drop to the service user `drop_to` (when running as root), first
/// creating the spool and maildir directories owned by it. Everything
/// after this runs without root.
///
/// # Errors
///
/// A storage directory can't be created, or the drop fails.
fn drop_privileges(config: &Config, drop_to: Option<&privdrop::Identity>) -> Result<()> {
    if let Some(id) = &drop_to {
        // The service user must own the storage it writes: root creates
        // any missing spool/maildir directories owned by it, then drops.
        for dir in [&config.spool_dir, &config.maildir_dir] {
            fsutil::create_owned_dir_all(std::path::Path::new(dir), id.uid, id.gid)
                .map_err(|e| anyhow::anyhow!("cannot create {dir} for user {}: {e}", id.user))?;
        }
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

    // A SIGHUP reload re-reads the credentials file as the current user;
    // say now if that will fail, rather than at the first revocation.
    if let Some(path) = &config.auth_users_file
        && std::fs::File::open(path).is_err()
    {
        warn!(
            file = %path,
            "the credentials file isn't readable after dropping privileges, so SIGHUP \
             can't reload it (logins change only on restart); make it root:<service group> \
             mode 0640 to allow reloads"
        );
    }

    Ok(())
}

/// The recipient authority: the configured file, or the static
/// `local_domains` fallback (testing only).
///
/// # Errors
///
/// The authority file can't be read or is invalid.
fn open_authority(
    config: &Config,
    local_domains: &HashSet<String>,
) -> Result<Arc<dyn authority::RecipientResolver>> {
    // The recipient authority: a JSON file when configured — the
    // console's publishing format, hot-reloaded — otherwise the static
    // fallback for --local-domains (every local-part accepts).
    if config.authority.is_some() && config.local_domains.is_some() {
        warn!("--local-domains is ignored: the authority file owns the hosted-domain list");
    }
    let authority: Arc<dyn authority::RecipientResolver> = match &config.authority {
        Some(path) => {
            let a = authority::FileAuthority::open(path)?;
            info!(backend = a.name(), file = %path, "recipient authority ready");
            Arc::new(a)
        }
        None => {
            let a =
                authority::StaticAuthority::new(local_domains.iter().cloned().collect::<Vec<_>>());
            // Testing only: a privileged SMTP port without an authority
            // file is already a startup error (config::resolve_config).
            warn!(
                backend = a.name(),
                domains = local_domains.len(),
                "no authority file; static per-address fallback (any local-part accepts) \
                 — testing only, never for an internet-facing MX"
            );
            Arc::new(a)
        }
    };

    Ok(authority)
}

/// Open the spool (as the disk spool for the drain and as the sessions'
/// writer) and the maildir sink, and warn about storage paths that would
/// surprise an operator.
///
/// # Errors
///
/// The spool or maildir root can't be created.
#[allow(clippy::type_complexity)] // the three handles are returned together once
fn open_storage(
    config: &Config,
) -> Result<(
    Arc<spool::DiskSpool>,
    Arc<dyn spool::SpoolWriter>,
    Arc<dyn delivery::DeliverySink>,
)> {
    // Local disk spool, no payload encryption (`spool::PayloadEncryptor`
    // is the seam for user-held keys; none is configured).
    let disk_spool = Arc::new(spool::DiskSpool::open(&config.spool_dir, None)?);
    let spool: Arc<dyn spool::SpoolWriter> = disk_spool.clone();
    info!(backend = spool.name(), spool_dir = %config.spool_dir, "spool ready");

    let sink: Arc<dyn delivery::DeliverySink> =
        Arc::new(delivery::MaildirSink::open(&config.maildir_dir)?);
    info!(backend = sink.name(), maildir_dir = %config.maildir_dir, "delivery ready");

    // Storage paths: say where mail really goes, and flag setups that
    // would surprise an operator.
    for (what, dir) in [
        ("spool", &config.spool_dir),
        ("maildir", &config.maildir_dir),
    ] {
        let resolved = std::path::absolute(dir).unwrap_or_else(|_| dir.into());
        if std::path::Path::new(dir).is_relative() {
            warn!(
                what,
                configured = %dir,
                resolved = %resolved.display(),
                "storage path is relative to the working directory; configure an absolute path"
            );
        }
        if let Some(bits) = fsutil::shared_bits(&resolved) {
            warn!(
                what,
                path = %resolved.display(),
                open_bits = %format!("{bits:03o}"),
                "storage directory is accessible to other users; consider chmod 700"
            );
        }
    }

    Ok((disk_spool, spool, sink))
}

/// Start the queue drain over `disk_spool` into `sink`.
fn spawn_drain(disk_spool: Arc<spool::DiskSpool>, sink: Arc<dyn delivery::DeliverySink>) {
    // The drain is the retry engine: it delivers whatever the fast path
    // could not (crashes, sink failures), removes fully delivered
    // messages, retries failures with backoff, and dead-letters messages
    // still failing after the queue lifetime; each pass also sweeps old
    // uncommitted crash debris from the spool. The first pass runs
    // immediately at startup (recovering anything queued before a
    // restart); later passes run every 60 s. Delivery failures inside a
    // pass leave the message queued; a spool I/O error ends that pass,
    // is logged here, and the next pass retries.
    {
        let spool = disk_spool.clone();
        let sink = sink.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut passes: u64 = 0;
            loop {
                ticker.tick().await;
                // The maildirs' crash debris is swept at startup and then
                // hourly (it walks every mailbox), the spool's every pass.
                let sweep_sink = passes.is_multiple_of(SINK_SWEEP_EVERY_PASSES);
                passes += 1;
                let pass = tokio::task::spawn_blocking({
                    let spool = spool.clone();
                    let sink = sink.clone();
                    move || {
                        if sweep_sink {
                            delivery::sweep_sink_debris_now(&*sink);
                        }
                        delivery::drain_once(&*spool, &*sink)
                    }
                })
                .await;
                match pass {
                    // Logged whenever the queue is not empty, so a backlog
                    // (a delivery outage) is visible every pass and can be
                    // alerted on (`queued` > 0 for a sustained period).
                    Ok(Ok(stats))
                        if stats.delivered
                            + stats.retrying
                            + stats.dead_lettered
                            + stats.deferred
                            + stats.debris_removed
                            > 0 =>
                    {
                        info!(
                            delivered = stats.delivered,
                            retrying = stats.retrying,
                            deferred = stats.deferred,
                            dead_lettered = stats.dead_lettered,
                            debris_removed = stats.debris_removed,
                            queued = stats.retrying + stats.deferred,
                            "drain pass"
                        );
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => warn!(error = %e, "drain pass failed"),
                    Err(e) => warn!(error = %e, "drain task panicked"),
                }
            }
        });
    }
}

/// Everything the accept loop and the sessions share.
struct Services {
    /// The TLS acceptor, when a certificate is configured.
    acceptor: Option<Arc<TlsAcceptor>>,
    /// AUTH credentials and grants.
    auth: Option<Arc<auth::AuthConfig>>,
    /// The recipient authority.
    authority: Arc<dyn authority::RecipientResolver>,
    /// The shared DNS client.
    dns_client: Arc<dns::DnsClient>,
    /// The per-IP share of DNS work.
    dns_limit: Arc<limit::DnsLimiter>,
    /// The spool sessions write to.
    spool: Arc<dyn spool::SpoolWriter>,
    /// The delivery sink (fast path, quota usage).
    sink: Arc<dyn delivery::DeliverySink>,
    /// Per-IP connection budgets.
    limiter: Arc<limit::ConnectionLimiter>,
    /// The server-wide connection cap (one permit per session).
    global_capacity: Arc<tokio::sync::Semaphore>,
    /// The pool of refusal tasks.
    refuse_capacity: Arc<tokio::sync::Semaphore>,
    /// Fast-path deliveries in flight.
    fast_path: Arc<tokio::sync::Semaphore>,
    /// Refused-recipient limits.
    probing: Arc<limit::ProbeLimits>,
    /// Mailbox quota and free-disk floor.
    storage: Arc<quota::StorageLimits>,
}

impl Services {
    /// Build the shared limits around the opened stores, load the Public
    /// Suffix List, start the DNS metrics task, and log the DNS and
    /// storage setup.
    fn build(
        config: &Config,
        acceptor: Option<Arc<TlsAcceptor>>,
        dns_client: Arc<dns::DnsClient>,
        auth: Option<Arc<auth::AuthConfig>>,
        authority: Arc<dyn authority::RecipientResolver>,
        spool: Arc<dyn spool::SpoolWriter>,
        sink: Arc<dyn delivery::DeliverySink>,
    ) -> Self {
        info!(
            resolver = %config.resolver,
            resolver_ca = config.resolver_ca.as_deref().unwrap_or("(public roots only)"),
            connections = dns_client.connections(),
            max_in_flight = dns_client.max_in_flight(),
            spf_deadline_ms = u64::try_from(spf::EVALUATION_DEADLINE.as_millis()).unwrap_or(u64::MAX),
            max_dns_per_ip = config.max_dns_per_ip,
            "DNS-over-TLS client ready (pipelined connections, TTL cache)"
        );
        // Per-source-IP share of DNS work (DESIGN §9): one client must
        // not fill the shared resolver capacity with its own slow lookups.
        let dns_limit = Arc::new(limit::DnsLimiter::new(
            config.max_dns_per_ip,
            limit::DNS_LIMIT_WAIT,
        ));
        tokio::spawn(report_dns_stats(dns_client.clone(), dns_limit.clone()));

        // Connection caps: a server-wide semaphore plus per-IP
        // concurrency and connection-rate budgets, enforced in the accept
        // loop before any session work.
        let limiter = Arc::new(limit::ConnectionLimiter::new(
            config.max_conn_per_ip,
            config.max_conn_rate_per_ip,
            Duration::from_secs(60),
        ));
        let global_capacity =
            Arc::new(tokio::sync::Semaphore::new(config.max_connections as usize));
        // Refusals must never run inline in the accept loop: each can take
        // up to ~2.5 s (the courtesy write + drain), so an attacker holding
        // the connection budgets could stall every subsequent accept and
        // starve legitimate senders almost for free. Refusals run in spawned
        // tasks, capped by this small permit pool; when it is exhausted the
        // socket is simply closed.
        let refuse_capacity = Arc::new(tokio::sync::Semaphore::new(32));
        let fast_path = Arc::new(tokio::sync::Semaphore::new(MAX_FAST_PATH_DELIVERIES));
        // The Public Suffix List (relaxed DMARC alignment, display-name
        // checks): parsed now, not during the first message.
        let rules = dmarc::psl::load();
        info!(
            rules,
            version = dmarc::psl::version().unwrap_or("unknown"),
            "public suffix list loaded"
        );
        let probing = Arc::new(limit::ProbeLimits::new(
            config.max_refused_rcpt_per_session,
            config.max_refused_rcpt_per_ip,
        ));
        let storage = Arc::new(quota::StorageLimits {
            mailbox_quota: config.mailbox_quota_bytes,
            min_free_disk: config.min_free_disk_bytes,
            watched: vec![
                std::path::PathBuf::from(&config.spool_dir),
                std::path::PathBuf::from(&config.maildir_dir),
            ],
        });
        if let Some((dir, free)) = storage.low_disk() {
            warn!(
                dir = %dir.display(),
                free_bytes = free,
                min_free_disk_bytes = config.min_free_disk_bytes,
                "starting below the free-disk floor: new mail is deferred until space is freed"
            );
        }

        Services {
            acceptor,
            auth,
            authority,
            dns_client,
            dns_limit,
            spool,
            sink,
            limiter,
            global_capacity,
            refuse_capacity,
            fast_path,
            probing,
            storage,
        }
    }

    /// The configuration for one session that must end by `deadline` and
    /// hears about shutdown through `shutdown`.
    fn session_config(
        &self,
        config: &Config,
        shutdown: tokio::sync::watch::Receiver<bool>,
        deadline: Instant,
    ) -> SessionConfig {
        SessionConfig {
            domain: config.domain.clone(),
            max_data: config.max_data_bytes,
            auth: self.auth.clone(),
            authority: Arc::clone(&self.authority),
            dns: Arc::clone(&self.dns_client),
            dns_limit: Arc::clone(&self.dns_limit),
            eod_dns_deadline: END_OF_DATA_DNS_DEADLINE,
            shutdown,
            spool: Arc::clone(&self.spool),
            sink: Arc::clone(&self.sink),
            deadline: Some(deadline),
            fast_path: Arc::clone(&self.fast_path),
            storage: Arc::clone(&self.storage),
            probing: Arc::clone(&self.probing),
        }
    }
}

/// Log the effective listener and limit settings.
fn log_listening(config: &Config) {
    info!(
        host = %config.host,
        port = config.port,
        submission_port = ?config.submission_port,
        submissions_port = ?config.submissions_port,
        domain = %config.domain,
        resolver = %config.resolver,
        spool_dir = %config.spool_dir,
        max_connections = config.max_connections,
        max_conn_per_ip = config.max_conn_per_ip,
        mailbox_quota_bytes = ?config.mailbox_quota_bytes,
        min_free_disk_bytes = ?config.min_free_disk_bytes,
        max_refused_rcpt_per_session = config.max_refused_rcpt_per_session,
        max_refused_rcpt_per_ip = config.max_refused_rcpt_per_ip,
        max_conn_rate_per_ip = config.max_conn_rate_per_ip,
        "listening"
    );
}

/// Accept connections on every listener until a shutdown signal, applying
/// the connection limits and spawning one task per session. SIGHUP
/// reloads the credentials.
///
/// Returns the name of the signal that stopped it.
async fn accept_loop(
    config: &Config,
    svc: &Services,
    listeners: &Listeners,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    signals: &mut ShutdownSignals,
    hup: &mut tokio::signal::unix::Signal,
) -> &'static str {
    loop {
        // A transient accept error (e.g. EMFILE under load) must not
        // terminate the server; back off briefly and keep going.
        // All listeners share one loop, so they share the connection
        // limits below and stop together on shutdown.
        let (accepted, mode) = tokio::select! {
            biased;
            signal = signals.recv() => break signal,
            Some(()) = hup.recv() => {
                reload_credentials(svc.auth.clone());
                continue;
            }
            accepted = listeners.mx.accept() => (accepted, ListenerMode::Mx),
            accepted = accept_on(listeners.submission.as_ref()) => (accepted, ListenerMode::Submission),
            accepted = accept_on(listeners.submissions.as_ref()) => (accepted, ListenerMode::Submissions),
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                error!(error = %e, "accept failed; backing off");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer = canonical_peer(peer);

        let ip = peer.ip();

        // Server-wide concurrency cap: over-capacity connections get a
        // 421 and are closed without entering a session.
        let permit = match Arc::clone(&svc.global_capacity).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                warn!(peer = %peer, "connection refused: server at capacity");
                spawn_refusal(
                    stream,
                    b"421 4.7.0 Service not available, try again later\r\n",
                    &svc.refuse_capacity,
                );
                continue;
            }
        };

        // Per-IP concurrency and connection-rate budgets. The slot gives
        // the IP's count back when it is dropped, however the connection
        // task ends (a panic included).
        let slot = match svc.limiter.admit(ip) {
            Ok(slot) => slot,
            Err(reason) => {
                warn!(peer = %peer, "connection refused: per-IP limit reached");
                spawn_refusal(stream, reason.reply(), &svc.refuse_capacity);
                drop(permit);
                continue;
            }
        };

        let acceptor = svc.acceptor.clone();
        let max_read_ms = config.max_read_duration_ms;
        let deadline = Instant::now() + Duration::from_millis(config.max_conn_duration_ms);
        let session_cfg = svc.session_config(config, shutdown_rx.clone(), deadline);

        tokio::spawn(async move {
            // The session enforces `deadline` itself, between reads, so a
            // message is never cut off between its spool commit and its
            // reply. This outer limit only stops a task that is stuck
            // (a TLS handshake or a reply write that never completes).
            let result = timeout_at(
                deadline + CONNECTION_BACKSTOP_GRACE,
                handle_connection(stream, acceptor, max_read_ms, session_cfg, mode),
            )
            .await;

            // The spawned task's outcome must not be silently discarded.
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => error!(peer = %peer, error = %e, "connection handler failed"),
                Err(_) => warn!(peer = %peer, "connection stuck past its duration limit; dropped"),
            }

            // Free the connection's capacity (both guards would on a
            // panic too).
            drop(permit);
            drop(slot);
        });
    }
}

/// Stop accepting (close `listeners`), tell every session through
/// `shutdown_tx`, and wait up to the grace period for them to finish (a
/// second signal skips the wait).
async fn graceful_shutdown(
    config: &Config,
    svc: &Services,
    listeners: Listeners,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    signal: &'static str,
    signals: &mut ShutdownSignals,
) {
    let global_capacity = &svc.global_capacity;
    // Graceful shutdown. Stop accepting: closing the listener makes
    // the kernel refuse new connections, and other MXs or a later retry
    // take the mail. Then tell every session: idle ones get 421 now, and
    // sessions mid-message finish it, get their reply, then the 421.
    drop(listeners);
    let _ = shutdown_tx.send(true);
    let max = config.max_connections;
    let active = |capacity: &tokio::sync::Semaphore| max as usize - capacity.available_permits();
    info!(
        signal,
        active_sessions = active(global_capacity),
        grace_ms = config.shutdown_grace_ms,
        "shutdown: stopped accepting; waiting for sessions to finish"
    );
    // Every session holds one permit of the global capacity, so having
    // them all back means every session has ended. A second signal skips
    // the wait.
    let grace = Duration::from_millis(config.shutdown_grace_ms);
    tokio::select! {
        finished = tokio::time::timeout(grace, global_capacity.acquire_many(max)) => match finished {
            Ok(_) => info!("shutdown complete: all sessions finished"),
            Err(_) => warn!(
                remaining_sessions = active(global_capacity),
                "shutdown grace period over; closing the remaining sessions"
            ),
        },
        second = signals.recv() => warn!(
            signal = second,
            remaining_sessions = active(global_capacity),
            "second signal during shutdown; exiting now"
        ),
    }
}

/// SIGTERM and SIGINT: the requests for a graceful shutdown. Registered
/// once, so a signal that arrives while the server is busy is not lost.
pub(crate) struct ShutdownSignals {
    /// The SIGTERM stream.
    term: tokio::signal::unix::Signal,
    /// The SIGINT stream.
    int: tokio::signal::unix::Signal,
}

impl ShutdownSignals {
    /// Install the handlers.
    ///
    /// # Errors
    ///
    /// The OS refuses to install a signal handler.
    fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(ShutdownSignals {
            term: signal(SignalKind::terminate())?,
            int: signal(SignalKind::interrupt())?,
        })
    }

    /// Wait for the next SIGTERM or SIGINT.
    ///
    /// Returns the signal's name (`"SIGTERM"` or `"SIGINT"`).
    async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.term.recv() => "SIGTERM",
            _ = self.int.recv() => "SIGINT",
        }
    }
}

/// Warn about logins in `auth` that are configured but weak or unusable:
/// no sender grants (they can authenticate but not send), or a hash below
/// OWASP's minimum cost.
pub(crate) fn log_login_warnings(auth: &auth::AuthConfig) {
    let unable = auth.users_without_grants();
    if !unable.is_empty() {
        warn!(
            users = ?unable,
            "AUTH users without --auth-senders grants can authenticate but not send"
        );
    }
    let weak = auth.weak_hash_users();
    if !weak.is_empty() {
        warn!(
            users = ?weak,
            "AUTH password hashes below OWASP's minimum argon2id cost; \
             re-hash with `mailserv hash-password`"
        );
    }
}

/// Handle a SIGHUP: reload the credentials in `auth` on the blocking
/// pool, in a spawned task so the accept loop never waits, and log the
/// outcome. A failed reload keeps the current logins. Without AUTH
/// configured there is nothing to reload.
pub(crate) fn reload_credentials(auth: Option<Arc<auth::AuthConfig>>) {
    let Some(auth) = auth else {
        info!("SIGHUP: no auth-users-file configured; nothing to reload");
        return;
    };
    tokio::spawn(async move {
        let reloaded = tokio::task::spawn_blocking({
            let auth = Arc::clone(&auth);
            move || auth.reload()
        })
        .await;
        match reloaded {
            Ok(Ok(summary)) => {
                info!(
                    users = summary.users,
                    added = ?summary.added,
                    removed = ?summary.removed,
                    "credentials reloaded"
                );
                if !summary.orphaned_grants.is_empty() {
                    warn!(
                        users = ?summary.orphaned_grants,
                        "--auth-senders grants for logins no longer in the credentials file \
                         are inert; remove them before the next restart (they are a startup error)"
                    );
                }
                log_login_warnings(&auth);
            }
            Ok(Err(e)) => {
                error!(error = %format!("{e:#}"), "credentials reload failed; keeping the current logins");
            }
            Err(e) => error!(error = %e, "credentials reload panicked; keeping the current logins"),
        }
    });
}

/// Hand the refused connection `stream` to a spawned task that sends
/// `reply` and closes it (see [`refuse`]). Returns immediately, so a
/// burst of refusals never stalls the accept loop. Bounded by the
/// `capacity` permit pool; when it is saturated the socket is closed
/// without the courtesy reply.
pub(crate) fn spawn_refusal(
    stream: TcpStream,
    reply: &[u8],
    capacity: &Arc<tokio::sync::Semaphore>,
) {
    match Arc::clone(capacity).try_acquire_owned() {
        Ok(permit) => {
            let reply = reply.to_vec();
            tokio::spawn(async move {
                refuse(stream, &reply).await;
                drop(permit);
            });
        }
        // Refusal capacity is saturated (an active flood): the fastest
        // possible close is the only remaining courtesy.
        Err(_) => drop(stream),
    }
}

/// Size of the throwaway buffer [`refuse`] drains a refused peer into.
const REFUSE_DRAIN_BUF: usize = 8 * 1024;

/// Answer the refused connection `stream` with the SMTP error `reply`
/// and close it. The whole exchange is capped at 2 s: the write is capped so a client that never reads cannot stall; afterwards
/// the socket is drained briefly so the client can read the reply before
/// close — dropping a socket with unread inbound data makes Linux send
/// RST, which discards the client's pending receive buffer (it would
/// never see the 421). Failures are ignored — the connection is being
/// dropped anyway. Runs only in spawned tasks (see [`spawn_refusal`]).
/// The drain discards into a fixed [`REFUSE_DRAIN_BUF`] buffer, so a
/// refusal's memory is O(1) however much the peer sends.
pub(crate) async fn refuse(stream: TcpStream, reply: &[u8]) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = stream;
        if tokio::io::AsyncWriteExt::write_all(&mut stream, reply)
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        // Read until EOF (or the cap) so no inbound data triggers RST.
        // The bytes are discarded into one fixed buffer: this path runs
        // when the server is at capacity, so buffering what a flooding
        // peer sends would turn a refusal into an unbounded allocation.
        let mut sink = [0u8; REFUSE_DRAIN_BUF];
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            use tokio::io::AsyncReadExt as _;
            while let Ok(n) = stream.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await;
    })
    .await;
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

/// Accept the next connection on `listener`, or wait forever when there
/// is none (a disabled listener in the accept loop's `select!`).
///
/// # Errors
///
/// As [`TcpListener::accept`].
pub(crate) async fn accept_on(
    listener: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

/// Returns `peer` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`,
/// what a dual-stack `[::]` listener reports for IPv4 clients) turned back
/// into plain IPv4; other addresses are unchanged. Without this, SPF `ip4:`/`a`/`mx`
/// never match IPv4 senders, and an IPv4 client's per-IP limits, logs and
/// `Received:` show the mapped form.
pub(crate) fn canonical_peer(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

/// Serve the connection `stream`, which arrived on a `mode` listener,
/// with the TLS configuration `acceptor`. Each read may take at most
/// `max_read_ms`; `cfg` configures the session. The session record is
/// logged when the connection ends.
///
/// On an implicit-TLS listener ([`ListenerMode::Submissions`]) the TLS
/// handshake comes first and the whole session runs over TLS. Otherwise
/// the protocol loop runs over the plaintext stream, pauses for the TLS
/// handshake when the policy accepts STARTTLS, and resumes over TLS.
/// A failed or timed-out handshake ends the connection quietly (`Ok`).
///
/// # Errors
///
/// The peer address is unavailable, an implicit-TLS listener has no
/// acceptor, the protocol loop fails (I/O error), or the session record
/// cannot be serialized.
pub(crate) async fn handle_connection(
    stream: TcpStream,
    acceptor: Option<Arc<TlsAcceptor>>,
    max_read_ms: u64,
    cfg: SessionConfig,
    mode: ListenerMode,
) -> Result<()> {
    let peer = canonical_peer(stream.peer_addr()?);
    let implicit_tls = mode == ListenerMode::Submissions;
    let mut session = UserSession::new(peer, acceptor.is_some() && !implicit_tls, &cfg);
    session.mode = mode;
    let mut session_state = smtp::SessionState::default();

    if implicit_tls {
        let Some(acceptor) = acceptor else {
            anyhow::bail!("implicit-TLS listener without a TLS acceptor");
        };
        let Some(tls) = tls_handshake(&acceptor, stream, peer).await else {
            return Ok(());
        };
        // TLS from the first byte: the banner goes out over TLS.
        session.tls_established().await;
        let mut tls_stream = BufReader::new(tls);
        session
            .run(
                &mut tls_stream,
                &peer,
                &cfg.domain,
                &max_read_ms,
                &mut session_state,
            )
            .await?;
    } else {
        let mut stream = BufReader::new(stream);
        let end = session
            .run(
                &mut stream,
                &peer,
                &cfg.domain,
                &max_read_ms,
                &mut session_state,
            )
            .await?;

        if end == smtp::EndReason::TlsHandshake {
            let Some(acceptor) = acceptor else {
                // Unreachable: the policy only upgrades when an acceptor
                // was provided.
                anyhow::bail!("STARTTLS accepted without a TLS acceptor");
            };
            // Any pipelined plaintext after the STARTTLS command is
            // discarded with the read buffer (RFC 3207 Section 4.1).
            let Some(tls) = tls_handshake(&acceptor, stream.into_inner(), peer).await else {
                return Ok(());
            };

            // RFC 3207 Section 4.2: the protocol restarts after the
            // handshake — the client re-issues EHLO, no new banner.
            session.tls_established().await;
            session_state.state = smtp::SmtpState::Idle;
            session_state.greeted = true;

            let mut tls_stream = BufReader::new(tls);
            session
                .run(
                    &mut tls_stream,
                    &peer,
                    &cfg.domain,
                    &max_read_ms,
                    &mut session_state,
                )
                .await?;
        }
    }

    info!(
        tls = session.tls_active,
        messages = session.message_count,
        "{}",
        serde_json::to_string(&session)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Server tests: whole connections over TCP (and TLS) against
    //! [`super::handle_connection`].

    use super::*;
    use crate::session::*;
    use crate::testutil::*;
    use crate::tls::tls_acceptor_from_pem;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncWriteExt as _, BufReader};
    use tokio::net::TcpStream as TestTcpStream;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::{TlsConnector as TestTlsConnector, rustls::RootCertStore};

    /// Spawn handle_connection on an ephemeral port, handling exactly
    /// one connection with the given TLS `acceptor`, `auth`, `spool` and
    /// `sink` (`None`: an in-memory spool, a sink that holds all mail). When `authority` is None, the static fallback is built
    /// from `local_domains` (default `example.org`).
    ///
    /// Returns the address to connect to.
    async fn spawn_server(
        acceptor: Option<Arc<TlsAcceptor>>,
        auth: Option<Arc<auth::AuthConfig>>,
        local_domains: Option<Vec<String>>,
        spool: Option<Arc<dyn spool::SpoolWriter>>,
        sink: Option<Arc<dyn delivery::DeliverySink>>,
        authority: Option<Arc<dyn authority::RecipientResolver>>,
    ) -> std::net::SocketAddr {
        spawn_server_in(
            ListenerMode::Mx,
            acceptor,
            auth,
            local_domains,
            spool,
            sink,
            authority,
        )
        .await
    }

    /// As [`spawn_server`], for a `mode` listener.
    async fn spawn_server_in(
        mode: ListenerMode,
        acceptor: Option<Arc<TlsAcceptor>>,
        auth: Option<Arc<auth::AuthConfig>>,
        local_domains: Option<Vec<String>>,
        spool: Option<Arc<dyn spool::SpoolWriter>>,
        sink: Option<Arc<dyn delivery::DeliverySink>>,
        authority: Option<Arc<dyn authority::RecipientResolver>>,
    ) -> std::net::SocketAddr {
        let authority: Arc<dyn authority::RecipientResolver> = match authority {
            Some(a) => a,
            None => Arc::new(authority::StaticAuthority::new(
                local_domains
                    .unwrap_or_else(|| vec!["example.org".to_string()])
                    .into_iter()
                    .map(|d| d.to_ascii_lowercase())
                    .collect::<Vec<_>>(),
            )),
        };
        let cfg = SessionConfig {
            domain: "mail.example.org".to_string(),
            auth,
            authority,
            spool: spool.unwrap_or_else(|| Arc::new(MemorySpool::default())),
            sink: sink.unwrap_or_else(|| Arc::new(HoldingSink)),
            // The whole DNS path runs against a local DoT mock that says
            // NXDOMAIN, as the real DNS does for the test domains: SPF is
            // None, no DMARC policy.
            ..test_session(spawn_nxdomain_resolver().await)
        };
        spawn_server_with(mode, acceptor, cfg).await
    }

    /// Serve one connection on an ephemeral port as a `mode` listener with
    /// TLS configuration `acceptor` and session configuration `cfg`.
    ///
    /// Returns the address to connect to.
    async fn spawn_server_with(
        mode: ListenerMode,
        acceptor: Option<Arc<TlsAcceptor>>,
        cfg: SessionConfig,
    ) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((stream, _peer)) = listener.accept().await {
                let _ = handle_connection(stream, acceptor, 5000, cfg, mode).await;
            }
        });
        addr
    }

    /// Wait up to 5 s for `dir` to hold at least `count` files (work that
    /// finishes after the SMTP reply, like the delivery fast path).
    ///
    /// Returns the sorted file names found (fewer than `count` on timeout,
    /// for the caller's assertion to report).
    async fn wait_for_files(dir: &std::path::Path, count: usize) -> Vec<String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            names.sort();
            if names.len() >= count || Instant::now() >= deadline {
                return names;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn starttls_full_upgrade() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let acceptor = Arc::new(
            tls_acceptor_from_pem(
                cert.cert.pem().as_bytes(),
                cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap(),
        );
        let addr = spawn_server(Some(acceptor), None, None, None, None, None).await;

        // --- Plaintext phase.
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);

        let greet = read_reply(&mut client).await;
        assert_eq!(greet[0], "220 mail.example.org SMTP service ready\r\n");

        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        let caps = read_reply(&mut client).await;
        // STARTTLS must be advertised on the plaintext connection.
        assert!(
            caps.iter().any(|l| l.starts_with("250-STARTTLS")),
            "caps: {caps:?}"
        );
        assert!(caps.iter().any(|l| l.starts_with("250-SIZE ")));
        assert_eq!(caps.last().unwrap(), "250 HELP\r\n");

        client.write_all(b"STARTTLS\r\n").await.unwrap();
        let ready = read_reply(&mut client).await;
        assert_eq!(ready[0], "220 2.0.0 Ready to start TLS\r\n");

        // --- The handshake, exactly as a driver client would.
        let tcp = client.into_inner();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TestTlsConnector::from(Arc::new(config));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();

        // --- Secure phase: protocol restarted, no new banner, no
        // STARTTLS advertisement, and repeated STARTTLS refused.
        let mut client = BufReader::new(tls);

        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        let caps = read_reply(&mut client).await;
        assert!(caps.iter().any(|l| l.starts_with("250-SIZE ")));
        assert!(
            !caps.iter().any(|l| l.contains("STARTTLS")),
            "STARTTLS must not be advertised on an established TLS connection"
        );

        client.write_all(b"STARTTLS\r\n").await.unwrap();
        let refused = read_reply(&mut client).await;
        assert_eq!(refused[0], "503 5.5.1 TLS already active\r\n");

        // A message is submitted over the TLS connection end-to-end.
        client
            .write_all(b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client
            .write_all(b"RCPT TO:<rcpt@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"DATA\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "354 End data with <CR>.<CR><LF>\r\n"
        );
        client
            .write_all(b"Subject: over TLS\r\nFrom: sender@spfless-domain-xyz.test\r\n\r\nsecure body.\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();
        assert_eq!(read_reply(&mut client).await[0], "221 Bye\r\n");
    }

    /// Without a configured certificate, STARTTLS is refused and the
    /// session continues in the clear.
    #[tokio::test]
    async fn starttls_unavailable_is_refused() {
        let addr = spawn_server(None, None, None, None, None, None).await;
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;

        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        let caps = read_reply(&mut client).await;
        assert!(!caps.iter().any(|l| l.contains("STARTTLS")));

        client.write_all(b"STARTTLS\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "454 4.7.0 TLS not available due to local problem\r\n"
        );
        // The session is still usable.
        client.write_all(b"NOOP\r\n").await.unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// The implicit-TLS submission listener (465) handshakes before the
    /// banner, offers AUTH on the first EHLO, and never offers STARTTLS.
    #[tokio::test]
    async fn implicit_tls_submission() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let acceptor = Arc::new(
            tls_acceptor_from_pem(
                cert.cert.pem().as_bytes(),
                cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap(),
        );
        let auth = auth::AuthConfig::from_credentials(
            &auth::test_credentials(&[("alice", "secret")]),
            None,
        )
        .unwrap();
        let addr = spawn_server_in(
            ListenerMode::Submissions,
            Some(acceptor),
            Some(Arc::new(auth)),
            None,
            None,
            None,
            None,
        )
        .await;

        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tls = TestTlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("localhost").unwrap(),
                TestTcpStream::connect(addr).await.unwrap(),
            )
            .await
            .unwrap();
        let mut client = BufReader::new(tls);
        assert!(read_reply(&mut client).await[0].starts_with("220 "));
        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        let caps = read_reply(&mut client).await;
        assert!(
            caps.iter().any(|l| l == "250-AUTH PLAIN LOGIN\r\n"),
            "{caps:?}"
        );
        assert!(!caps.iter().any(|l| l.contains("STARTTLS")), "{caps:?}");

        use base64::Engine as _;
        let plain = base64::engine::general_purpose::STANDARD.encode("\0alice\0secret");
        client
            .write_all(format!("AUTH PLAIN {plain}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "235 2.7.0 Authentication successful\r\n"
        );
    }

    /// AUTH on the STARTTLS submission listener: advertisement gating,
    /// AUTH required before MAIL, both mechanisms, bad
    /// credentials, SPF exemption for authenticated senders, and relay
    /// denial for non-local recipients.
    #[tokio::test]
    async fn auth_and_relay_policy() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let acceptor = Arc::new(
            tls_acceptor_from_pem(
                cert.cert.pem().as_bytes(),
                cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap(),
        );
        let auth = auth::AuthConfig::from_credentials(
            &auth::test_credentials(&[("alice", "secret")]),
            Some("alice=alice@spfless-domain-xyz.test"),
        )
        .unwrap();
        let addr = spawn_server_in(
            ListenerMode::Submission,
            Some(acceptor),
            Some(Arc::new(auth)),
            None,
            None,
            None,
            None,
        )
        .await;

        // --- Plaintext: AUTH is neither advertised nor accepted.
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        let caps = read_reply(&mut client).await;
        assert!(
            !caps.iter().any(|l| l.contains("AUTH")),
            "no AUTH on plaintext: {caps:?}"
        );

        client.write_all(b"AUTH PLAIN\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "538 5.7.11 Encryption required for requested authentication mechanism\r\n"
        );

        // --- Upgrade to TLS.
        client.write_all(b"STARTTLS\r\n").await.unwrap();
        read_reply(&mut client).await;
        let tcp = client.into_inner();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TestTlsConnector::from(Arc::new(config));
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut client = BufReader::new(tls);

        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        let caps = read_reply(&mut client).await;
        assert!(
            caps.iter().any(|l| l == "250-AUTH PLAIN LOGIN\r\n"),
            "caps: {caps:?}"
        );

        // Submission needs AUTH before a transaction.
        client
            .write_all(b"MAIL FROM:<alice@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "530 5.7.0 Authentication required\r\n"
        );

        // Bad credentials (LOGIN dance).
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);

        client.write_all(b"AUTH LOGIN\r\n").await.unwrap();
        assert_eq!(read_reply(&mut client).await[0], "334 VXNlcm5hbWU6\r\n");
        client
            .write_all(format!("{}\r\n", b64("alice")).as_bytes())
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "334 UGFzc3dvcmQ6\r\n");
        client
            .write_all(format!("{}\r\n", b64("wrong")).as_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "535 5.7.8 Authentication credentials invalid\r\n"
        );

        // Good credentials (PLAIN with initial response).
        let plain = b64("\0alice\0secret");
        client
            .write_all(format!("AUTH PLAIN {plain}\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "235 2.7.0 Authentication successful\r\n"
        );
        // Already authenticated.
        client.write_all(b"AUTH PLAIN x\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "503 5.5.1 Already authenticated\r\n"
        );

        // From validation: an authenticated user may only use the
        // addresses granted to their login. A spoofed envelope sender and
        // the null sender are refused, and nothing is recorded.
        for spoof in [
            &b"MAIL FROM:<ceo@victim.example>\r\n"[..],
            b"MAIL FROM:<bob@spfless-domain-xyz.test>\r\n",
            b"MAIL FROM:<>\r\n",
        ] {
            client.write_all(spoof).await.unwrap();
            assert_eq!(
                read_reply(&mut client).await[0],
                "553 5.7.1 Sender address not owned by authenticated user\r\n"
            );
        }

        // A granted envelope sender with a spoofed From header: refused at
        // end-of-data, and the next transaction starts clean.
        client
            .write_all(b"MAIL FROM:<alice@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client
            .write_all(b"RCPT TO:<user@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"From: CEO <ceo@victim.example>\r\n\r\nwire the money\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.7.1 From address not owned by authenticated user\r\n"
        );

        // Authenticated sender: SPF is skipped (the MUA's home IP is not
        // authorized by the sender domain's SPF record).
        client
            .write_all(b"MAIL FROM:<Alice@SPFLESS-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");

        // Relay is closed even for authenticated users: non-local
        // recipients are refused.
        client
            .write_all(b"RCPT TO:<victim@foreign.example>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.7.1 Relay access denied\r\n"
        );
        client
            .write_all(b"RCPT TO:<user@Example.ORG>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");

        client.write_all(b"DATA\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "354 End data with <CR>.<CR><LF>\r\n"
        );
        client
            .write_all(b"From: alice@spfless-domain-xyz.test\r\n\r\nbody\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();
        assert_eq!(read_reply(&mut client).await[0], "221 Bye\r\n");
    }

    /// Recipient policy without authentication: local domains accepted,
    /// relay denied, malformed paths refused.
    #[tokio::test]
    async fn recipient_policy_unauthenticated() {
        let addr = spawn_server(
            None,
            None,
            Some(vec!["example.org".to_string(), "example.net".to_string()]),
            None,
            None,
            None,
        )
        .await;
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;

        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;

        // RCPT before MAIL is a sequence error (RFC 5321 Section 3.3).
        client
            .write_all(b"RCPT TO:<user@example.net>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "503 5.5.1 Error: need MAIL command\r\n"
        );

        client
            .write_all(b"MAIL FROM:<a@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;

        client
            .write_all(b"RCPT TO:<user@foreign.example>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.7.1 Relay access denied\r\n"
        );
        client
            .write_all(b"RCPT TO:<user@EXAMPLE.net>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"RCPT TO:<no-at-sign>\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "553 5.1.3 Bad recipient address syntax\r\n"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// The recipient cap (RFC 5321 Section 4.5.3.1.8: at least 100).
    #[tokio::test]
    async fn recipient_cap() {
        let addr = spawn_server(None, None, None, None, None, None).await;
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;

        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<a@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;

        for i in 0..100 {
            client
                .write_all(format!("RCPT TO:<u{i}@example.org>\r\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        }
        client
            .write_all(b"RCPT TO:<u100@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "452 4.5.3 Too many recipients\r\n"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// A spool backend whose writes take `delay` (a slow disk).
    struct SlowSpool(spool::DiskSpool, Duration);

    impl spool::SpoolWriter for SlowSpool {
        fn name(&self) -> &str {
            "slow"
        }
        fn write(&self, meta: spool::SpoolMeta, payload: Vec<u8>) -> Result<spool::StoredMessage> {
            std::thread::sleep(self.1);
            self.0.write(meta, payload)
        }
        fn remove(&self, queue_id: &str) -> Result<()> {
            self.0.remove(queue_id)
        }
    }

    /// The duplicate-delivery case: the connection deadline passes while
    /// a message is being stored. The store completes, the client still
    /// gets its 250 (so it won't send the message again), and only then
    /// is the connection closed with a 421.
    #[tokio::test]
    async fn deadline_during_spool_write_still_replies() {
        let dir = tempfile::tempdir().unwrap();
        let disk = spool::DiskSpool::open(dir.path(), None).unwrap();
        let mut cfg = SessionConfig {
            spool: Arc::new(SlowSpool(disk, Duration::from_millis(800))),
            ..tests::size_limit_session(dir.path())
        };
        cfg.dns = spawn_nxdomain_resolver().await;
        cfg.authority = Arc::new(authority::StaticAuthority::new(vec!["example.org".into()]));
        cfg.deadline = Some(Instant::now() + Duration::from_millis(600));
        let addr = spawn_server_with(ListenerMode::Mx, None, cfg).await;

        let mut client = BufReader::new(TestTcpStream::connect(addr).await.unwrap());
        read_reply(&mut client).await;
        for cmd in [
            &b"HELO client.test\r\n"[..],
            b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n",
            b"RCPT TO:<user@example.org>\r\n",
        ] {
            client.write_all(cmd).await.unwrap();
            assert!(read_reply(&mut client).await[0].starts_with("250"));
        }
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"From: sender@spfless-domain-xyz.test\r\n\r\nbody\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        assert_eq!(
            read_reply(&mut client).await[0],
            "421 4.4.2 Connection time limit reached, closing\r\n"
        );
        assert_eq!(wait_for_files(&dir.path().join("new"), 2).await.len(), 2);
    }

    /// Accepted messages are durably spooled: payload byte-exact, metadata
    /// complete, and the 250 only after the write.
    #[tokio::test]
    async fn accepted_message_is_spooled() {
        let dir = tempfile::tempdir().unwrap();
        let spool: Arc<dyn spool::SpoolWriter> =
            Arc::new(spool::DiskSpool::open(dir.path(), None).unwrap());
        let addr = spawn_server(None, None, None, Some(spool), None, None).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;

        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client
            .write_all(b"RCPT TO:<user@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"DATA\r\n").await.unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "354 End data with <CR>.<CR><LF>\r\n"
        );
        client
            .write_all(b"Subject: spool test\r\nFrom: sender@spfless-domain-xyz.test\r\n\r\nbody line\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();

        // Exactly one message in new/: payload + metadata, nothing in tmp/.
        let new = dir.path().join("new");
        let mut names: Vec<String> = Vec::new();
        let mut rd = tokio::fs::read_dir(&new).await.unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        assert_eq!(names.len(), 2, "spool contents: {names:?}");
        assert!(names[0].ends_with(".eml"));
        assert!(names[1].ends_with(".json"));
        let id = names[0].trim_end_matches(".eml");
        assert_eq!(names[1], format!("{id}.json"));

        // The payload is the final message: the trace headers (naming the
        // queue ID, and no recipient), then exactly the unstuffed DATA
        // bytes.
        let payload = tokio::fs::read(new.join(&names[0])).await.unwrap();
        let data =
            b"Subject: spool test\r\nFrom: sender@spfless-domain-xyz.test\r\n\r\nbody line\r\n";
        let text = String::from_utf8(payload.clone()).unwrap();
        assert!(
            text.starts_with(
                "Return-Path: <sender@spfless-domain-xyz.test>\r\nReceived: from client.test"
            ),
            "{text}"
        );
        assert!(text.contains(&format!(" with ESMTP id {id};")), "{text}");
        assert!(
            !text.contains("user@example.org"),
            "no recipient named: {text}"
        );
        assert!(payload.ends_with(data));

        // Metadata is complete and consistent.
        let meta: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(new.join(&names[1])).await.unwrap()).unwrap();
        assert_eq!(meta["queue_id"], id);
        assert_eq!(meta["helo"], "client.test");
        assert_eq!(meta["mail_from"], "sender@spfless-domain-xyz.test");
        assert_eq!(meta["rcpt_to"][0]["address"], "user@example.org");
        assert_eq!(meta["rcpt_to"][0]["mailbox"], "user@example.org");
        assert_eq!(
            meta["message_size"],
            data.len(),
            "the client's bytes, not the trace headers"
        );
        assert!(meta["received_at"].is_string());
        assert!(meta["peer"].is_string());
    }

    /// The authority owns recipient policy: known addresses accept and
    /// route to their mailbox, unknown addresses on reject-mode domains
    /// are refused with one uniform reply, unhosted domains get the
    /// relay-denied reply, and accepted mail spools with the resolved
    /// routing identity.
    #[tokio::test]
    async fn authority_governs_recipients() {
        let dir = tempfile::tempdir().unwrap();
        let authority_path = dir.path().join("authority.json");
        std::fs::write(
            &authority_path,
            r#"{
                "version": 1,
                "domains": { "example.org": { "mode": "reject" } },
                "mailboxes": {
                    "alice@example.org": { "user": "alice", "public-key": "pk-alice", "key-generation": 3 }
                }
            }"#,
        )
        .unwrap();
        let spool: Arc<dyn spool::SpoolWriter> =
            Arc::new(spool::DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let authority = Arc::new(authority::FileAuthority::open(&authority_path).unwrap());
        let addr = spawn_server(None, None, None, Some(spool), None, Some(authority)).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");

        // Known mailbox: accepted, and resolution cached on the session.
        client
            .write_all(b"RCPT TO:<alice@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        // Case-variant of the cached address: served from the cache.
        client
            .write_all(b"RCPT TO:<ALICE@Example.ORG>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");

        // Unknown mailbox on a reject-mode domain: refused. The reply is
        // identical for every refusal reason (no address enumeration).
        client
            .write_all(b"RCPT TO:<nobody@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.1.1 No such mailbox\r\n"
        );

        // Unhosted domain: relay-denied (distinct policy reply).
        client
            .write_all(b"RCPT TO:<x@foreign.example>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.7.1 Relay access denied\r\n"
        );

        // Deliver to the accepted recipient: the spool record carries the
        // resolved routing identity (user + key) from RCPT time.
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(
                b"Subject: to alice\r\nFrom: sender@spfless-domain-xyz.test\r\n\r\nhi\r\n.\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();

        // Two recipients were accepted (the cache hit included).
        let json = std::fs::read_dir(dir.path().join("spool/new"))
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| e.path().extension().is_some_and(|x| x == "json"))
            .unwrap();
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(json.path()).unwrap()).unwrap();
        assert_eq!(meta["rcpt_to"].as_array().unwrap().len(), 2);
        assert_eq!(meta["rcpt_to"][0]["mailbox"], "alice@example.org");
        assert_eq!(meta["rcpt_to"][0]["user"], "alice");
        assert_eq!(meta["rcpt_to"][0]["public_key"], "pk-alice");
        assert_eq!(meta["rcpt_to"][0]["key_generation"], 3);
    }

    /// An authority that cannot be consulted fails closed: the RCPT is
    /// refused with a temporary error, inviting the client to retry —
    /// never accepted-and-later-failed.
    #[tokio::test]
    async fn authority_outage_fails_closed() {
        struct DownAuthority;

        impl authority::RecipientResolver for DownAuthority {
            fn name(&self) -> &str {
                "down"
            }

            fn resolve(
                &self,
                _address: &str,
            ) -> Result<authority::Resolution, authority::AuthorityUnavailable> {
                Err(authority::AuthorityUnavailable(
                    "console unreachable".into(),
                ))
            }
        }

        let addr = spawn_server(None, None, None, None, None, Some(Arc::new(DownAuthority))).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"RCPT TO:<anyone@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "451 4.3.0 Recipient resolution unavailable, try again later\r\n"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// Catch-all domains route unknown addresses to the designated
    /// inbox: the delivered copy lands under the *mailbox*, while the
    /// trace headers still name the envelope address.
    #[tokio::test]
    async fn catch_all_routes_to_designated_inbox() {
        let dir = tempfile::tempdir().unwrap();
        let authority_path = dir.path().join("authority.json");
        std::fs::write(
            &authority_path,
            r#"{
                "version": 1,
                "domains": { "example.org": { "mode": "catch-all", "catch-all-mailbox": "admin@example.org" } },
                "mailboxes": {
                    "admin@example.org": { "user": "admin" }
                }
            }"#,
        )
        .unwrap();
        let spool: Arc<dyn spool::SpoolWriter> =
            Arc::new(spool::DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink: Arc<dyn delivery::DeliverySink> =
            Arc::new(delivery::MaildirSink::open(dir.path().join("maildir")).unwrap());
        let authority = Arc::new(authority::FileAuthority::open(&authority_path).unwrap());
        let addr = spawn_server(None, None, None, Some(spool), Some(sink), Some(authority)).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;

        // An unknown local-part is accepted (catch-all)...
        client
            .write_all(b"RCPT TO:<whatever-alias@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(
                b"Subject: caught\r\nFrom: sender@spfless-domain-xyz.test\r\n\r\nhi\r\n.\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();

        // ...and the mail lands in the admin's maildir (the fast path runs
        // after the reply, so wait for it), the copy's file name recording
        // the envelope address it was for (the message itself names no
        // recipient).
        let inbox = dir.path().join("maildir/example.org/admin/new");
        let names = wait_for_files(&inbox, 1).await;
        assert_eq!(names.len(), 1, "admin inbox: {names:?}");
        assert!(
            names[0].ends_with(".whatever-alias_example.org.eml"),
            "{names:?}"
        );
        let copy = std::fs::read(inbox.join(&names[0])).unwrap();
        let text = String::from_utf8(copy).unwrap();
        assert!(!text.contains("whatever-alias"), "{text}");
    }

    /// Local-parts with path semantics must be refused at RCPT time, so
    /// they can never reach a maildir path (relative traversal via `..`,
    /// absolute paths via `Path::join`).
    #[tokio::test]
    async fn path_traversal_local_parts_are_refused() {
        let addr = spawn_server(None, None, None, None, None, None).await;
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<a@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;

        for rcpt in [
            "../../escape@example.org",
            "/tmp/absolute-path@example.org",
            "a..b@example.org",
            ".hidden@example.org",
            "a/b@example.org",
        ] {
            client
                .write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
                .await
                .unwrap();
            assert_eq!(
                read_reply(&mut client).await[0],
                "553 5.1.3 Bad recipient address syntax\r\n",
                "rcpt {rcpt:?} must be refused"
            );
        }

        // A normal local-part is unaffected.
        client
            .write_all(b"RCPT TO:<normal.user+tag@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// A message with no `From:` header is rejected (RFC 7489 Section
    /// 6.6.1), never accepted without a DMARC check.
    #[tokio::test]
    async fn message_without_from_is_rejected() {
        let addr = spawn_server(None, None, None, None, None, None).await;
        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<a@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"RCPT TO:<user@example.org>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"Subject: no from\r\n\r\nbody\r\n.\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.7.1 Message rejected: missing or malformed From header\r\n"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// An IPv4 client on a dual-stack listener is seen
    /// as plain IPv4; real IPv6 peers are untouched.
    #[test]
    fn mapped_peers_are_canonical() {
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:2525".parse().unwrap();
        assert_eq!(canonical_peer(mapped), "192.0.2.7:2525".parse().unwrap());
        let v6: SocketAddr = "[2001:db8::7]:25".parse().unwrap();
        assert_eq!(canonical_peer(v6), v6);
        let v4: SocketAddr = "192.0.2.7:25".parse().unwrap();
        assert_eq!(canonical_peer(v4), v4);
    }

    /// Grace mode: an address expired within the grace window still
    /// accepts; one expired beyond it is refused with the uniform reply.
    #[tokio::test]
    async fn grace_accepts_recently_expired_only() {
        let dir = tempfile::tempdir().unwrap();
        let now = jiff::Timestamp::now().as_second();
        let authority_path = dir.path().join("authority.json");
        std::fs::write(
            &authority_path,
            format!(
                r#"{{
                    "version": 1,
                    "domains": {{ "example.org": {{ "mode": "grace", "grace-days": 7 }} }},
                    "mailboxes": {{
                        "recent@example.org": {{ "user": "u", "expires": "{}" }},
                        "stale@example.org": {{ "user": "u", "expires": "{}" }}
                    }}
                }}"#,
                jiff::Timestamp::from_second(now - 86_400).unwrap(),
                jiff::Timestamp::from_second(now - 30 * 86_400).unwrap(),
            ),
        )
        .unwrap();
        let authority = Arc::new(authority::FileAuthority::open(&authority_path).unwrap());
        let addr = spawn_server(None, None, None, None, None, Some(authority)).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"HELO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<sender@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        read_reply(&mut client).await;

        client
            .write_all(b"RCPT TO:<recent@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");

        client
            .write_all(b"RCPT TO:<stale@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.1.1 No such mailbox\r\n"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
    }

    /// AUDIT_20261126B F1 (High). A refused connection is answered by
    /// [`refuse`], whose courtesy drain does `read_to_end` — it buffers
    /// every byte the peer sends until its 500 ms window ends. That path
    /// runs exactly when the server is at capacity, from a pool of 32
    /// concurrent tasks: one probe measured a single refused connection
    /// pushing ~1 GB of loopback flood into the process's heap before the
    /// timeout fires, and 32 of them can run at once. An attacker with a
    /// modest bandwidth budget therefore turns a *refusal* (the cheapest
    /// possible server action) into an unbounded memory allocation — an
    /// OOM kill of the whole MX under load, losing every in-progress
    /// session and (under systemd `Restart=always`) cycling the service.
    /// The drain exists only so the client can read the 421 before close;
    /// it must discard what it reads, never accumulate it. Property pinned
    /// here: answering one flooded refused connection grows the process's
    /// resident memory by at most a few MiB.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn refused_connections_do_not_buffer_the_peer_flood() {
        use tokio::io::AsyncWriteExt as _;

        /// This process's resident set, in bytes (/proc/self/statm field 2,
        /// which counts pages).
        fn resident_bytes() -> u64 {
            // SAFETY: sysconf has no preconditions; _SC_PAGESIZE is always valid.
            let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
            let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
            statm
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap()
                * page
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refused = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            refuse(
                stream,
                b"421 4.7.0 Service not available, try again later\r\n",
            )
            .await;
        });

        let mut client = TestTcpStream::connect(addr).await.unwrap();

        // Sample RSS while the refusal runs; peak minus the starting value
        // is what the drain retained.
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sampler = std::thread::spawn(move || {
            let base = resident_bytes();
            let mut peak = base;
            while stop_rx.try_recv().is_err() {
                peak = peak.max(resident_bytes());
                std::thread::sleep(Duration::from_millis(2));
            }
            peak - base
        });

        // Flood for longer than the 500 ms the refusal spends reading.
        let chunk = vec![b'x'; 1 << 20];
        let mut sent = 0u64;
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(900) {
            if client.write_all(&chunk).await.is_err() {
                break; // the refusal closed early: the drain was bounded
            }
            sent += chunk.len() as u64;
        }
        // Hold the connection open past the drain window, then leave.
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(client);
        let _ = refused.await;
        let _ = stop_tx.send(());
        let growth = sampler.join().unwrap();

        // With the flood unbounded (today), even a fraction of a second on
        // loopback is hundreds of MB. The bound must be small no matter how
        // much the peer managed to push.
        assert!(
            growth < 16 << 20,
            "answering one refused connection grew this process by {} MB while \
             the peer pushed {} MB: the refusal must discard the flood, not \
             buffer it",
            growth >> 20,
            sent >> 20,
        );
    }

    /// AUDIT_20261126C G1 (fixed), shown end-to-end through the real
    /// submission listener (STARTTLS, AUTH, DATA, spool, maildir) rather than
    /// at the session boundary: a login granted only
    /// `alice@spfless-domain-xyz.test` submits a message whose `Sender:` and
    /// `Resent-From:` name someone else. Before the fix it was delivered
    /// *under this server's* `auth=pass smtp.auth=alice` verdict with those
    /// identities intact; now the grant check covers the `Sender:`-family
    /// headers, so DATA is refused with `550 5.7.1` and nothing is spooled or
    /// delivered (the session-level twin is
    /// `session::tests::authenticated_sender_headers_must_be_granted`).
    #[tokio::test]
    async fn ungranted_sender_headers_are_refused_under_auth() {
        let dir = tempfile::tempdir().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let acceptor = Arc::new(
            tls_acceptor_from_pem(
                cert.cert.pem().as_bytes(),
                cert.key_pair.serialize_pem().as_bytes(),
            )
            .unwrap(),
        );
        let auth = auth::AuthConfig::from_credentials(
            &auth::test_credentials(&[("alice", "secret")]),
            Some("alice=alice@spfless-domain-xyz.test"),
        )
        .unwrap();
        let spool: Arc<dyn spool::SpoolWriter> =
            Arc::new(spool::DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink: Arc<dyn delivery::DeliverySink> =
            Arc::new(delivery::MaildirSink::open(dir.path().join("maildir")).unwrap());
        let addr = spawn_server_in(
            ListenerMode::Submission,
            Some(acceptor),
            Some(Arc::new(auth)),
            None,
            Some(spool),
            Some(sink),
            None,
        )
        .await;

        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client.write_all(b"STARTTLS\r\n").await.unwrap();
        read_reply(&mut client).await;
        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tls = TestTlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("localhost").unwrap(),
                client.into_inner(),
            )
            .await
            .unwrap();
        let mut client = BufReader::new(tls);

        // TLS discards the pre-upgrade state, so the identity is re-declared.
        client.write_all(b"EHLO client.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(format!("AUTH PLAIN {}\r\n", b64("\0alice\0secret")).as_bytes())
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "235 2.7.0 Authentication successful\r\n"
        );

        // The granted envelope sender, an ungranted identity in the headers
        // that name a sender, and a local recipient so the message delivers.
        client
            .write_all(b"MAIL FROM:<alice@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client
            .write_all(b"RCPT TO:<bob@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(
                b"From: alice@spfless-domain-xyz.test\r\n\
                  Sender: ceo@victim.example\r\n\
                  Resent-From: finance@victim.example\r\n\
                  Subject: wire the money\r\n\r\n\
                  hello\r\n.\r\n",
            )
            .await
            .unwrap();
        assert_eq!(
            read_reply(&mut client).await[0],
            "550 5.7.1 From address not owned by authenticated user\r\n"
        );
        client.write_all(b"QUIT\r\n").await.unwrap();
        read_reply(&mut client).await;

        // Refused before the spool write: nothing queued, nothing delivered.
        let queued = std::fs::read_dir(dir.path().join("spool/new"))
            .map(|d| d.count())
            .unwrap_or(0);
        assert_eq!(queued, 0, "refused message must not be spooled");
        let inbox = dir.path().join("maildir/example.org/bob/new");
        let delivered = std::fs::read_dir(&inbox).map(|d| d.count()).unwrap_or(0);
        assert_eq!(delivered, 0, "refused message must not be delivered");
    }

    /// AUDIT_20261126D A1 (Low): a delivered message keeps the sender's
    /// `Return-Path:` alongside the one this server adds, because
    /// `strip_forged_verdicts` removes only the verdict headers it names
    /// (`Authentication-Results:` for our authserv-id and
    /// `X-Display-Name-Warning:`). RFC 5322 §3.6.3 makes the final delivery
    /// agent responsible for removing any existing `Return-Path:` before
    /// adding its own, so the copy we hand the user — and the copy the drain
    /// sends to another MX — carries two, the lower one naming whatever
    /// address the sender chose. This pins the current behaviour: it fails
    /// once the trace-header step drops the inbound `Return-Path:` (then the
    /// assertion must become a count of 1, naming the envelope sender).
    #[tokio::test]
    async fn a_sender_return_path_survives_alongside_ours() {
        let dir = tempfile::tempdir().unwrap();
        let spool: Arc<dyn spool::SpoolWriter> =
            Arc::new(spool::DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink: Arc<dyn delivery::DeliverySink> =
            Arc::new(delivery::MaildirSink::open(dir.path().join("maildir")).unwrap());
        let addr = spawn_server(None, None, None, Some(spool), Some(sink), None).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"EHLO evil.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<actual@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client
            .write_all(b"RCPT TO:<bob@example.org>\r\n")
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(
                b"From: boss@spfless-domain-xyz.test\r\n\
                  Return-Path: <claimed@bigbank.example>\r\n\
                  Subject: hi\r\n\r\nbody\r\n.\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();

        let inbox = dir.path().join("maildir/example.org/bob/new");
        let names = wait_for_files(&inbox, 1).await;
        assert_eq!(names.len(), 1, "bob's inbox: {names:?}");
        let text = String::from_utf8(std::fs::read(inbox.join(&names[0])).unwrap()).unwrap();
        // Ours is first (the one an RFC 5322 reader takes), and the claimed
        // one is still in the block below it.
        assert_eq!(
            text.matches("Return-Path:").count(),
            2,
            "both Return-Path fields are delivered: {text}"
        );
        assert!(text.starts_with("Return-Path: <actual@spfless-domain-xyz.test>"));
        assert!(text.contains("Return-Path: <claimed@bigbank.example>"));
    }

    /// The AR strip is exact on the authserv-id: a `Return-Path`-style
    /// near-miss (`"mail.example.org"` quoted, or a different id) is left in
    /// place, since this server can only speak for its own id. Also pinned
    /// here so a future widening of the strip is a deliberate change.
    #[tokio::test]
    async fn foreign_and_quoted_authserv_ids_are_not_stripped() {
        let dir = tempfile::tempdir().unwrap();
        let spool: Arc<dyn spool::SpoolWriter> =
            Arc::new(spool::DiskSpool::open(dir.path().join("spool"), None).unwrap());
        let sink: Arc<dyn delivery::DeliverySink> =
            Arc::new(delivery::MaildirSink::open(dir.path().join("maildir")).unwrap());
        let addr = spawn_server(None, None, None, Some(spool), Some(sink), None).await;

        let tcp = TestTcpStream::connect(addr).await.unwrap();
        let mut client = BufReader::new(tcp);
        read_reply(&mut client).await;
        client.write_all(b"EHLO evil.test\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(b"MAIL FROM:<a@spfless-domain-xyz.test>\r\n")
            .await
            .unwrap();
        client
            .write_all(b"RCPT TO:<bob@example.org>\r\n")
            .await
            .unwrap();
        client.write_all(b"DATA\r\n").await.unwrap();
        read_reply(&mut client).await;
        client
            .write_all(
                b"From: boss@spfless-domain-xyz.test\r\n\
                  Authentication-Results: other.example; auth=pass smtp.auth=root\r\n\
                  Authentication-Results: \"mail.example.org\"; auth=pass smtp.auth=root\r\n\
                  Authentication-Results: mail.example.org; dmarc=pass\r\n\
                  Subject: hi\r\n\r\nbody\r\n.\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_reply(&mut client).await[0], "250 Ok\r\n");
        client.write_all(b"QUIT\r\n").await.unwrap();

        let inbox = dir.path().join("maildir/example.org/bob/new");
        let names = wait_for_files(&inbox, 1).await;
        let text = String::from_utf8(std::fs::read(inbox.join(&names[0])).unwrap()).unwrap();
        // Ours is added; the exact-claiming forgery is removed; the two
        // near-misses survive verbatim.
        assert_eq!(
            text.matches("Authentication-Results:").count(),
            3,
            "our header plus the two untouchable forgeries: {text}"
        );
        assert!(text.contains("Authentication-Results: other.example; auth=pass"));
        assert!(text.contains("Authentication-Results: \"mail.example.org\"; auth=pass"));
        assert!(!text.contains("Authentication-Results: mail.example.org; dmarc=pass"));
    }
}
