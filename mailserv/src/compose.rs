//! The stock composition: how `main` configures the built-in policy
//! ([`UserSession`](mx::UserSession)) from the configuration: the
//! privileged steps ([`load_auth`], [`prepare_storage`]), the stores, the
//! session settings, and the SIGHUP reloads (credentials and sender grants,
//! [`credentials_reloader`]; the recipient authority, from
//! [`authority_from_config`]).
//!
//! Reload policy: every file the policy reads at runtime is re-read on
//! `SIGHUP` and only then, each as one swap ([`mx::reload::Reloadable`]).
//! A reload that fails changes nothing and is logged at `error`.
//!
//! Nothing here is required, and the server knows nothing of it. A
//! custom `main` can call these, swap any part (another sink, another
//! authority), or skip them and give [`Server::run`] a closure returning
//! its own session type.

use anyhow::Result;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};

use crate::config::{Config, MxConfig};
use crate::server::{Server, Startup};
use mx::auth::AuthConfig;
use mx::authority::{FileAuthority, RecipientResolver, StaticAuthority};
use mx::session::{END_OF_DATA_DNS_DEADLINE, SessionConfig};
use mx::sink::DeliverySink;
use mx::spool::{SpoolQueue, SpoolWriter};
use mx::{limit, quota};

/// Where the built-in policy looks up recipients and puts mail, with the
/// queue drain running over them: made by [`Stores::start`], so the
/// drain always retries into the sink the sessions deliver to.
pub struct Stores {
    /// Recipient authority: hosted domains, policy modes, and the
    /// address-to-mailbox mapping.
    authority: Arc<dyn RecipientResolver>,
    /// Spool: every accepted message is written here before the 250.
    spool: Arc<dyn SpoolWriter>,
    /// Delivery sink, for the fast path, the drain, and quota usage.
    sink: Arc<dyn DeliverySink>,
}

impl Stores {
    /// The stores `authority`, `spool` and `sink`, with the queue drain
    /// ([`spawn_drain`](mx::spawn_drain)) started over `spool` into
    /// `sink`: the same sink the sessions' fast path delivers to, so a
    /// retried message lands where an immediate delivery would have.
    /// Call it on the runtime, after [`Startup::drop_privileges`].
    pub fn start<Q>(
        authority: Arc<dyn RecipientResolver>,
        spool: Arc<Q>,
        sink: Arc<dyn DeliverySink>,
    ) -> Stores
    where
        Q: SpoolQueue + SpoolWriter + 'static,
    {
        mx::spawn_drain(Arc::clone(&spool), Arc::clone(&sink));
        Stores {
            authority,
            spool,
            sink,
        }
    }
}

/// The built-in policy's settings: `stores` and `auth` (from
/// [`load_auth`]), the limits in `config`, and `server`'s DNS client.
/// Also logs the policy settings, loads the Public Suffix List, starts
/// the DNS metrics task, and warns when the disk is already below the
/// free-space floor.
pub fn mx_session_config(
    config: &Config,
    server: &Server,
    stores: Stores,
    auth: Option<Arc<AuthConfig>>,
) -> SessionConfig {
    let domain = config.server.domain.clone();
    let config = &config.mx;
    log_policy_settings(config);
    let Stores {
        authority,
        spool,
        sink,
    } = stores;
    info!(backend = authority.name(), "recipient authority ready");
    info!(backend = spool.name(), "spool ready");
    info!(backend = sink.name(), "delivery ready");

    // Per-source-IP share of DNS work (DESIGN §9): one client must not
    // fill the shared resolver capacity with its own slow lookups.
    let dns_limit = Arc::new(limit::DnsLimiter::new(
        config.max_dns_per_ip,
        limit::DNS_LIMIT_WAIT,
    ));
    tokio::spawn(report_dns_stats(
        Arc::clone(server.dns()),
        Arc::clone(&dns_limit),
    ));

    // The Public Suffix List (relaxed DMARC alignment, display-name
    // checks): parsed now, not during the first message.
    let rules = dmarc::psl::load();
    info!(
        rules,
        version = dmarc::psl::version().unwrap_or("unknown"),
        "public suffix list loaded"
    );

    let storage = quota::StorageLimits {
        mailbox_quota: config.mailbox_quota_bytes,
        min_free_disk: config.min_free_disk_bytes,
        watched: vec![
            std::path::PathBuf::from(&config.spool_dir),
            std::path::PathBuf::from(&config.maildir_dir),
        ],
    };
    if let Some((dir, free)) = storage.low_disk() {
        warn!(
            dir = %dir.display(),
            free_bytes = free,
            min_free_disk_bytes = config.min_free_disk_bytes,
            "starting below the free-disk floor: new mail is deferred until space is freed"
        );
    }

    SessionConfig {
        domain,
        max_data: config.max_data_bytes,
        auth,
        authority,
        dns: Arc::clone(server.dns()),
        dns_limit,
        eod_dns_deadline: END_OF_DATA_DNS_DEADLINE,
        spool,
        sink,
        fast_path: Arc::new(tokio::sync::Semaphore::new(MAX_FAST_PATH_DELIVERIES)),
        storage: Arc::new(storage),
        probing: Arc::new(limit::ProbeLimits::new(
            config.max_refused_rcpt_per_session,
            config.max_refused_rcpt_per_ip,
        )),
    }
}

/// The recipient authority `config` names: the `authority` file, or the
/// static fallback (testing only) for the server's `domain` plus
/// `local-domains`.
///
/// Returns the authority and its SIGHUP hook for [`Server::on_reload`],
/// which re-reads the file (a failed reload keeps the current policy), or
/// for the static fallback only logs that there is nothing to reload.
/// Call it after [`Startup::drop_privileges`], so the file is opened as
/// the service user that reloads it.
///
/// # Errors
///
/// The authority file can't be read or is invalid.
pub fn authority_from_config(
    config: &Config,
) -> Result<(
    Arc<dyn RecipientResolver>,
    impl Fn() + Send + Sync + 'static,
)> {
    let mut local_domains: HashSet<String> = match &config.mx.local_domains {
        Some(spec) if !spec.is_empty() => spec
            .split(',')
            .map(|d| d.trim().to_ascii_lowercase())
            .collect(),
        _ => HashSet::new(),
    };
    local_domains.insert(config.server.domain.to_ascii_lowercase());
    let config = &config.mx;
    // The recipient authority: a JSON file when configured — the
    // console's publishing format, re-read on SIGHUP — otherwise the static
    // fallback for --local-domains (every local-part accepts).
    if config.authority.is_some() && config.local_domains.is_some() {
        warn!("--local-domains is ignored: the authority file owns the hosted-domain list");
    }
    let mut file = None;
    let authority: Arc<dyn RecipientResolver> = match &config.authority {
        Some(path) => {
            let a = Arc::new(FileAuthority::open(path)?);
            info!(file = %path, "authority file opened");
            file = Some(Arc::clone(&a));
            a
        }
        None => {
            let a = StaticAuthority::new(local_domains.iter().cloned().collect::<Vec<_>>());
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

    let reload = move || match &file {
        Some(file) => reload_authority(Arc::clone(file)),
        None => info!("SIGHUP: no authority file configured; nothing to reload"),
    };
    Ok((authority, reload))
}

/// Read the AUTH credentials file and the sender grants file the
/// configuration names (`auth-users-file`, `auth-senders-file`), or `None`
/// when AUTH isn't configured.
///
/// Call it while still privileged, between [`Startup::prepare`] and
/// [`Startup::drop_privileges`], so the file can be root-owned and
/// private.
///
/// # Errors
///
/// The credentials file is unreadable or invalid, a grant is invalid, or
/// `auth-senders-file` is set without `auth-users-file`.
pub fn load_auth(config: &Config) -> Result<Option<Arc<AuthConfig>>> {
    let listeners = &config.server;
    let config = &config.mx;
    let Some(path) = &config.auth_users_file else {
        if config.auth_senders_file.is_some() {
            anyhow::bail!("--auth-senders-file needs --auth-users-file");
        }
        return Ok(None);
    };
    let path = std::path::Path::new(path);
    let senders = config
        .auth_senders_file
        .as_deref()
        .map(std::path::Path::new);
    let auth = AuthConfig::load(path, senders)?;
    info!(
        file = %path.display(),
        "AUTH PLAIN/LOGIN available ({} user(s))",
        auth.user_count()
    );
    log_login_warnings(&auth);
    if listeners.submission_port.is_none() && listeners.submissions_port.is_none() {
        warn!(
            "auth-users-file is set but no submission port is: AUTH is only offered on \
             submission-port/submissions-port, so these logins can't be used"
        );
    }
    Ok(Some(Arc::new(auth)))
}

/// The SIGHUP hook for [`Server::on_reload`] that reloads the credentials
/// and sender grants in `auth` (a failed reload keeps the current logins).
/// Without AUTH configured it only logs that there is nothing to reload.
///
/// Make it after [`Startup::drop_privileges`]: it checks then that the
/// service user can read both files, and warns now if a reload would fail
/// rather than at the first revocation.
pub fn credentials_reloader(
    config: &Config,
    auth: Option<Arc<AuthConfig>>,
) -> impl Fn() + Send + Sync + 'static {
    if auth.is_some() {
        let files = [
            ("credentials", &config.mx.auth_users_file),
            ("sender grants", &config.mx.auth_senders_file),
        ];
        for (what, path) in files {
            if let Some(path) = path
                && std::fs::File::open(path).is_err()
            {
                warn!(
                    what,
                    file = %path,
                    "file isn't readable after dropping privileges, so SIGHUP can't reload \
                     it (it changes only on restart); make it root:<service group> mode 0640 \
                     to allow reloads"
                );
            }
        }
    }
    move || match &auth {
        Some(auth) => reload_credentials(Arc::clone(auth)),
        None => info!("SIGHUP: no auth-users-file configured; nothing to reload"),
    }
}

/// Create the spool and maildir directories for the service user (see
/// [`Startup::create_owned_dirs`]), and warn about storage paths that
/// would surprise an operator. Call it while still privileged, before
/// [`Startup::drop_privileges`].
///
/// # Errors
///
/// A directory can't be created.
pub fn prepare_storage(startup: &Startup, config: &Config) -> Result<()> {
    let config = &config.mx;
    startup.create_owned_dirs(&[
        std::path::Path::new(&config.spool_dir),
        std::path::Path::new(&config.maildir_dir),
    ])?;
    warn_storage_paths(config);
    Ok(())
}

/// Warn about storage paths that would surprise an operator: relative
/// ones, and directories other users can access.
fn warn_storage_paths(config: &MxConfig) {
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
        if let Some(bits) = mx::fsutil::shared_bits(&resolved) {
            warn!(
                what,
                path = %resolved.display(),
                open_bits = %format!("{bits:03o}"),
                "storage directory is accessible to other users; consider chmod 700"
            );
        }
    }
}

/// Log the policy settings in effect (the server logs its own when it
/// starts listening).
fn log_policy_settings(config: &MxConfig) {
    info!(
        max_data_bytes = config.max_data_bytes,
        mailbox_quota_bytes = ?config.mailbox_quota_bytes,
        min_free_disk_bytes = ?config.min_free_disk_bytes,
        max_refused_rcpt_per_session = config.max_refused_rcpt_per_session,
        max_refused_rcpt_per_ip = config.max_refused_rcpt_per_ip,
        max_dns_per_ip = config.max_dns_per_ip,
        spool_dir = %config.spool_dir,
        maildir_dir = %config.maildir_dir,
        "policy settings"
    );
}

/// Warn about logins in `auth` that are configured but weak or unusable:
/// no sender grants (they can authenticate but not send), or a hash below
/// OWASP's minimum cost.
fn log_login_warnings(auth: &AuthConfig) {
    let unable = auth.users_without_grants();
    if !unable.is_empty() {
        warn!(
            users = ?unable,
            "AUTH users without sender grants (auth-senders-file) can authenticate but not send"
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

/// Run the blocking reload `work` on the blocking pool, in a spawned
/// task so the accept loop never waits, and pass its outcome to `report`
/// (a panic in `work` becomes an error).
fn spawn_reload<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
    report: impl FnOnce(Result<T>) + Send + 'static,
) {
    tokio::spawn(async move {
        let outcome = tokio::task::spawn_blocking(work)
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("reload task failed: {e}")));
        report(outcome);
    });
}

/// Reload the authority `file` ([`spawn_reload`]) and log the outcome. A
/// failed reload keeps the current policy, which is then stale, so it is
/// logged at `error`.
fn reload_authority(file: Arc<FileAuthority>) {
    let path = file.path().display().to_string();
    spawn_reload(
        move || file.reload(),
        move |outcome| match outcome {
            Ok(()) => info!(file = %path, "recipient authority reloaded"),
            Err(e) => error!(
                file = %path,
                error = %format!("{e:#}"),
                "authority reload failed; serving the last good policy (stale)"
            ),
        },
    );
}

/// Reload the credentials and sender grants in `auth` ([`spawn_reload`])
/// and log the outcome. A failed reload keeps the current logins.
fn reload_credentials(auth: Arc<AuthConfig>) {
    let reloading = Arc::clone(&auth);
    spawn_reload(
        move || reloading.reload(),
        move |outcome| match outcome {
            Ok(summary) => {
                info!(
                    users = summary.users,
                    added = ?summary.added,
                    removed = ?summary.removed,
                    "credentials reloaded"
                );
                if !summary.orphaned_grants.is_empty() {
                    warn!(
                        users = ?summary.orphaned_grants,
                        "sender grants for logins no longer in the credentials file are inert; \
                         remove them before the next restart (they are a startup error)"
                    );
                }
                log_login_warnings(&auth);
            }
            Err(e) => {
                error!(error = %format!("{e:#}"), "credentials reload failed; keeping the current logins");
            }
        },
    );
}

/// Fast-path deliveries that may run at once, server-wide, after their
/// replies were sent. Beyond this the drain delivers.
const MAX_FAST_PATH_DELIVERIES: usize = 64;

/// How often the DNS client's metrics are logged.
const DNS_STATS_INTERVAL: Duration = Duration::from_secs(60);

/// Log the metrics of DNS client `dns` once per [`DNS_STATS_INTERVAL`]
/// while it is being used, together with the counters of `dns_limit`
/// (DESIGN §9: the signals for sizing `--dns-connections` and
/// `--max-dns-per-ip`). Counters are cumulative; the peaks cover the
/// interval just ended. Quiet intervals (no new queries) are skipped.
/// Runs forever; spawn it as a task.
async fn report_dns_stats(dns: Arc<dns::DnsClient>, dns_limit: Arc<limit::DnsLimiter>) {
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
