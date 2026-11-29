//! The stock composition: how `main` configures the built-in policy
//! ([`UserSession`](crate::UserSession)) from a [`Server`]'s
//! configuration.
//! Nothing here is required. A custom `main` can call these, swap any
//! part (another sink, another authority), or skip them and give
//! give [`Server::run`] a closure returning its own session type.

use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};

use crate::authority::{FileAuthority, RecipientResolver, StaticAuthority};
use crate::delivery::DeliverySink;
use crate::server::Server;
use crate::session::{END_OF_DATA_DNS_DEADLINE, SessionConfig};
use crate::spool::SpoolWriter;
use crate::{limit, quota};

/// Where the built-in policy looks up recipients and puts mail.
pub struct Stores {
    /// Recipient authority: hosted domains, policy modes, and the
    /// address-to-mailbox mapping.
    pub authority: Arc<dyn RecipientResolver>,
    /// Spool: every accepted message is written here before the 250.
    pub spool: Arc<dyn SpoolWriter>,
    /// Delivery sink, for the fast path and quota usage. The drain
    /// ([`spawn_drain`](crate::spawn_drain)) should deliver into the same
    /// one.
    pub sink: Arc<dyn DeliverySink>,
}

/// The built-in policy's settings: `stores`, plus the limits and AUTH
/// from `server`'s configuration. Also loads the Public Suffix List,
/// starts the DNS metrics task, and warns when the disk is already below
/// the free-space floor.
pub fn mx_session_config(server: &Server, stores: Stores) -> SessionConfig {
    let config = server.config();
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
        domain: config.domain.clone(),
        max_data: config.max_data_bytes,
        auth: server.auth().cloned(),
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

/// The recipient authority `server`'s configuration names: the
/// `authority` file, or the static `local_domains` fallback (testing
/// only).
///
/// # Errors
///
/// The authority file can't be read or is invalid.
pub fn authority_from_config(server: &Server) -> Result<Arc<dyn RecipientResolver>> {
    let config = server.config();
    let local_domains = server.local_domains();
    // The recipient authority: a JSON file when configured — the
    // console's publishing format, hot-reloaded — otherwise the static
    // fallback for --local-domains (every local-part accepts).
    if config.authority.is_some() && config.local_domains.is_some() {
        warn!("--local-domains is ignored: the authority file owns the hosted-domain list");
    }
    let authority: Arc<dyn RecipientResolver> = match &config.authority {
        Some(path) => {
            let a = FileAuthority::open(path)?;
            info!(backend = a.name(), file = %path, "recipient authority ready");
            Arc::new(a)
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

    Ok(authority)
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
