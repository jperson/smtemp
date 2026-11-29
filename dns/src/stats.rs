//! Client counters and gauges, read through [`DnsStatsSnapshot`].

use super::*;

/// Live counters and gauges for a [`DnsClient`]: the baseline for sizing
/// the connection pool and measuring pipelining.
///
/// Everything is a lock-free atomic. Each field backs the
/// [`DnsStatsSnapshot`] field of the same name (documented there). The
/// gauges (`waiting`, `in_flight`) are maintained by drop guards, so a
/// query whose future is cancelled mid-wait or mid-exchange still
/// decrements them.
#[derive(Debug, Default)]
pub(crate) struct DnsStats {
    pub(crate) queries: AtomicU64,
    pub(crate) cache_hits: AtomicU64,
    pub(crate) connects: AtomicU64,
    pub(crate) connect_failures: AtomicU64,
    pub(crate) exchanges_ok: AtomicU64,
    pub(crate) exchange_errors: AtomicU64,
    pub(crate) timeouts: AtomicU64,
    pub(crate) late_replies: AtomicU64,
    pub(crate) waits: AtomicU64,
    pub(crate) wait_total_us: AtomicU64,
    pub(crate) wait_max_us: AtomicU64,
    pub(crate) waiting: AtomicU64,
    pub(crate) in_flight: AtomicU64,
    pub(crate) peak_in_flight: AtomicU64,
}

/// A point-in-time copy of a [`DnsClient`]'s metrics, from
/// [`DnsClient::stats`]. Counters are cumulative since the client was
/// created; `wait_max_us` and `peak_in_flight` are peaks since the last
/// [`DnsClient::reset_peaks`] (or creation).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct DnsStatsSnapshot {
    /// Calls to [`DnsClient::query`] with a valid name (invalid names are
    /// refused before counting).
    pub queries: u64,
    /// Queries answered from the TTL cache (no network).
    pub cache_hits: u64,
    /// Connection attempts (TCP + TLS) started.
    pub connects: u64,
    /// Connection attempts that failed or timed out.
    pub connect_failures: u64,
    /// Exchanges that returned a validated response.
    pub exchanges_ok: u64,
    /// Query attempts that failed at the connection or protocol level
    /// (the connection was closed; the query retried once).
    pub exchange_errors: u64,
    /// Queries (or connects) that hit the per-query timeout. A timed-out
    /// query abandons its transaction ID; the connection stays usable.
    pub timeouts: u64,
    /// Responses that arrived for a transaction ID no longer in flight
    /// (the query had timed out or been cancelled); discarded.
    pub late_replies: u64,
    /// Cache misses that found every connection at its in-flight limit
    /// and had to wait for capacity.
    pub waits: u64,
    /// Total time cache misses spent waiting for capacity, in
    /// microseconds (divide by `queries - cache_hits` for the mean).
    pub wait_total_us: u64,
    /// Longest single wait for capacity, in microseconds.
    pub wait_max_us: u64,
    /// Queries waiting for capacity right now.
    pub waiting: u64,
    /// Queries in flight (holding capacity) right now.
    pub in_flight: u64,
    /// Highest `in_flight` value observed.
    pub peak_in_flight: u64,
}

/// Increments a gauge on creation and decrements it on drop.
pub(crate) struct GaugeGuard<'a>(&'a AtomicU64);

impl<'a> GaugeGuard<'a> {
    /// Increment `gauge` and return the guard that decrements it.
    pub(crate) fn new(gauge: &'a AtomicU64) -> Self {
        gauge.fetch_add(1, Ordering::Relaxed);
        GaugeGuard(gauge)
    }
}

impl Drop for GaugeGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
