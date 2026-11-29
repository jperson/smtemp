//! The pooled client: a few pipelined connections, an in-flight limit,
//! and the cache.

use super::*;

/// One connection slot: the current pipelined connection (if any) and
/// how many queries are assigned to it.
#[derive(Debug, Default)]
pub(crate) struct Slot {
    /// Locked only to reuse or (re)establish the connection, so queries
    /// arriving while it connects wait for that one handshake rather
    /// than each opening their own.
    pub(crate) conn: AsyncMutex<Option<Arc<Pipeline>>>,
    /// Queries currently assigned to this slot (bounded by the client's
    /// in-flight limit).
    pub(crate) load: AtomicUsize,
}

/// A query's claim on a slot; releases its share of the slot's load when
/// dropped (including on cancellation).
struct SlotClaim<'a> {
    /// The claimed slot.
    slot: &'a Slot,
}

impl Drop for SlotClaim<'_> {
    fn drop(&mut self) {
        self.slot.load.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A shared DNS-over-TLS client: a few lazily-established, **pipelined**
/// TLS connections, plus a TTL-based result cache shared
/// by every consumer (SPF, DKIM, DMARC).
///
/// Each connection carries up to [`DnsClient::max_in_flight`] queries at
/// once; a query goes to the least-loaded connection (ties prefer the
/// lowest slot, so a quiet server keeps one warm connection), and when
/// every connection is at its limit it waits for capacity. A slow lookup
/// therefore occupies one in-flight entry, not a whole connection.
///
/// A query that times out simply abandons its transaction ID — the
/// connection stays usable and a late reply is discarded. A connection
/// that fails (EOF, I/O error, malformed or invalid response) fails all
/// of its waiting queries, which retry once on a fresh connection.
#[derive(Debug)]
pub struct DnsClient {
    /// The resolver address (DNS-over-TLS on port 853).
    server: Ipv4Addr,
    /// Per-query timeout (and the connect timeout).
    timeout: Duration,
    /// TLS configuration (webpki roots in production; a test root for
    /// the mock-server integration tests).
    config: Arc<ClientConfig>,
    /// Endpoint override (mock DoT server on an ephemeral port);
    /// production always derives `server:853`.
    endpoint: Option<String>,
    /// Validated responses keyed by (qname, qtype).
    cache: Mutex<DnsCache>,
    /// The connection slots.
    pub(crate) slots: Vec<Slot>,
    /// Queries allowed in flight per connection.
    max_in_flight: usize,
    /// Client-wide capacity: `slots × max_in_flight` permits. A query
    /// holds one for its whole lifetime, which bounds every slot's load.
    pub(crate) capacity: Semaphore,
    /// Source of [`PendingQuery::token`]s.
    next_token: AtomicU64,
    /// Metrics (see [`DnsClient::stats`]).
    stats: Arc<DnsStats>,
}

impl DnsClient {
    /// A client for `server` with the default 5-second per-query
    /// timeout, [`DEFAULT_CONNECTIONS`] connections and
    /// [`DEFAULT_MAX_IN_FLIGHT`] queries in flight per connection.
    pub fn new(server: Ipv4Addr) -> Self {
        DnsClient::with_timeout(server, Duration::from_secs(5))
    }

    /// A client for `server` like [`DnsClient::new`], but with the
    /// per-query (and connect) timeout `timeout`.
    pub fn with_timeout(server: Ipv4Addr, timeout: Duration) -> Self {
        DnsClient::with_config(server, default_client_config(), timeout, None)
    }

    /// A client for `server` with the TLS configuration `config`, the
    /// per-query timeout `timeout`, and an optional `endpoint` (`host:port`)
    /// to dial instead of `server:853`. Uses the default connection and
    /// in-flight limits.
    ///
    /// Test seam: a mock DoT server runs on an ephemeral port with a
    /// private trust root, so tests inject both. Production code should
    /// use [`DnsClient::new`]/[`DnsClient::with_timeout`].
    pub fn with_config(
        server: Ipv4Addr,
        config: Arc<ClientConfig>,
        timeout: Duration,
        endpoint: Option<String>,
    ) -> Self {
        DnsClient {
            server,
            timeout,
            config,
            endpoint,
            cache: Mutex::new(DnsCache::default()),
            slots: (0..DEFAULT_CONNECTIONS).map(|_| Slot::default()).collect(),
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            capacity: Semaphore::new(DEFAULT_CONNECTIONS * DEFAULT_MAX_IN_FLIGHT),
            next_token: AtomicU64::new(0),
            stats: Arc::new(DnsStats::default()),
        }
    }

    /// Also trust `roots` when verifying the resolver's certificate, so a
    /// local resolver with a private or self-signed certificate can be
    /// used (`--resolver-ca`). Call before the first query.
    ///
    /// The roots are **added** to the public webpki roots, not substituted
    /// for them, so public DoT resolvers keep working. They apply only to
    /// this DNS client. The certificate is still checked against the
    /// resolver's IP address, so it must carry that address as an IP
    /// subject alternative name. This replaces any TLS configuration given
    /// to [`DnsClient::with_config`].
    ///
    /// Returns the reconfigured client.
    ///
    /// # Errors
    ///
    /// A certificate is not a usable trust anchor.
    pub fn with_extra_roots(mut self, roots: &[CertificateDer<'static>]) -> Result<Self> {
        self.config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store(roots)?)
                .with_no_client_auth(),
        );
        Ok(self)
    }

    /// Use `connections` pipelined connections (clamped to
    /// `1..=`[`MAX_CONNECTIONS`]). Call before the first query.
    pub fn with_connections(mut self, connections: usize) -> Self {
        let connections = connections.clamp(1, MAX_CONNECTIONS);
        self.slots = (0..connections).map(|_| Slot::default()).collect();
        self.capacity = Semaphore::new(connections * self.max_in_flight);
        self
    }

    /// Allow `max_in_flight` queries in flight per connection (at least
    /// 1). Call before the first query.
    pub fn with_max_in_flight(mut self, max_in_flight: usize) -> Self {
        self.max_in_flight = max_in_flight.max(1);
        self.capacity = Semaphore::new(self.slots.len() * self.max_in_flight);
        self
    }

    /// Returns the number of connection slots.
    pub fn connections(&self) -> usize {
        self.slots.len()
    }

    /// Returns the per-connection in-flight limit.
    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight
    }

    /// Returns a snapshot of this client's metrics.
    pub fn stats(&self) -> DnsStatsSnapshot {
        let s = &self.stats;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        DnsStatsSnapshot {
            queries: get(&s.queries),
            cache_hits: get(&s.cache_hits),
            connects: get(&s.connects),
            connect_failures: get(&s.connect_failures),
            exchanges_ok: get(&s.exchanges_ok),
            exchange_errors: get(&s.exchange_errors),
            timeouts: get(&s.timeouts),
            late_replies: get(&s.late_replies),
            waits: get(&s.waits),
            wait_total_us: get(&s.wait_total_us),
            wait_max_us: get(&s.wait_max_us),
            waiting: get(&s.waiting),
            in_flight: get(&s.in_flight),
            peak_in_flight: get(&s.peak_in_flight),
        }
    }

    /// Reset the peak values (`wait_max_us`, `peak_in_flight`) so the
    /// next [`DnsClient::stats`] reports peaks for the new interval. The
    /// peak in-flight count restarts from the current in-flight count.
    pub fn reset_peaks(&self) {
        let s = &self.stats;
        s.wait_max_us.store(0, Ordering::Relaxed);
        s.peak_in_flight
            .store(s.in_flight.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// Query `domain` for record type `qtype` (class IN) over
    /// DNS-over-TLS.
    ///
    /// Cache hits (a prior validated response for the same lowercase
    /// qname and qtype whose TTL has not expired) are returned without
    /// touching a connection. A miss takes a unit of client capacity
    /// (waiting if every connection is at its in-flight limit), claims
    /// the least-loaded connection slot, and is pipelined on that
    /// connection. A connection-level failure retries exactly once on a
    /// fresh connection; a timeout abandons the query without harming the
    /// connection.
    ///
    /// Surrounding whitespace and one trailing dot are removed from
    /// `domain` first, so the cache key and the name sent are identical.
    ///
    /// Returns a validated response (ID, QR, question echo, EDNS0
    /// conformance), possibly from the cache and possibly carrying a
    /// non-zero error rcode, which callers map to their own semantics.
    ///
    /// # Errors
    ///
    /// The resolver could not be consulted: connect failure, connection
    /// failure after the retry, protocol violation, or the per-query
    /// timeout elapsing. A name with no valid wire form (an empty label,
    /// a label over 63 octets, or a name over 253) is refused **before**
    /// anything is sent, with an [`InvalidName`](crate::proto::InvalidName)
    /// error ([`QueryError::InvalidName`]). Such names are attacker-reachable
    /// (SPF records, DKIM `d=`/`s=`), and public resolvers silently drop
    /// the malformed query, so sending one would cost the full timeout.
    pub async fn query(
        &self,
        domain: &str,
        qtype: u16,
    ) -> std::result::Result<DnsMessage, QueryError> {
        let domain = proto::normalize_name(domain).map_err(QueryError::InvalidName)?;
        let stats = &self.stats;
        stats.queries.fetch_add(1, Ordering::Relaxed);
        let key = (domain.to_ascii_lowercase(), qtype);
        if let Some(hit) = lock(&self.cache).get(&key, Instant::now()) {
            stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(hit);
        }

        // Capacity: one permit per in-flight query, client-wide. Held for
        // the query's whole lifetime (and released on cancellation).
        let _permit = match self.capacity.try_acquire() {
            Ok(permit) => permit,
            Err(_) => {
                stats.waits.fetch_add(1, Ordering::Relaxed);
                let _waiting = GaugeGuard::new(&stats.waiting);
                let started = Instant::now();
                let permit = self
                    .capacity
                    .acquire()
                    .await
                    .expect("the capacity semaphore is never closed");
                let waited = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                stats.wait_total_us.fetch_add(waited, Ordering::Relaxed);
                stats.wait_max_us.fetch_max(waited, Ordering::Relaxed);
                permit
            }
        };
        let _in_flight = GaugeGuard::new(&stats.in_flight);
        stats
            .peak_in_flight
            .fetch_max(stats.in_flight.load(Ordering::Relaxed), Ordering::Relaxed);

        let claim = self.claim_slot().await;
        for attempt in 0..2 {
            let failed = |e: anyhow::Error| QueryError::Failed(format!("{e:#}"));
            let pipeline = self.get_or_connect(claim.slot).await.map_err(failed)?;
            let token = self.next_token.fetch_add(1, Ordering::Relaxed);
            let reason = match pipeline.submit(domain, qtype, token).map_err(failed)? {
                None => "DNS connection closed".to_string(),
                Some((reply, _pending)) => match tokio::time::timeout(self.timeout, reply).await {
                    Ok(Ok(Outcome::Response(resp))) => {
                        stats.exchanges_ok.fetch_add(1, Ordering::Relaxed);
                        lock(&self.cache).insert(key, &resp, Instant::now());
                        return Ok(resp);
                    }
                    Ok(Ok(Outcome::Failed(reason))) => reason,
                    Ok(Err(_)) => "DNS connection closed".to_string(),
                    // Abandon this transaction ID; the connection stays
                    // usable and a late reply is discarded.
                    Err(_) => {
                        stats.timeouts.fetch_add(1, Ordering::Relaxed);
                        return Err(QueryError::TimedOut);
                    }
                },
            };
            // Connection-level failure: retry once on a fresh connection
            // (the slot replaces a closed connection on the next use).
            stats.exchange_errors.fetch_add(1, Ordering::Relaxed);
            if attempt == 1 {
                return Err(QueryError::Failed(reason));
            }
        }
        unreachable!("the second attempt always returns")
    }

    /// Look up `domain` (type `qtype`) and classify the outcome (see
    /// [`Lookup::from_query`]): `answer` picks the wanted values out of the
    /// answer records. This is the one place where rcodes and errors
    /// become found / absent / temporary.
    pub async fn lookup<T>(
        &self,
        domain: &str,
        qtype: u16,
        answer: impl Fn(QType) -> Option<T>,
    ) -> Lookup<T> {
        Lookup::from_query(self.query(domain, qtype).await, answer)
    }

    /// Claim the least-loaded slot (ties: the lowest index); the returned
    /// claim releases its load when dropped. The caller
    /// holds a capacity permit, so some slot is below the in-flight
    /// limit; a claim that loses a race to a full slot is rolled back
    /// and retried.
    async fn claim_slot(&self) -> SlotClaim<'_> {
        loop {
            let slot = self
                .slots
                .iter()
                .min_by_key(|slot| slot.load.load(Ordering::Relaxed))
                .expect("a client always has at least one slot");
            if slot.load.fetch_add(1, Ordering::Relaxed) < self.max_in_flight {
                return SlotClaim { slot };
            }
            slot.load.fetch_sub(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    }

    /// Returns `slot`'s open connection, or a newly established one if it
    /// has none or its connection has closed.
    ///
    /// The connect (TCP + TLS handshake) is bounded like a query: a
    /// black-holed resolver must not hold the slot for the kernel's
    /// connect timeout.
    ///
    /// # Errors
    ///
    /// Connecting fails or exceeds the timeout.
    async fn get_or_connect(&self, slot: &Slot) -> Result<Arc<Pipeline>> {
        let mut conn = slot.conn.lock().await;
        if let Some(pipeline) = conn.as_ref()
            && !pipeline.is_closed()
        {
            return Ok(Arc::clone(pipeline));
        }
        // Drop a closed connection now; its tasks stop once the queries
        // still holding it finish.
        *conn = None;
        let stats = &self.stats;
        stats.connects.fetch_add(1, Ordering::Relaxed);
        match tokio::time::timeout(self.timeout, connect(&self.endpoint_str(), &self.config)).await
        {
            Ok(Ok(stream)) => {
                let pipeline = Arc::new(Pipeline::start(stream, Arc::clone(&self.stats)));
                *conn = Some(Arc::clone(&pipeline));
                Ok(pipeline)
            }
            Ok(Err(e)) => {
                stats.connect_failures.fetch_add(1, Ordering::Relaxed);
                Err(e.context("DNS query failed"))
            }
            Err(_) => {
                stats.connect_failures.fetch_add(1, Ordering::Relaxed);
                stats.timeouts.fetch_add(1, Ordering::Relaxed);
                Err(anyhow!("DNS connect timed out"))
            }
        }
    }

    /// The connect endpoint: `server:853`, or the test override.
    ///
    /// Returns the `ip:port` string the client dials.
    fn endpoint_str(&self) -> String {
        self.endpoint
            .clone()
            .unwrap_or_else(|| format!("{}:853", self.server))
    }
}

/// The default TLS client configuration.
///
/// Returns a configuration trusting the webpki root store with no
/// client authentication. Built once per client rather than per query:
/// loading the root store is expensive.
pub(crate) fn default_client_config() -> Arc<ClientConfig> {
    let root_cert_store = root_store(&[]).expect("no extra roots to reject");
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_cert_store)
            .with_no_client_auth(),
    )
}

/// The resolver trust store: the public webpki roots **plus** `extra`.
///
/// The extra roots are added, never substituted, so a client configured
/// with a private CA for a local resolver still verifies public DoT
/// resolvers (1.1.1.1, 9.9.9.9, ...).
///
/// # Errors
///
/// An extra certificate is not a usable trust anchor (for example, not
/// DER-encoded X.509).
pub(crate) fn root_store(extra: &[CertificateDer<'static>]) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for (i, cert) in extra.iter().enumerate() {
        store
            .add(cert.clone())
            .with_context(|| format!("resolver CA certificate #{} is not a usable root", i + 1))?;
    }
    Ok(store)
}

/// Establish a DNS-over-TLS connection to `endpoint` (`host:port`) with
/// the TLS configuration `config`.
///
/// Returns the stream once the TCP connection is up and the TLS
/// handshake has completed (the server name for SNI and verification
/// is the endpoint's host part).
///
/// # Errors
///
/// The TCP connect (the error names the endpoint), the host part as a
/// server name, or the TLS handshake fails.
async fn connect(endpoint: &str, config: &Arc<ClientConfig>) -> Result<DotStream> {
    let stream = TcpStream::connect(endpoint)
        .await
        .with_context(|| format!("cannot connect to DNS resolver at {endpoint}"))?;
    let connector = TlsConnector::from(Arc::clone(config));
    let host = endpoint
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(endpoint);
    let dnsname = ServerName::try_from(host.to_string())
        .context("invalid resolver hostname")?
        .to_owned();
    connector
        .connect(dnsname, stream)
        .await
        .context("TLS handshake with DNS resolver failed")
}
