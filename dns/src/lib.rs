//! DNS client: wire-format codec, DNS-over-TLS queries, and a shared
//! client with connection reuse and TTL-based result caching.
//!
//! Response parsing is total (bounds-checked everywhere): responses come
//! from the configured resolver, which may be buggy, spoofed, or
//! compromised — a malformed answer is an `Err`, never a panic.

use anyhow::{Context, Result, anyhow};
use rustls_pki_types::{CertificateDer, ServerName};
use serde::Serialize;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

/// The DNS protocol module: message/record codec and wire helpers.
pub mod proto;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
use crate::proto::{DnsMessage, DnsQuestion, DnsResourceRecord, Label, QType};

/// Why [`DnsClient::query`] got no response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// The name has no valid wire form (an empty label, a label over 63
    /// octets, or a name over 253). Refused before anything is sent;
    /// RFC 7208 §4.3 treats such a name like one that doesn't exist.
    InvalidName(proto::InvalidName),
    /// No reply within the per-query timeout.
    TimedOut,
    /// The resolver couldn't be consulted: connect failure, connection
    /// failure after the retry, or a protocol violation.
    Failed(String),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryError::InvalidName(e) => write!(f, "{e}"),
            QueryError::TimedOut => f.write_str("DNS query timed out"),
            QueryError::Failed(reason) => write!(f, "DNS query failed: {reason}"),
        }
    }
}

impl std::error::Error for QueryError {}

/// The outcome of looking a name up, with the three cases a caller must
/// tell apart to fail closed (see [`DnsClient::lookup`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup<T> {
    /// At least one answer of the wanted type.
    Found(Vec<T>),
    /// Definitely nothing: NXDOMAIN, an empty NOERROR answer (NODATA),
    /// no answer of the wanted type, or a name with no valid wire form.
    Absent,
    /// No definite answer: a failed or timed-out query, or a server
    /// error (SERVFAIL, REFUSED, ...). The caller must treat it as
    /// temporary, never as "absent".
    TempError(String),
}

impl<T> Lookup<T> {
    /// Classify the outcome of a query: `result` is what
    /// [`DnsClient::query`] returned, and `answer` picks the wanted values
    /// out of the answer records.
    pub fn from_query(
        result: std::result::Result<DnsMessage, QueryError>,
        answer: impl Fn(QType) -> Option<T>,
    ) -> Self {
        let resp = match result {
            Ok(resp) => resp,
            Err(QueryError::InvalidName(_)) => return Lookup::Absent,
            Err(e) => return Lookup::TempError(e.to_string()),
        };
        match resp.header.rcode {
            // NOERROR: answers, or NODATA.
            0 => {
                let found: Vec<T> = resp
                    .answers
                    .into_iter()
                    .filter_map(|a| answer(a.rdata))
                    .collect();
                if found.is_empty() {
                    Lookup::Absent
                } else {
                    Lookup::Found(found)
                }
            }
            // NXDOMAIN.
            3 => Lookup::Absent,
            code => Lookup::TempError(format!("DNS server answered rcode {code}")),
        }
    }

    /// Returns the found values, or an empty list when absent; `Err` with
    /// the reason for a temporary error. For callers that treat
    /// "nothing" and "absent" alike.
    ///
    /// # Errors
    ///
    /// [`Lookup::TempError`]'s reason.
    pub fn into_result(self) -> std::result::Result<Vec<T>, String> {
        match self {
            Lookup::Found(v) => Ok(v),
            Lookup::Absent => Ok(Vec::new()),
            Lookup::TempError(reason) => Err(reason),
        }
    }
}

/// Lock `mutex`, recovering the data if a previous holder panicked.
/// The tables guarded here stay consistent across a panic (every update
/// is a single insert/remove), and the guard types below lock in `Drop`,
/// where a second panic would abort the process.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The wire type of a pooled DNS-over-TLS connection.
type DotStream = TlsStream<TcpStream>;

mod cache;
mod client;
mod pipeline;
mod single;
mod stats;

use cache::*;
pub use client::*;
pub use pipeline::*;
pub use single::*;
pub use stats::*;

#[cfg(test)]
mod tests {
    use super::*;

    /// The one classification of query outcomes: answers are Found;
    /// NOERROR without wanted answers, NXDOMAIN and invalid names are
    /// Absent; every other rcode, a timeout and a failure are TempError.
    #[test]
    fn lookup_classifies_every_outcome() {
        let reply = |rcode: u8, answer: bool| {
            let mut m = DnsMessage::new(1, Vec::new());
            m.header.rcode = rcode;
            if answer {
                m.answers.push(DnsResourceRecord {
                    name: Label::new(String::new()),
                    record_type: 1,
                    record_class: 1,
                    ttl: 60,
                    rdlength: 4,
                    rdata: QType::A("192.0.2.1".parse().unwrap()),
                });
            }
            Ok(m)
        };
        let a = |q: QType| match q {
            QType::A(ip) => Some(ip),
            _ => None,
        };
        let txt = |q: QType| match q {
            QType::TXT(t) => Some(t),
            _ => None,
        };
        assert_eq!(
            Lookup::from_query(reply(0, true), a),
            Lookup::Found(vec!["192.0.2.1".parse().unwrap()])
        );
        assert_eq!(
            Lookup::from_query(reply(0, false), a),
            Lookup::Absent,
            "NODATA"
        );
        assert_eq!(
            Lookup::from_query(reply(0, true), txt),
            Lookup::Absent,
            "no answer of the type"
        );
        assert_eq!(
            Lookup::from_query(reply(3, false), a),
            Lookup::Absent,
            "NXDOMAIN"
        );
        for rcode in [1u8, 2, 4, 5] {
            assert!(
                matches!(
                    Lookup::from_query(reply(rcode, false), a),
                    Lookup::TempError(_)
                ),
                "rcode {rcode}"
            );
        }
        let invalid = proto::normalize_name("a..b").unwrap_err();
        assert_eq!(
            Lookup::from_query(Err(QueryError::InvalidName(invalid)), a),
            Lookup::Absent
        );
        assert!(matches!(
            Lookup::from_query(Err(QueryError::TimedOut), a),
            Lookup::TempError(_)
        ));
    }

    /// Build a response message in memory (no wire roundtrip needed
    /// for cache-semantics tests).
    fn response(
        rcode: u8,
        answers: Vec<(u32, QType)>,
        authorities: Vec<(u32, QType)>,
    ) -> DnsMessage {
        let record = |(ttl, rdata): (u32, QType)| DnsResourceRecord {
            name: Label::new(String::new()),
            record_type: 0,
            record_class: 1,
            ttl,
            rdlength: 0,
            rdata,
        };
        let mut msg = DnsMessage::new(1, vec![]);
        msg.header.rcode = rcode;
        msg.answers = answers.into_iter().map(record).collect();
        msg.authorities = authorities.into_iter().map(record).collect();
        msg
    }

    /// An A answer record fixture with the given TTL.
    fn a_record(ttl: u32) -> (u32, QType) {
        (ttl, QType::A("192.0.2.1".parse().unwrap()))
    }

    /// An SOA authority-record fixture with the given record TTL and
    /// MINIMUM field (the negative-TTL inputs).
    fn soa_record(ttl: u32, minimum: u32) -> (u32, QType) {
        (
            ttl,
            QType::SOA(
                Label::new(String::new()),
                Label::new(String::new()),
                1,
                2,
                3,
                4,
                minimum,
            ),
        )
    }

    /// Positive answers cache for the minimum record TTL.
    #[test]
    fn positive_ttl_is_the_minimum_answer_ttl() {
        let resp = response(0, vec![a_record(300), a_record(120)], vec![]);
        assert_eq!(cache_ttl(&resp), Some(Duration::from_secs(120)));
    }

    /// Very long TTLs are clamped to the one-hour cap.
    #[test]
    fn long_ttls_are_clamped() {
        let resp = response(0, vec![a_record(86_400)], vec![]);
        assert_eq!(cache_ttl(&resp), Some(Duration::from_secs(MAX_CACHE_TTL)));
    }

    /// NODATA and NXDOMAIN use the SOA-derived negative TTL
    /// (min of the SOA record TTL and the SOA MINIMUM field).
    #[test]
    fn negative_ttl_comes_from_the_soa() {
        let nodata = response(0, vec![], vec![soa_record(900, 60)]);
        assert_eq!(cache_ttl(&nodata), Some(Duration::from_secs(60)));

        let nxdomain = response(0x03, vec![], vec![soa_record(30, 900)]);
        assert_eq!(cache_ttl(&nxdomain), Some(Duration::from_secs(30)));
    }

    /// Without TTL information — no SOA for a negative answer, or a
    /// transient error code — the response is not cached.
    #[test]
    fn uncacheable_responses_have_no_ttl() {
        assert_eq!(cache_ttl(&response(0, vec![], vec![])), None);
        assert_eq!(cache_ttl(&response(0x03, vec![], vec![])), None);
        assert_eq!(
            cache_ttl(&response(0x02, vec![a_record(300)], vec![])),
            None
        );
    }

    /// Cache roundtrip: hits until expiry, gone after; zero-TTL
    /// responses are never cached.
    #[test]
    fn cache_hit_until_expiry() {
        let mut cache = DnsCache::default();
        let key: CacheKey = ("example.test".into(), 1);
        let now = Instant::now();

        cache.insert(key.clone(), &response(0, vec![a_record(50)], vec![]), now);
        assert!(cache.get(&key, now + Duration::from_secs(10)).is_some());
        assert!(cache.get(&key, now + Duration::from_secs(51)).is_none());

        // TTL 0: honored as not-cacheable.
        cache.insert(key.clone(), &response(0, vec![a_record(0)], vec![]), now);
        assert!(cache.get(&key, now).is_none());
    }

    /// The cache stays bounded: at capacity it drops everything rather
    /// than growing without limit under attacker-driven lookups.
    #[test]
    fn cache_is_bounded() {
        let mut cache = DnsCache::default();
        let now = Instant::now();
        for i in 0..MAX_CACHE_ENTRIES + 1 {
            let key: CacheKey = (format!("host{i}.test"), 1);
            cache.insert(key, &response(0, vec![a_record(300)], vec![]), now);
        }
        assert!(cache.entries.len() <= MAX_CACHE_ENTRIES);
    }

    // -- Integration: a real DoT server on loopback -------------------

    /// A local DoT resolver answering every query with one A record for
    /// 192.0.2.1, closing each connection after `close_after` queries.
    async fn mock_a(close_after: Option<u32>) -> testing::MockDot {
        testing::MockDot::spawn_with(
            |_| testing::MockAnswer::a("192.0.2.1".parse().unwrap()),
            close_after,
        )
        .await
    }

    /// A listener that accepts connections and never sends a byte (a
    /// stalled resolver). Returns its address.
    async fn spawn_silent_listener() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock); // keep it open, never answer
            }
        });
        addr
    }

    /// The one-shot DoT query answers through a real TLS exchange.
    #[tokio::test]
    async fn one_shot_tls_query_answers() {
        let mock = mock_a(None).await;
        let config = testing::client_config_trusting(&mock.cert);
        let resp = query_tls_at(mock.addr, config, "a.test", 1, 1, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(resp.answers[0].rdata, QType::A(_)));
        assert_eq!(mock.queries.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Against a resolver that never answers, both one-shot transports
    /// give up at their timeout instead of hanging: the TLS one during
    /// the handshake, the TCP one waiting for the response.
    #[tokio::test]
    async fn one_shot_queries_time_out() {
        let addr = spawn_silent_listener().await;
        let timeout = Duration::from_millis(200);

        let started = Instant::now();
        let err = query_tcp_at(addr, "a.test", 1, 1, timeout)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(3));

        let started = Instant::now();
        let err = query_tls_at(addr, default_client_config(), "a.test", 1, 1, timeout)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// `--resolver-ca`: extra roots are added to the
    /// public webpki set, never substituted for it, so public DoT
    /// resolvers keep verifying when a private CA is configured.
    #[test]
    fn extra_roots_are_added_to_the_public_roots() {
        let public = webpki_roots::TLS_SERVER_ROOTS.len();
        assert_eq!(root_store(&[]).unwrap().len(), public);

        let private = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
            .unwrap()
            .cert
            .der()
            .clone();
        assert_eq!(root_store(&[private]).unwrap().len(), public + 1);

        // Bytes that are not a certificate are refused, not ignored.
        let garbage = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        assert!(root_store(&[garbage]).is_err());
    }

    /// Names are checked against the RFC 1035 limits before they can be
    /// encoded or sent.
    #[test]
    fn name_limits() {
        use crate::proto::{check_name, normalize_name};
        let label = |n: usize| "a".repeat(n);

        assert!(check_name(&format!("{}.example.com", label(63))).is_ok());
        assert!(check_name(&format!("{}.example.com", label(64))).is_err());
        // 253 octets in text form is the longest valid name.
        let long = |total: usize| {
            let mut s = String::new();
            while s.len() + 2 <= total {
                s.push_str("a.");
            }
            s.push('a');
            s.truncate(total);
            s.trim_end_matches('.').to_string()
        };
        assert_eq!(long(253).len(), 253);
        assert!(check_name(&long(253)).is_ok());
        assert!(check_name(&format!("{}a.b", long(252))).is_err());
        for bad in ["a..b", ".a", "a.", ".."] {
            assert!(check_name(bad).is_err(), "{bad:?} must be refused");
        }
        // The root name is encodable, but never queried.
        assert!(check_name("").is_ok());
        assert!(normalize_name("").is_err());
        assert!(normalize_name(".").is_err());
        // One trailing dot and surrounding whitespace are normalized away.
        assert_eq!(normalize_name(" Example.COM. ").unwrap(), "Example.COM");
        assert!(normalize_name("example.com..").is_err());
        // The error message is bounded even for a huge name.
        let err = check_name(&label(10_000)).unwrap_err().to_string();
        assert!(err.len() < 200, "{err}");
    }

    /// The encoder refuses a label it can't represent instead of
    /// writing its length into the pointer/extended-label bits.
    #[test]
    fn encoder_refuses_oversized_labels() {
        let ok = Label::new(format!("{}.example.com", "a".repeat(63)));
        assert_eq!(ok.to_bytes().unwrap()[0], 63);
        for bad in [
            "a".repeat(64),
            "a".repeat(200),
            "a".repeat(300),
            "a..b".into(),
        ] {
            assert!(Label::new(bad.clone()).to_bytes().is_err(), "{bad:?}");
        }
        let question = DnsMessage::new(
            1,
            vec![DnsQuestion {
                name: Label::new("a".repeat(70)),
                record_type: 1,
                record_class: 1,
            }],
        );
        assert!(question.to_vec().is_err());
    }

    /// An invalid name is refused before anything touches the
    /// network: no capacity, no connection, an `InvalidName` error.
    #[tokio::test]
    async fn invalid_names_are_refused_without_a_query() {
        let client = DnsClient::with_timeout("127.0.0.1".parse().unwrap(), Duration::from_secs(30));
        let started = Instant::now();
        for bad in [
            format!("{}.example.com", "s".repeat(70)),
            "a..b.example".to_string(),
            String::new(),
        ] {
            let err = client.query(&bad, 16).await.unwrap_err();
            assert!(matches!(err, QueryError::InvalidName(_)), "{err}");
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        let stats = client.stats();
        assert_eq!(stats.connects, 0, "nothing may be sent for an invalid name");
        assert_eq!(stats.queries, 0);
    }

    /// The name is normalized once, so `a.test.` and `a.test` are one
    /// cache entry, and the trailing-dot form encodes correctly (not as an
    /// empty label).
    #[tokio::test]
    async fn trailing_dot_names_share_the_cache_entry() {
        use std::sync::atomic::Ordering;
        let mock = mock_a(None).await;
        let client = mock.client(Duration::from_secs(5));
        client.query("a.test.", 1).await.unwrap();
        client.query(" A.test ", 1).await.unwrap();
        assert_eq!(mock.queries.load(Ordering::SeqCst), 1);
        assert_eq!(client.stats().cache_hits, 1);
    }

    /// A resolver with a private (here self-signed) certificate is
    /// refused by default and trusted once its CA is added.
    #[tokio::test]
    async fn extra_root_trusts_a_private_resolver() {
        let mock = mock_a(None).await;
        let endpoint = mock.endpoint();
        let client = |config| {
            DnsClient::with_config(
                "127.0.0.1".parse().unwrap(),
                config,
                Duration::from_secs(5),
                Some(endpoint.clone()),
            )
        };

        // Public roots only: the private certificate does not verify.
        let err = client(default_client_config())
            .query("a.test", 1)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("TLS handshake"),
            "expected a TLS verification failure, got {err:#}"
        );

        // With the CA added, the same resolver is trusted.
        let trusted = client(default_client_config())
            .with_extra_roots(std::slice::from_ref(&mock.cert))
            .unwrap();
        let resp = trusted.query("a.test", 1).await.unwrap();
        assert!(matches!(
            resp.answers.first().map(|a| &a.rdata),
            Some(QType::A(_))
        ));
    }

    /// Reuse and caching against a real DoT endpoint: repeated
    /// identical queries hit the cache (no wire query), distinct
    /// queries reuse one connection, and a server-dropped connection
    /// is transparently re-established with the query retried.
    #[tokio::test]
    async fn reuses_connections_and_caches_results() {
        use std::sync::atomic::Ordering;

        let mock = mock_a(Some(2)).await;
        let client = mock.client(Duration::from_secs(5));

        // First query: one connection, one wire query.
        let answer = client.query("a.test", 1).await.unwrap();
        assert_eq!(mock.connections.load(Ordering::SeqCst), 1);
        assert_eq!(mock.queries.load(Ordering::SeqCst), 1);
        assert!(
            matches!(answer.answers.first().map(|a| &a.rdata), Some(QType::A(_))),
            "expected an A answer"
        );

        // Identical query: served from the cache, nothing on the wire.
        client.query("a.test", 1).await.unwrap();
        assert_eq!(mock.queries.load(Ordering::SeqCst), 1);

        // Distinct query: same connection (no new handshake).
        client.query("b.test", 1).await.unwrap();
        assert_eq!(mock.connections.load(Ordering::SeqCst), 1);
        assert_eq!(mock.queries.load(Ordering::SeqCst), 2);

        // The server drops the connection after the second query; the
        // next query must transparently reconnect and succeed.
        client.query("c.test", 1).await.unwrap();
        assert_eq!(mock.connections.load(Ordering::SeqCst), 2);
        assert_eq!(mock.queries.load(Ordering::SeqCst), 3);

        // And the new connection is itself reused.
        client.query("d.test", 1).await.unwrap();
        assert_eq!(mock.connections.load(Ordering::SeqCst), 2);
        assert_eq!(mock.queries.load(Ordering::SeqCst), 4);

        // Metrics mirror what happened: 5 queries, 1 cache hit, 2
        // connections, 4 answered exchanges, nothing left in flight. The
        // reader task normally sees the server's close as EOF before
        // c.test is sent, so c.test reconnects without a failed attempt;
        // if c.test wins that race it fails once and retries. Either way
        // at most one attempt fails.
        let stats = client.stats();
        assert!(stats.exchange_errors <= 1, "{stats:?}");
        assert_eq!(
            stats,
            DnsStatsSnapshot {
                queries: 5,
                cache_hits: 1,
                connects: 2,
                connect_failures: 0,
                exchanges_ok: 4,
                exchange_errors: stats.exchange_errors,
                timeouts: 0,
                late_replies: 0,
                waits: 0,
                wait_total_us: 0,
                wait_max_us: 0,
                waiting: 0,
                in_flight: 0,
                peak_in_flight: 1,
            }
        );
    }

    /// A slow lookup (e.g. an attacker-published
    /// record whose authoritative server never answers) must not stall
    /// unrelated lookups. The mock answers names starting with "slow"
    /// after 1.5 s and everything else immediately; a fast query issued
    /// while the slow one is in flight completes on another pooled
    /// connection without waiting.
    #[tokio::test]
    async fn slow_lookup_does_not_block_other_lookups() {
        let (acceptor, cert_der) = testing::self_signed_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    while let Ok(len) = tls.read_u16().await {
                        let mut buf = vec![0; usize::from(len)];
                        if tls.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        let Ok((_, query)) = DnsMessage::from_bytes(&buf) else {
                            return;
                        };
                        let name: String = query
                            .questions
                            .first()
                            .map(|q| String::from(&q.name))
                            .unwrap_or_default();
                        if name.starts_with("slow") {
                            tokio::time::sleep(Duration::from_millis(1500)).await;
                        }
                        let mut resp =
                            DnsMessage::new(query.header.transaction_id, query.questions.clone());
                        resp.header.qr = 1;
                        let bytes = resp.to_vec().unwrap();
                        if tls.write_u16(bytes.len() as u16).await.is_err()
                            || tls.write_all(&bytes).await.is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });

        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let client = Arc::new(DnsClient::with_config(
            "127.0.0.1".parse().unwrap(),
            config,
            Duration::from_secs(5),
            Some(format!("127.0.0.1:{}", addr.port())),
        ));

        let slow = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.query("slow.test", 1).await }
        });
        // Let the slow query take its connection first.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(1000),
            "fast lookup waited {:?} behind the slow one",
            started.elapsed()
        );
        slow.await.unwrap().unwrap();

        // Both queries were in flight at once; nothing is left over.
        let stats = client.stats();
        assert_eq!(stats.peak_in_flight, 2);
        assert_eq!(stats.in_flight, 0);
        assert_eq!(stats.waiting, 0);
        assert_eq!(stats.waits, 0, "a free slot existed, so nobody waited");
        client.reset_peaks();
        assert_eq!(client.stats().peak_in_flight, 0);

        // Cancellation: a query whose future is dropped mid-exchange must
        // not leave the in-flight gauge raised (the gauges use drop
        // guards).
        let cancelled = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.query("slow2.test", 1).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.stats().in_flight, 1);
        cancelled.abort();
        let _ = cancelled.await;
        assert_eq!(client.stats().in_flight, 0);
    }

    // -- Pipelining --------------------------------------------------

    /// A pipelining-capable mock DoT resolver.
    struct Mock {
        addr: std::net::SocketAddr,
        cert: rustls_pki_types::CertificateDer<'static>,
        conns: Arc<std::sync::atomic::AtomicU32>,
        queries: Arc<std::sync::atomic::AtomicU32>,
    }

    /// How the mock answers.
    #[derive(Clone, Copy)]
    enum MockMode {
        /// Every query is answered concurrently after `delay_for(name)`,
        /// so replies come back in completion order, not query order.
        Concurrent(fn(&str) -> Duration),
        /// Like `Concurrent` (no delay), except the first connection
        /// reads this many queries and then closes without answering.
        CloseFirstAfter(u32),
        /// Read this many queries, then answer them all in reverse order
        /// in a single write (several replies arrive in one read).
        ReverseBatch(usize),
    }

    /// A response to `query`: one A record (192.0.2.1) with TTL 0, so
    /// nothing is cached and repeated names reach the mock.
    fn mock_answer(query: &DnsMessage) -> Vec<u8> {
        let mut resp = DnsMessage::new(query.header.transaction_id, query.questions.clone());
        resp.header.qr = 1;
        resp.answers.push(DnsResourceRecord {
            name: Label::new(String::new()),
            record_type: 1,
            record_class: 1,
            ttl: 0,
            rdlength: 4,
            rdata: QType::A("192.0.2.1".parse().unwrap()),
        });
        let bytes = resp.to_vec().unwrap();
        let mut frame = (bytes.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&bytes);
        frame
    }

    async fn spawn_mock(mode: MockMode) -> Mock {
        use std::sync::atomic::{AtomicU32, Ordering};

        let (acceptor, cert_der) = testing::self_signed_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicU32::new(0));
        let queries = Arc::new(AtomicU32::new(0));

        let (conns_task, queries_task) = (Arc::clone(&conns), Arc::clone(&queries));
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let conn_number = conns_task.fetch_add(1, Ordering::SeqCst) + 1;
                let acceptor = acceptor.clone();
                let queries = Arc::clone(&queries_task);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    let (mut rd, mut wr) = tokio::io::split(tls);
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let writer = tokio::spawn(async move {
                        while let Some(frame) = rx.recv().await {
                            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                                return;
                            }
                        }
                    });
                    let mut batch: Vec<DnsMessage> = Vec::new();
                    let mut read_on_conn = 0u32;
                    while let Ok(len) = rd.read_u16().await {
                        let mut buf = vec![0; usize::from(len)];
                        if rd.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        let Ok((_, query)) = DnsMessage::from_bytes(&buf) else {
                            break;
                        };
                        queries.fetch_add(1, Ordering::SeqCst);
                        read_on_conn += 1;
                        match mode {
                            MockMode::Concurrent(delay_for) => {
                                let name = String::from(&query.questions[0].name);
                                let tx = tx.clone();
                                tokio::spawn(async move {
                                    tokio::time::sleep(delay_for(&name)).await;
                                    let _ = tx.send(mock_answer(&query));
                                });
                            }
                            MockMode::CloseFirstAfter(n) => {
                                if conn_number == 1 {
                                    if read_on_conn >= n {
                                        // Close with every query unanswered.
                                        writer.abort();
                                        return;
                                    }
                                } else {
                                    let _ = tx.send(mock_answer(&query));
                                }
                            }
                            MockMode::ReverseBatch(n) => {
                                batch.push(query);
                                if batch.len() == n {
                                    let mut all = Vec::new();
                                    for q in batch.drain(..).rev() {
                                        all.extend(mock_answer(&q));
                                    }
                                    let _ = tx.send(all);
                                }
                            }
                        }
                    }
                });
            }
        });
        Mock {
            addr,
            cert: cert_der,
            conns,
            queries,
        }
    }

    /// A client trusting `mock`'s certificate and dialing its port.
    fn mock_client(mock: &Mock, timeout: Duration) -> DnsClient {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(mock.cert.clone()).unwrap();
        let config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        DnsClient::with_config(
            "127.0.0.1".parse().unwrap(),
            config,
            timeout,
            Some(format!("127.0.0.1:{}", mock.addr.port())),
        )
    }

    /// Names starting with "slow" answer after 1.5 s; "late" after 800 ms.
    fn slow_names(name: &str) -> Duration {
        if name.starts_with("slow") {
            Duration::from_millis(1500)
        } else if name.starts_with("late") {
            Duration::from_millis(800)
        } else {
            Duration::ZERO
        }
    }

    /// Several queries on ONE connection; the resolver answers them in
    /// reverse order, all in a single write. Every query gets its own
    /// answer (matched by ID and question), on one connection.
    #[tokio::test]
    async fn out_of_order_replies_in_one_read_are_matched() {
        let mock = spawn_mock(MockMode::ReverseBatch(3)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let mut tasks = Vec::new();
        for name in ["one.test", "two.test", "three.test"] {
            let client = Arc::clone(&client);
            tasks.push(tokio::spawn(async move {
                let resp = client.query(name, 1).await.unwrap();
                String::from(&resp.questions[0].name)
            }));
        }
        for (task, name) in tasks
            .into_iter()
            .zip(["one.test", "two.test", "three.test"])
        {
            assert_eq!(task.await.unwrap(), name, "each query gets its own answer");
        }
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(
            mock.conns.load(SeqCst),
            1,
            "all three shared one connection"
        );
        assert_eq!(client.stats().exchanges_ok, 3);
    }

    /// With a single connection, a fast query sent while a slow one is
    /// pending completes first (it is not queued behind it).
    #[tokio::test]
    async fn fast_query_overtakes_slow_one_on_the_same_connection() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let slow = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.query("slow.test", 1).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fast query waited {:?}",
            started.elapsed()
        );
        slow.await.unwrap().unwrap();
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(mock.conns.load(SeqCst), 1);
        assert_eq!(client.stats().peak_in_flight, 2);
    }

    /// A query that times out abandons its ID; the connection stays up,
    /// the next query uses it, and the late reply is discarded.
    #[tokio::test]
    async fn timeout_keeps_the_connection_and_discards_the_late_reply() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = mock_client(&mock, Duration::from_millis(300)).with_connections(1);

        let err = client.query("late.test", 1).await.unwrap_err();
        assert_eq!(err, QueryError::TimedOut);
        client.query("fast.test", 1).await.unwrap();

        // The late reply arrives ~800 ms after it was sent.
        tokio::time::sleep(Duration::from_millis(700)).await;
        client.query("fast2.test", 1).await.unwrap();

        use std::sync::atomic::Ordering::SeqCst;
        let stats = client.stats();
        assert_eq!(
            mock.conns.load(SeqCst),
            1,
            "the timeout did not cost a reconnect"
        );
        assert_eq!(stats.connects, 1);
        assert_eq!(stats.timeouts, 1);
        assert_eq!(stats.late_replies, 1);
        assert_eq!(stats.exchange_errors, 0);
        assert_eq!(stats.exchanges_ok, 2);
    }

    /// The resolver closes a connection with several queries pending:
    /// every waiter fails and retries once on a new connection, and all
    /// of them succeed.
    #[tokio::test]
    async fn connection_close_retries_every_pending_query() {
        let mock = spawn_mock(MockMode::CloseFirstAfter(3)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let mut tasks = Vec::new();
        for name in ["a.test", "b.test", "c.test"] {
            let client = Arc::clone(&client);
            tasks.push(tokio::spawn(async move { client.query(name, 1).await }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        use std::sync::atomic::Ordering::SeqCst;
        let stats = client.stats();
        assert_eq!(mock.conns.load(SeqCst), 2);
        assert_eq!(mock.queries.load(SeqCst), 6, "3 unanswered + 3 retried");
        assert_eq!(stats.exchange_errors, 3);
        assert_eq!(stats.exchanges_ok, 3);
    }

    /// Back-pressure: with every connection at its in-flight limit, a
    /// further query waits for capacity (and is counted as a wait)
    /// instead of exceeding the limit.
    #[tokio::test]
    async fn in_flight_limit_applies_back_pressure() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(
            mock_client(&mock, Duration::from_secs(5))
                .with_connections(1)
                .with_max_in_flight(2),
        );
        let mut slow = Vec::new();
        for i in 0..2 {
            let client = Arc::clone(&client);
            slow.push(tokio::spawn(async move {
                client.query(&format!("slow{i}.test"), 1).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.stats().in_flight, 2);

        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(1000),
            "the third query should wait for capacity, waited {waited:?}"
        );
        for task in slow {
            task.await.unwrap().unwrap();
        }
        let stats = client.stats();
        assert_eq!(stats.waits, 1);
        assert_eq!(stats.peak_in_flight, 2, "the limit was never exceeded");
        assert_eq!(stats.waiting, 0);
    }

    /// A cancelled query frees its capacity, its slot load, and its
    /// in-flight table entry; its eventual reply is discarded as late.
    #[tokio::test]
    async fn cancelled_query_frees_its_in_flight_entry() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let cancelled = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.query("slow.test", 1).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.stats().in_flight, 1);
        cancelled.abort();
        let _ = cancelled.await;

        let stats = client.stats();
        assert_eq!(stats.in_flight, 0);
        assert_eq!(client.slots[0].load.load(Ordering::Relaxed), 0);
        let pipeline = client.slots[0].conn.lock().await.clone().unwrap();
        assert!(lock(&pipeline.shared.table).queries.is_empty());
        assert_eq!(
            client.capacity.available_permits(),
            client.max_in_flight(),
            "capacity returned"
        );

        // The slow reply still arrives and is discarded; the connection
        // stays usable.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        client.query("fast.test", 1).await.unwrap();
        assert_eq!(client.stats().late_replies, 1);
        assert!(!pipeline.is_closed());
    }

    /// 20 slow lookups in flight leave a fast lookup unaffected at the
    /// default configuration. (A connection pool without pipelining fails
    /// this: a handful of slow lookups would stall every other one.)
    #[tokio::test]
    async fn many_slow_lookups_do_not_stall_others() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)));
        let mut slow = Vec::new();
        for i in 0..20 {
            let client = Arc::clone(&client);
            slow.push(tokio::spawn(async move {
                client.query(&format!("slow{i}.test"), 1).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(client.stats().in_flight, 20);

        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fast lookup waited {:?} behind 20 slow ones",
            started.elapsed()
        );
        for task in slow {
            task.await.unwrap().unwrap();
        }
        use std::sync::atomic::Ordering::SeqCst;
        assert!(mock.conns.load(SeqCst) <= DEFAULT_CONNECTIONS as u32);
        assert_eq!(client.stats().waits, 0);
    }
}
