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

    /// Returns the lookup with `f` applied to each found value.
    pub fn map<U>(self, f: impl FnMut(T) -> U) -> Lookup<U> {
        match self {
            Lookup::Found(v) => Lookup::Found(v.into_iter().map(f).collect()),
            Lookup::Absent => Lookup::Absent,
            Lookup::TempError(reason) => Lookup::TempError(reason),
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
mod resolver;
mod single;
mod stats;

use cache::*;
pub use client::*;
pub use pipeline::*;
pub use resolver::{RecordType, Resolver};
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
}

/// The loopback DoT resolver the one-shot and client tests share.
#[cfg(test)]
mod fixtures {
    use crate::testing;

    /// A local DoT resolver answering every query with one A record for
    /// 192.0.2.1, closing each connection after `close_after` queries.
    pub(crate) async fn mock_a(close_after: Option<u32>) -> testing::MockDot {
        testing::MockDot::spawn_with(
            |_| testing::MockAnswer::a("192.0.2.1".parse().unwrap()),
            close_after,
        )
        .await
    }
}
