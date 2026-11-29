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
mod tests;
