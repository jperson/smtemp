//! Per-source-IP limits on the work a session can cause.
//!
//! The [`DnsLimiter`] bounds concurrent **DNS-backed evaluations** (SPF
//! for HELO and MAIL FROM, DKIM + DMARC at end-of-data). Every session
//! shares one resolver client, so without it a client could publish
//! records whose authoritative servers never answer and fill the client's
//! in-flight capacity with its own slow lookups. [`ProbeLimits`] bounds
//! refused recipients (address probing) and [`FailureLimiter`] failed
//! AUTH attempts.
//!
//! (Connection admission, the per-IP concurrency and rate limits applied
//! in the accept loop before any session exists, is the server's:
//! `mailserv`'s `admission` module.)

mod dns;
mod failure;
mod probe;

pub use dns::{DEFAULT_DNS_PER_IP, DNS_LIMIT_WAIT, DnsBusy, DnsLimitStats, DnsLimiter, DnsPermit};
pub use failure::{AUTH_FAILURE_WINDOW, AUTH_FAILURES_PER_IP, FailureLimiter};
pub use probe::{
    DEFAULT_REFUSED_RCPT_PER_IP, DEFAULT_REFUSED_RCPT_PER_SESSION, ProbeLimits, RCPT_REFUSAL_WINDOW,
};
