//! The lookups mail checks and delivery need, as a trait: [`Resolver`],
//! implemented here for [`DnsClient`] and by fixtures in tests.
//!
//! SPF, DMARC and DKIM are generic over it, so their tests run on
//! recorded answers instead of a live resolver, and outbound delivery can
//! use the same seam for MX and address lookups.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::proto::QType;
use crate::{DnsClient, Lookup};

/// The record types the lookups query, with their wire codes
/// (RFC 1035 §3.2.2, RFC 3596 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    /// IPv4 address (1).
    A,
    /// Reverse-lookup pointer (12).
    Ptr,
    /// Mail exchange (15).
    Mx,
    /// Text (16).
    Txt,
    /// IPv6 address (28).
    Aaaa,
}

impl RecordType {
    /// Returns the wire code of this type.
    pub const fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Ptr => 12,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
        }
    }
}

/// The DNS lookups SPF, DMARC and DKIM need (and outbound delivery: MX,
/// then the exchanges' addresses).
///
/// Every lookup has three outcomes ([`Lookup`]): found, absent (NXDOMAIN,
/// no records of the type, or a name with no valid wire form) and a
/// temporary error, which callers must never mistake for "absent".
///
/// `Sync`, so a shared resolver can be borrowed across the `Send` futures
/// the lookups return.
pub trait Resolver: Sync {
    /// TXT lookup: each record's character-strings concatenated (SPF
    /// records and DKIM keys may span several strings).
    fn txt(&self, domain: &str) -> impl Future<Output = Lookup<String>> + Send;
    /// A lookup: the IPv4 addresses of the domain.
    fn a(&self, domain: &str) -> impl Future<Output = Lookup<Ipv4Addr>> + Send;
    /// AAAA lookup: the IPv6 addresses of the domain.
    fn aaaa(&self, domain: &str) -> impl Future<Output = Lookup<Ipv6Addr>> + Send;
    /// MX lookup: (preference, exchange) pairs in record order.
    fn mx(&self, domain: &str) -> impl Future<Output = Lookup<(u16, String)>> + Send;
    /// PTR lookup: the reverse-lookup names.
    fn ptr(&self, domain: &str) -> impl Future<Output = Lookup<String>> + Send;
}

/// Each query is bounded by the client's per-query timeout, so a resolver
/// that stalls (or a black-holed route) is a temporary error instead of a
/// hang. A name with no valid wire form (an empty label, a label over 63
/// octets, or a name over 253) is [`Lookup::Absent`] without sending
/// anything: RFC 7208 §4.3 treats a malformed domain like one that does
/// not exist, where a temporary error would mean an endless retry for a
/// name that can never resolve.
impl Resolver for DnsClient {
    async fn txt(&self, domain: &str) -> Lookup<String> {
        self.lookup(domain, RecordType::Txt, |r| match r {
            QType::TXT(s) => Some(s),
            _ => None,
        })
        .await
    }

    async fn a(&self, domain: &str) -> Lookup<Ipv4Addr> {
        self.lookup(domain, RecordType::A, |r| match r {
            QType::A(ip) => Some(ip),
            _ => None,
        })
        .await
    }

    async fn aaaa(&self, domain: &str) -> Lookup<Ipv6Addr> {
        self.lookup(domain, RecordType::Aaaa, |r| match r {
            QType::AAAA(ip) => Some(ip),
            _ => None,
        })
        .await
    }

    async fn mx(&self, domain: &str) -> Lookup<(u16, String)> {
        self.lookup(domain, RecordType::Mx, |r| match r {
            QType::MX(pref, label) => Some((pref, String::from(&label))),
            _ => None,
        })
        .await
    }

    async fn ptr(&self, domain: &str) -> Lookup<String> {
        self.lookup(domain, RecordType::Ptr, |r| match r {
            QType::PTR(label) => Some(String::from(&label)),
            _ => None,
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Label;
    use crate::testing::{MockAnswer, MockDot};
    use std::sync::Arc;
    use std::time::Duration;

    /// Each lookup sends its own record type and returns that type's
    /// answers: a mock resolver answers every query with one record of
    /// each kind, and records the types it was asked for.
    #[tokio::test]
    async fn each_lookup_queries_its_type_and_keeps_its_answers() {
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        let mock = MockDot::spawn(move |q| {
            seen.lock().unwrap().push(q.record_type);
            let name = || Label::new("mx.example.test".to_string());
            MockAnswer::Records(vec![
                (1, QType::A("192.0.2.1".parse().unwrap())),
                (28, QType::AAAA("2001:db8::1".parse().unwrap())),
                (15, QType::MX(10, name())),
                (12, QType::PTR(name())),
                (16, QType::TXT("v=spf1 -all".into())),
            ])
        })
        .await;
        let client = mock.client(Duration::from_secs(5));

        assert_eq!(
            client.a("a.test").await,
            Lookup::Found(vec!["192.0.2.1".parse().unwrap()])
        );
        assert_eq!(
            client.aaaa("aaaa.test").await,
            Lookup::Found(vec!["2001:db8::1".parse().unwrap()])
        );
        assert_eq!(
            client.mx("mx.test").await,
            Lookup::Found(vec![(10, "mx.example.test".to_string())])
        );
        assert_eq!(
            client.ptr("ptr.test").await,
            Lookup::Found(vec!["mx.example.test".to_string()])
        );
        assert_eq!(
            client.txt("txt.test").await,
            Lookup::Found(vec!["v=spf1 -all".to_string()])
        );
        assert_eq!(*asked.lock().unwrap(), [1, 28, 15, 12, 16]);
    }

    /// A name with no valid wire form is absent, without any network
    /// traffic: the client points at a closed local port, so any attempt
    /// to send would fail (and take the timeout).
    #[tokio::test]
    async fn invalid_names_are_absent_without_a_query() {
        let client = DnsClient::with_timeout("127.0.0.1".parse().unwrap(), Duration::from_secs(30));
        let long = format!("{}.example.com", "x".repeat(64));

        let started = std::time::Instant::now();
        assert_eq!(client.txt(&long).await, Lookup::Absent);
        assert_eq!(client.a("a..b.example").await, Lookup::Absent);
        assert_eq!(client.aaaa(&long).await, Lookup::Absent);
        assert_eq!(client.mx(&long).await, Lookup::Absent);
        assert_eq!(client.ptr(&long).await, Lookup::Absent);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(client.stats().connects, 0, "nothing may be sent");
    }

    /// A stalled server is a temporary error after the per-query timeout,
    /// not a hang.
    #[tokio::test]
    async fn a_stalled_server_is_a_temporary_error() {
        let mock = MockDot::spawn(|_| MockAnswer::Silent).await;
        let client = mock.client(Duration::from_millis(200));
        let started = std::time::Instant::now();
        let result = client.txt("example.test").await;
        assert!(
            matches!(result, Lookup::TempError(_)),
            "the stalled query must fail: {result:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The wire codes are the IANA ones.
    #[test]
    fn record_type_codes() {
        let codes = [
            RecordType::A,
            RecordType::Ptr,
            RecordType::Mx,
            RecordType::Txt,
            RecordType::Aaaa,
        ]
        .map(RecordType::code);
        assert_eq!(codes, [1, 12, 15, 16, 28]);
    }
}
