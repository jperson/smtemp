//! SPF (RFC 7208): identity evaluation over an abstract DNS resolver.
//!
//! `check_host` implements the full mechanism set with the
//! RFC 7208 §4.6.4 lookup budget. The [`SpfResolver`] trait decouples
//! evaluation from DNS so tests run on fixtures and production runs on
//! DNS-over-TLS ([`DotResolver`]).

use anyhow::Result;
use async_recursion::async_recursion;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::Serialize;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

use dns::DnsClient;
pub use dns::Lookup;
use dns::proto::QType;

/// The public module for the lexer and AST parser.
pub mod parser;
use crate::parser::{
    DualCidr, Spf, SpfDirective, SpfMacroSubs, SpfMechanism, SpfModifier, SpfQualifier, SpfTerm,
    is_spf_record, parse,
};

/// The result of an SPF evaluation (RFC 7208 Section 2.6).
///
/// Serialized under its RFC 7208/8601 result name (`pass`, `softfail`,
/// `temperror`, ...; see [`SpfResult::as_str`]), a stable name stored
/// data can rely on; the variant names written by older versions (`Pass`,
/// `SoftFail`) are still read.
#[derive(Debug, Eq, PartialEq, Clone, Copy, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpfResult {
    /// No SPF record published for the checked domain.
    #[serde(alias = "None")]
    None,
    /// The domain explicitly asserts no opinion (`?all`).
    #[serde(alias = "Neutral")]
    Neutral,
    /// The sending IP is authorized.
    #[serde(alias = "Pass")]
    Pass,
    /// The sending IP is explicitly not authorized (`-all`).
    #[serde(alias = "Fail")]
    Fail,
    /// The sending IP is probably not authorized (`~all`).
    #[serde(alias = "SoftFail")]
    SoftFail,
    /// A transient DNS error; evaluation may be retried.
    #[serde(alias = "TempError")]
    TempError,
    /// The record (or the evaluation) is unusable.
    #[serde(alias = "PermError")]
    PermError,
}

impl SpfResult {
    /// Returns the result's RFC 7208 §2.6 / RFC 8601 name, as used in
    /// `Authentication-Results:` and stored data.
    pub fn as_str(&self) -> &'static str {
        match self {
            SpfResult::None => "none",
            SpfResult::Neutral => "neutral",
            SpfResult::Pass => "pass",
            SpfResult::Fail => "fail",
            SpfResult::SoftFail => "softfail",
            SpfResult::TempError => "temperror",
            SpfResult::PermError => "permerror",
        }
    }
}

/// Why an SPF evaluation could not produce a normal result. The variants
/// matter because they map to different SMTP outcomes (RFC 7208 Section
/// 4.6.1): transient DNS failures and the time limit are 4xx (TempError),
/// everything else — including both lookup limits — is 5xx (PermError).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpfError {
    /// A DNS lookup failed; the evaluation may be retried.
    #[error("transient DNS failure")]
    Temp,
    /// The record does not parse, or is otherwise unusable.
    #[error("invalid SPF record")]
    Perm,
    /// The RFC 7208 §4.6.4 10-lookup budget was exceeded.
    #[error("SPF DNS lookup limit of {0} exceeded")]
    LookupLimit(usize),
    /// The RFC 7208 §4.6.4 2-void-lookup budget was exceeded.
    #[error("SPF void lookup limit of {0} exceeded")]
    VoidLimit(usize),
    /// One `mx` mechanism needed more than the RFC 7208 §4.6.4 limit of
    /// address lookups (one per MX exchange).
    #[error("SPF mx mechanism needs more than {0} address lookups")]
    AddressLimit(usize),
    /// The whole evaluation ran past its elapsed-time limit
    /// ([`EVALUATION_DEADLINE`]); RFC 7208 §4.6.4 makes this a TempError.
    #[error("SPF evaluation exceeded its {0:?} time limit")]
    Deadline(Duration),
}

impl SpfError {
    /// Returns the SPF result this error produces: TempError for
    /// [`SpfError::Temp`] and [`SpfError::Deadline`], PermError otherwise.
    pub fn to_result(&self) -> SpfResult {
        match self {
            SpfError::Temp | SpfError::Deadline(_) => SpfResult::TempError,
            SpfError::Perm
            | SpfError::LookupLimit(_)
            | SpfError::VoidLimit(_)
            | SpfError::AddressLimit(_) => SpfResult::PermError,
        }
    }
}

/// RFC 7208 Section 4.6.4 evaluation limits, shared by one `check_host()`
/// evaluation: every DNS-querying term (`include`, `a`, `mx`, `ptr`,
/// `exists`, and `redirect`) is one lookup, and a query of one of those
/// terms that returns nothing is one void lookup. The address lookups
/// behind `mx` and `ptr` are not terms: they have their own per-mechanism
/// cap ([`MAX_ADDRESS_LOOKUPS`]) and are never void lookups.
///
/// The budget is what makes hostile records safe to evaluate: a circular
/// include/redirect chain or a record with dozens of mechanisms terminates
/// with PermError after at most [`MAX_LOOKUPS`] queries instead of
/// recursing without bound.
#[derive(Default)]
struct Budget {
    /// DNS-querying terms evaluated so far.
    lookups: usize,
    /// Lookups so far that returned no records.
    void: usize,
}

/// RFC 7208 §4.6.4: the most DNS-querying terms one evaluation may use.
const MAX_LOOKUPS: usize = 10;
/// RFC 7208 §4.6.4: the most void lookups one evaluation may make.
const MAX_VOID_LOOKUPS: usize = 2;
/// RFC 7208 §4.6.4: the most address lookups one `mx` mechanism may make
/// (more is PermError), and the most PTR names one `ptr` mechanism
/// considers (the rest are ignored).
const MAX_ADDRESS_LOOKUPS: usize = 10;

impl Budget {
    /// Account one DNS lookup.
    ///
    /// # Errors
    ///
    /// [`SpfError::LookupLimit`] once more than [`MAX_LOOKUPS`] are spent:
    /// the evaluation must abort with PermError (RFC 7208 Section 4.6.4:
    /// "If this limit is exceeded, a PermError MUST be returned").
    fn spend(&mut self) -> Result<(), SpfError> {
        self.lookups += 1;
        if self.lookups > MAX_LOOKUPS {
            return Err(SpfError::LookupLimit(MAX_LOOKUPS));
        }
        Ok(())
    }

    /// Account one void lookup — a query that returned no records at all
    /// (NXDOMAIN or an empty answer section).
    ///
    /// # Errors
    ///
    /// [`SpfError::VoidLimit`] once more than [`MAX_VOID_LOOKUPS`] occur.
    fn record_void(&mut self) -> Result<(), SpfError> {
        self.void += 1;
        if self.void > MAX_VOID_LOOKUPS {
            return Err(SpfError::VoidLimit(MAX_VOID_LOOKUPS));
        }
        Ok(())
    }
}

/// The DNS lookups SPF evaluation needs, abstracted so evaluations can run
/// against recorded fixtures in tests instead of live DNS.
///
/// Every lookup has three outcomes ([`Lookup`]): found, absent (NXDOMAIN,
/// no records of the type, or a name with no valid wire form) and a
/// temporary error, which callers must never mistake for "absent".
pub trait SpfResolver {
    /// TXT lookup (qtype 16): all strings concatenated by the codec,
    /// which is what SPF records need (they live in one TXT record but
    /// DKIM keys span multiple strings).
    fn txt(&self, domain: &str) -> impl Future<Output = Lookup<String>> + Send;
    /// A lookup (qtype 1): the IPv4 addresses of the domain.
    fn a(&self, domain: &str) -> impl Future<Output = Lookup<Ipv4Addr>> + Send;
    /// MX lookup (qtype 15): (preference, exchange) pairs in record order.
    fn mx(&self, domain: &str) -> impl Future<Output = Lookup<(u16, String)>> + Send;
    /// PTR lookup (qtype 12): the reverse-lookup names.
    fn ptr(&self, domain: &str) -> impl Future<Output = Lookup<String>> + Send;
}

/// Unwrap the lookup of a DNS-querying term (the mechanism's own query):
/// found values, or nothing (one void lookup, RFC 7208 §4.6.4).
///
/// # Errors
///
/// [`SpfError::Temp`] for a temporary error, and the budget's void limit.
fn term_lookup<T>(lookup: Lookup<T>, budget: &mut Budget) -> std::result::Result<Vec<T>, SpfError> {
    match lookup {
        Lookup::Found(values) => Ok(values),
        Lookup::Absent => {
            budget.record_void()?;
            Ok(Vec::new())
        }
        Lookup::TempError(_) => Err(SpfError::Temp),
    }
}

/// Unwrap a lookup that isn't a term (a record fetch, or an address
/// lookup behind `mx`/`ptr`): found values, or nothing.
///
/// # Errors
///
/// [`SpfError::Temp`] for a temporary error.
fn plain_lookup<T>(lookup: Lookup<T>) -> std::result::Result<Vec<T>, SpfError> {
    match lookup {
        Lookup::Found(values) => Ok(values),
        Lookup::Absent => Ok(Vec::new()),
        Lookup::TempError(_) => Err(SpfError::Temp),
    }
}

/// [`SpfResolver`] over DNS-over-TLS. Each query is bounded by the
/// client's per-query timeout; a resolver that stalls (or a black-holed
/// route) produces a transient error instead of hanging the SMTP session.
pub struct DotResolver {
    /// The shared DNS client: pooled DNS-over-TLS connection and a
    /// TTL-based result cache, shared across every consumer in the
    /// process.
    client: Arc<DnsClient>,
}

impl DotResolver {
    /// A resolver for `server` with its own client and the default
    /// 5-second per-query timeout. Prefer [`DotResolver::shared`] in a server:
    /// one client per process means one pooled connection and one warm
    /// cache instead of a fresh handshake per evaluation.
    pub fn new(server: Ipv4Addr) -> Self {
        DotResolver::with_timeout(server, Duration::from_secs(5))
    }

    /// A resolver for `server` with its own client and the per-query
    /// timeout `timeout`.
    pub fn with_timeout(server: Ipv4Addr, timeout: Duration) -> Self {
        DotResolver {
            client: Arc::new(DnsClient::with_timeout(server, timeout)),
        }
    }

    /// Wrap the already-shared `client`. This is how a server should build
    /// its resolver: the client pools the TLS connection and caches
    /// results across every SPF, DKIM, and DMARC lookup in the process.
    pub fn shared(client: Arc<DnsClient>) -> Self {
        DotResolver { client }
    }

    /// Returns the underlying shared client, for consumers outside SPF
    /// (the DKIM key lookup uses the same pooled connection and cache).
    pub fn client(&self) -> Arc<DnsClient> {
        Arc::clone(&self.client)
    }
}

/// A name with no valid wire form (an empty label, a label over 63
/// octets, or a name over 253) is looked up as [`Lookup::Absent`] without
/// sending anything: RFC 7208 §4.3 treats a malformed domain like one
/// that does not exist. As a temporary error it would give TempError
/// (`451`) and an endless retry for a name that can never resolve.
impl SpfResolver for DotResolver {
    // The A qtype is checked on the wire against a mock DoT server by
    // `wire::a_lookups_query_type_1_over_the_wire`.
    async fn txt(&self, domain: &str) -> Lookup<String> {
        // 0x10 = TXT.
        self.client
            .lookup(domain, 0x10, |r| match r {
                QType::TXT(s) => Some(s),
                _ => None,
            })
            .await
    }

    async fn a(&self, domain: &str) -> Lookup<Ipv4Addr> {
        // 0x01 = A.
        self.client
            .lookup(domain, 0x01, |r| match r {
                QType::A(ip) => Some(ip),
                _ => None,
            })
            .await
    }

    async fn mx(&self, domain: &str) -> Lookup<(u16, String)> {
        // 0x0F = MX.
        self.client
            .lookup(domain, 0x0F, |r| match r {
                QType::MX(pref, label) => Some((pref, String::from(&label))),
                _ => None,
            })
            .await
    }

    async fn ptr(&self, domain: &str) -> Lookup<String> {
        // 0x0C = PTR.
        self.client
            .lookup(domain, 0x0C, |r| match r {
                QType::PTR(label) => Some(String::from(&label)),
                _ => None,
            })
            .await
    }
}

/// Fetch the SPF record of `domain` through `resolver` and parse it with
/// the macro context `subs`.
///
/// Returns the parsed record, or `None` when the domain publishes no
/// `v=spf1` TXT record (NXDOMAIN or no matching record).
///
/// # Errors
///
/// [`SpfError::Temp`] for a failed lookup; [`SpfError::Perm`] for more
/// than one `v=spf1` record or one that does not parse (RFC 7208 §3.2).
pub async fn query_spf_record<R: SpfResolver + Sync>(
    resolver: &R,
    domain: &str,
    subs: &SpfMacroSubs,
) -> std::result::Result<Option<Spf>, SpfError> {
    // NOTE: no hostname-syntax validation here: underscore-prefixed names
    // (`_spf.example.com`, `selector._domainkey.example.com`) are valid in
    // DNS and routinely appear in SPF includes.
    let txts = plain_lookup(resolver.txt(domain).await)?;

    // RFC 7208 Section 3.2: a domain with more than one v=spf1 record is a
    // permanent error, and a record that does not parse is one too.
    let mut found: Option<Spf> = None;
    for txt in txts {
        if is_spf_record(&txt) {
            if found.is_some() {
                return Err(SpfError::Perm);
            }
            found = Some(parse(subs, txt.as_str()).map_err(|_| SpfError::Perm)?);
        }
    }

    Ok(found)
}

/// The elapsed-time limit for one whole `check_host()` evaluation,
/// across every DNS lookup it makes (DESIGN §9).
///
/// RFC 7208 §4.6.4: implementations SHOULD limit the total time spent
/// evaluating `check_host()`, the limit SHOULD allow at least 20 seconds,
/// and exceeding it SHOULD give `temperror`. Without it, a hostile record
/// tree whose authoritative servers never answer could take the full
/// lookup budget times the per-query DNS timeout (10 × 5 s, plus the
/// include TXT lookups), holding the SMTP session and DNS connections for
/// all of it.
pub const EVALUATION_DEADLINE: Duration = Duration::from_secs(20);

/// Evaluate `check_host()` (RFC 7208 Section 4) for the connecting IP
/// `peer`, the identity `sender` (`local@domain`, used for macros), its
/// `domain`, and the client's `helo` name (for the `%{h}` macro). Each
/// call gets a fresh lookup budget and the [`EVALUATION_DEADLINE`] time
/// limit.
///
/// Returns the result, including `None` (no record published) and the
/// `TempError`/`PermError` produced inside mechanisms (e.g. an `include`
/// whose lookup fails). The caller (SMTP policy) maps the result to a
/// reply code.
///
/// # Errors
///
/// Failures of the top-level record (and of a `redirect=` target): a
/// failed TXT lookup or an unusable record, an exhausted lookup budget
/// on a redirect, or [`SpfError::Deadline`] when the evaluation runs out
/// of time. Map them with [`SpfError::to_result`].
pub async fn check_host<R>(
    resolver: &R,
    peer: IpAddr,
    sender: &String,
    domain: String,
    helo: &Option<String>,
) -> std::result::Result<SpfResult, SpfError>
where
    R: SpfResolver + Sync,
{
    check_host_within(resolver, peer, sender, domain, helo, EVALUATION_DEADLINE).await
}

/// [`check_host`] with the time limit `deadline` instead of
/// [`EVALUATION_DEADLINE`] (tests use a short one). Same results and
/// errors.
pub async fn check_host_within<R>(
    resolver: &R,
    peer: IpAddr,
    sender: &String,
    domain: String,
    helo: &Option<String>,
    deadline: Duration,
) -> std::result::Result<SpfResult, SpfError>
where
    R: SpfResolver + Sync,
{
    let mut budget = Budget::default();
    tokio::time::timeout(
        deadline,
        check_host_limited(resolver, peer, sender, domain, helo, &mut budget),
    )
    .await
    .unwrap_or(Err(SpfError::Deadline(deadline)))
}

/// The recursive `check_host()` core for `domain`, carrying the RFC 7208
/// Section 4.6.4 `budget` across includes and redirects.
///
/// Returns the first matching mechanism's qualified result, else the
/// redirect target's evaluation, else `Neutral` (the default when nothing
/// matches); `None` when the domain publishes no record, and `PermError`
/// for a duplicate `redirect=` or a redirect to a domain without a record.
///
/// # Errors
///
/// As for [`check_host`], except the deadline (applied by the caller).
#[async_recursion]
async fn check_host_limited<R>(
    resolver: &R,
    peer: IpAddr,
    sender: &String,
    domain: String,
    helo: &Option<String>,
    budget: &mut Budget,
) -> std::result::Result<SpfResult, SpfError>
where
    R: SpfResolver + Sync,
{
    let mut result: Option<SpfResult> = None;
    let mut redirect: Option<&SpfModifier> = None;

    let subs = SpfMacroSubs::new(peer, sender, &domain, helo);
    let spf = match query_spf_record(resolver, domain.as_str(), &subs).await? {
        Some(spf) => spf,
        // No SPF record published: check_host() is None (RFC 7208 Section
        // 4.3). A transient lookup failure is still an Err.
        None => return Ok(SpfResult::None),
    };

    for term in spf.terms.iter() {
        match term {
            SpfTerm::Modifier(m) if m.name == "redirect" => {
                if redirect.is_some() {
                    return Ok(SpfResult::PermError);
                }
                redirect = Some(m);
            }
            SpfTerm::Modifier(m) if m.name == "exp" => {
                // Validated for uniqueness only. RFC 7208 Section 6.2: the
                // exp lookup does not count against the DNS limits, and it
                // MUST NOT change the verdict (Section 6.1) — it only
                // provides an explanation string for a Fail, which this
                // implementation does not produce yet (TODO).
                let _ = m;
            }
            SpfTerm::Modifier(_) => continue,
            SpfTerm::Directive(d) => {
                result =
                    check_directive(resolver, domain.as_str(), peer, sender, helo, d, budget).await;
                if result.is_some() {
                    break;
                }
            }
        }
    }

    if result.is_none()
        && let Some(m) = redirect
    {
        // RFC 7208 Section 4.6.4: the redirect lookup counts against
        // the shared budget. Errors (including a spent budget)
        // propagate; callers map them to results.
        budget.spend()?;
        let target =
            check_host_limited(resolver, peer, sender, m.value.clone(), helo, budget).await;
        // RFC 7208 §6.1: a redirect to a domain with no SPF record is a
        // PermError, not "no policy" (which would accept the mail).
        return match target {
            Ok(SpfResult::None) => Ok(SpfResult::PermError),
            other => other,
        };
    }

    match result {
        Some(r) => Ok(r),
        None => Ok(SpfResult::Neutral),
    }
}

/// Returns the result a matching directive yields for qualifier `q`.
fn qualify(q: &SpfQualifier) -> SpfResult {
    match q {
        SpfQualifier::Plus => SpfResult::Pass,
        SpfQualifier::Dash => SpfResult::Fail,
        SpfQualifier::Question => SpfResult::Neutral,
        SpfQualifier::Tilde => SpfResult::SoftFail,
    }
}

/// RFC 7208 Section 5.6: `ip4:` matches only against an IPv4 `peer`
/// address inside the CIDR `ip`. Returns `Some(result)` on match, `None`
/// otherwise (and always `None` for an IPv6 peer).
fn check_ipv4(peer: IpAddr, ip: &Ipv4Net, result: &SpfResult) -> Option<SpfResult> {
    match peer {
        IpAddr::V4(ip4) if ip.contains(&ip4) => Some(*result),
        _ => None,
    }
}

/// RFC 7208 Section 5.6: `ip6:` matches only against an IPv6 `peer`
/// address inside the CIDR `ip`. Returns `Some(result)` on match, `None`
/// otherwise (and always `None` for an IPv4 peer).
fn check_ipv6(peer: IpAddr, ip: &Ipv6Net, result: &SpfResult) -> Option<SpfResult> {
    match peer {
        IpAddr::V6(ip6) if ip.contains(&ip6) => Some(*result),
        _ => None,
    }
}

/// `a` / `a:domain` / `a:domain/cidr` (RFC 7208 Section 5.3): match `peer`
/// against the A records of the target domain `d` (the caller substitutes
/// the current domain for an empty domain-spec), each widened to
/// `cidr.v4`.
///
/// Returns `Some(m)` on a match, `None` otherwise.
///
/// # Errors
///
/// [`SpfError::Temp`] for a failed lookup; the budget's limits; or
/// [`SpfError::Perm`] for an invalid prefix length.
async fn check_a_record<R: SpfResolver + Sync>(
    resolver: &R,
    peer: IpAddr,
    d: &str,
    cidr: DualCidr,
    m: &SpfResult,
    budget: &mut Budget,
) -> std::result::Result<Option<SpfResult>, SpfError> {
    budget.spend()?;
    let ips = term_lookup(resolver.a(d).await, budget)?;

    for ip in ips {
        // The mechanism's ip4-cidr-length applies to every address.
        let ipn = Ipv4Net::new(ip, cidr.v4).map_err(|_| SpfError::Perm)?;
        if let Some(r) = check_ipv4(peer, &ipn, m) {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// `mx` (RFC 7208 Section 5.4): match `peer` against the A records of
/// each MX exchange of `d`, widened to `cidr.v4`. The mechanism is one
/// budgeted lookup (and a void one when `d` has no MX); the exchanges'
/// address lookups are capped at [`MAX_ADDRESS_LOOKUPS`] per mechanism
/// instead (RFC 7208 §4.6.4), and an exchange without A records (an
/// IPv6-only host) is not a void lookup.
///
/// Returns `Some(m)` on a match, `None` otherwise.
///
/// # Errors
///
/// As for [`check_a_record`].
async fn check_mx_record<R: SpfResolver + Sync>(
    resolver: &R,
    peer: IpAddr,
    d: &str,
    cidr: DualCidr,
    m: &SpfResult,
    budget: &mut Budget,
) -> std::result::Result<Option<SpfResult>, SpfError> {
    budget.spend()?;
    let mxs = term_lookup(resolver.mx(d).await, budget)?;

    // Checked before any address lookup: an MX set that can't be
    // evaluated within the cap is PermError whatever it would match.
    if mxs.len() > MAX_ADDRESS_LOOKUPS {
        return Err(SpfError::AddressLimit(MAX_ADDRESS_LOOKUPS));
    }
    for (_, exchange) in mxs {
        let ips = plain_lookup(resolver.a(&exchange).await)?;
        for ip in ips {
            let ipn = Ipv4Net::new(ip, cidr.v4).map_err(|_| SpfError::Perm)?;
            if let Some(r) = check_ipv4(peer, &ipn, m) {
                return Ok(Some(r));
            }
        }
    }
    Ok(None)
}

/// `ptr` (RFC 7208 Section 5.5): forward-confirmed reverse DNS of the
/// connecting IPv4 `peer`, validated against the domain-spec `d` (or
/// `current_domain` when `d` is empty). The PTR lookup is one budgeted
/// lookup (void when it finds nothing); only the first
/// [`MAX_ADDRESS_LOOKUPS`] names are forward-confirmed and the rest are
/// ignored (RFC 7208 §4.6.4), and those confirmations are not charged.
/// IPv6 peers never match.
///
/// Returns `Some(m)` on a match, `None` otherwise.
///
/// # Errors
///
/// [`SpfError::Temp`] for a failed lookup, or the budget's limits.
async fn check_ptr_record<R: SpfResolver + Sync>(
    resolver: &R,
    peer: IpAddr,
    d: &str,
    current_domain: &str,
    m: &SpfResult,
    budget: &mut Budget,
) -> std::result::Result<Option<SpfResult>, SpfError> {
    let IpAddr::V4(ip4) = peer else {
        return Ok(None);
    };

    // Reverse the connecting IP, not the domain-spec.
    let o = ip4.octets();
    let rev = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    budget.spend()?;
    let names = term_lookup(resolver.ptr(&rev).await, budget)?;

    let target = if d.is_empty() { current_domain } else { d };
    let target = target.to_ascii_lowercase();

    for name in names.into_iter().take(MAX_ADDRESS_LOOKUPS) {
        // Forward-confirm: the PTR name's A records must contain the IP.
        let ips = plain_lookup(resolver.a(&name).await)?;
        if !ips.contains(&ip4) {
            continue;
        }
        let name = name.to_ascii_lowercase();
        if name == target || name.ends_with(&format!(".{target}")) {
            return Ok(Some(*m));
        }
    }
    Ok(None)
}

/// `exists` (RFC 7208 Section 5.7): matches when the domain `d` has at
/// least one A record, regardless of the connecting IP.
///
/// Returns `Some(Pass)` on a match (the caller applies the qualifier),
/// `None` otherwise.
///
/// # Errors
///
/// [`SpfError::Temp`] for a failed lookup, or the budget's limits.
async fn check_exists<R: SpfResolver + Sync>(
    resolver: &R,
    d: &str,
    budget: &mut Budget,
) -> std::result::Result<Option<SpfResult>, SpfError> {
    budget.spend()?;
    let ips = term_lookup(resolver.a(d).await, budget)?;
    if ips.is_empty() {
        return Ok(None);
    }
    Ok(Some(SpfResult::Pass))
}

/// Evaluate one directive (mechanism + qualifier) of `domain`'s record
/// against `peer`. Returns `Some(result)` when the mechanism matches (the
/// verdict) or fails (TempError/PermError, mapped from its error), `None`
/// when it does not match (evaluation continues to the next directive).
/// DNS-dependent mechanisms consume the shared `budget`.
async fn check_directive<R: SpfResolver + Sync>(
    resolver: &R,
    domain: &str,
    peer: IpAddr,
    sender: &String,
    helo: &Option<String>,
    SpfDirective {
        qualifier: q,
        mechanism: m,
    }: &SpfDirective,
    budget: &mut Budget,
) -> Option<SpfResult> {
    match m {
        SpfMechanism::All => Some(qualify(q)),

        // include (RFC 7208 Section 5.2): matches only when the included
        // domain Passes; the include's own qualifier maps that Pass. The
        // included evaluation shares the lookup budget, so include loops
        // terminate with PermError. A missing record on the included
        // domain is a permanent error.
        SpfMechanism::Include(s) => {
            if budget.spend().is_err() {
                return Some(SpfResult::PermError);
            }
            match check_host_limited(resolver, peer, sender, s.to_string(), helo, budget).await {
                Ok(inner) => match inner {
                    SpfResult::Pass => Some(qualify(q)),
                    SpfResult::Fail | SpfResult::SoftFail | SpfResult::Neutral => None,
                    SpfResult::TempError => Some(SpfResult::TempError),
                    SpfResult::PermError => Some(SpfResult::PermError),
                    SpfResult::None => Some(SpfResult::PermError),
                },
                Err(e) => Some(e.to_result()),
            }
        }

        SpfMechanism::A(s, cidr) => {
            // An empty domain-spec means the current domain (RFC 7208
            // Section 5.3).
            let target = if s.is_empty() { domain } else { s };
            match check_a_record(resolver, peer, target, *cidr, &qualify(q), budget).await {
                Ok(r) => r,
                Err(e) => Some(e.to_result()),
            }
        }
        SpfMechanism::Mx(s, cidr) => {
            // An empty domain-spec means the current domain (RFC 7208
            // Section 5.4).
            let target = if s.is_empty() { domain } else { s };
            match check_mx_record(resolver, peer, target, *cidr, &qualify(q), budget).await {
                Ok(r) => r,
                Err(e) => Some(e.to_result()),
            }
        }
        SpfMechanism::Ptr(s) => {
            match check_ptr_record(resolver, peer, s, domain, &qualify(q), budget).await {
                Ok(r) => r,
                Err(e) => Some(e.to_result()),
            }
        }
        SpfMechanism::Ip4(ip) => check_ipv4(peer, ip, &qualify(q)),
        SpfMechanism::Ip6(ip) => check_ipv6(peer, ip, &qualify(q)),

        SpfMechanism::Exists(s) => match check_exists(resolver, s, budget).await {
            Ok(Some(SpfResult::Pass)) => Some(qualify(q)),
            Ok(other) => other,
            Err(e) => Some(e.to_result()),
        },
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod wire {
    use super::*;
    use dns::DnsClient;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A name with no valid wire form is answered as
    /// "no records" without any network traffic (RFC 7208 §4.3: a
    /// malformed domain is treated like one that doesn't exist), rather
    /// than a transient error (TempError, 451, retried forever) or a
    /// 5 s timeout. The client points at a closed local port, so any
    /// attempt to send would fail the test.
    #[tokio::test]
    async fn invalid_names_are_empty_answers_not_temperrors() {
        let client = Arc::new(DnsClient::with_timeout(
            "127.0.0.1".parse().unwrap(),
            Duration::from_secs(30),
        ));
        let resolver = DotResolver::shared(Arc::clone(&client));
        let long = format!("{}.example.com", "x".repeat(64));

        let started = std::time::Instant::now();
        assert_eq!(resolver.txt(&long).await, Lookup::Absent);
        assert_eq!(resolver.a("a..b.example").await, Lookup::Absent);
        assert_eq!(resolver.mx(&long).await, Lookup::Absent);
        assert_eq!(resolver.ptr(&long).await, Lookup::Absent);

        // A MAIL FROM domain with an over-long label: SPF None, at once.
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let result = check_host(&resolver, peer, &format!("a@{long}"), long.clone(), &None).await;
        assert_eq!(result, Ok(SpfResult::None));

        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(client.stats().connects, 0, "nothing may be sent");
    }

    /// `DotResolver::a()` must query **type 1 (A)**: with any other type,
    /// `a`/`mx`/`ptr`/`exists` would never match and every lookup would
    /// count as void. This test runs the resolver against a real mock DoT
    /// server and asserts the qtype that went over the wire, plus that the
    /// A answer actually comes back.
    #[tokio::test]
    async fn a_lookups_query_type_1_over_the_wire() {
        // Answer every query with one A record, and record the qtype that
        // went over the wire.
        let qtypes = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&qtypes);
        let mock = dns::testing::MockDot::spawn(move |q| {
            seen.fetch_add(u32::from(q.record_type), Ordering::SeqCst);
            dns::testing::MockAnswer::a("192.0.2.1".parse().unwrap())
        })
        .await;
        let client = mock.client(Duration::from_secs(5));
        let resolver = DotResolver::shared(Arc::new(client));

        let ips = resolver.a("example.test").await;
        assert_eq!(
            ips,
            Lookup::Found(vec!["192.0.2.1".parse::<Ipv4Addr>().unwrap()])
        );
        assert_eq!(
            qtypes.load(Ordering::SeqCst),
            1,
            "the wire query must carry qtype 1 (A)"
        );
    }
}

/// Record-parsing edge cases evaluated end to end: case-insensitive
/// terms, malformed terms, CIDR suffixes on `a`/`mx`, duplicate
/// modifiers. None may weaken a hard fail into Neutral/None or fail a
/// legitimate sender.
#[cfg(test)]
mod record_edge_case_tests {
    use super::*;
    use std::collections::HashMap;

    /// Fixture DNS: TXT from the map; fixed A and MX answers for
    /// `v.example`, `mx.v.example` and `other.example`; no PTR records.
    struct Dns {
        /// TXT records by name.
        txt: HashMap<String, Vec<String>>,
    }

    /// Found when `values` has any, absent otherwise.
    fn found_or_absent<T>(values: Vec<T>) -> Lookup<T> {
        if values.is_empty() {
            Lookup::Absent
        } else {
            Lookup::Found(values)
        }
    }

    impl SpfResolver for Dns {
        async fn txt(&self, d: &str) -> Lookup<String> {
            found_or_absent(self.txt.get(d).cloned().unwrap_or_default())
        }
        async fn a(&self, d: &str) -> Lookup<Ipv4Addr> {
            found_or_absent(match d {
                "v.example" | "mx.v.example" | "other.example" => {
                    vec!["192.0.2.1".parse().unwrap()]
                }
                _ => vec![],
            })
        }
        async fn mx(&self, d: &str) -> Lookup<(u16, String)> {
            found_or_absent(match d {
                "v.example" => vec![(10, "mx.v.example".to_string())],
                _ => vec![],
            })
        }
        async fn ptr(&self, _: &str) -> Lookup<String> {
            Lookup::Absent
        }
    }

    /// Evaluate `record` as `v.example`'s SPF record for `peer`, mapping
    /// errors to their results.
    async fn eval(record: &str, peer: &str) -> SpfResult {
        let dns = Dns {
            txt: HashMap::from([("v.example".to_string(), vec![record.to_string()])]),
        };
        match check_host(
            &dns,
            peer.parse().unwrap(),
            &"x@v.example".to_string(),
            "v.example".to_string(),
            &None,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => e.to_result(),
        }
    }

    #[tokio::test]
    async fn hard_fail_records_are_not_weakened() {
        const OUTSIDE: &str = "198.51.100.9";
        for (record, peer, expected) in [
            ("v=spf1 ip4:192.0.2.1 -all", OUTSIDE, SpfResult::Fail),
            ("v=spf1 ip4:192.0.2.1 -ALL", OUTSIDE, SpfResult::Fail),
            ("V=SPF1 IP4:192.0.2.1 -All", OUTSIDE, SpfResult::Fail),
            (
                "v=spf1 ip4:192.0.2.1 bogus -all",
                OUTSIDE,
                SpfResult::PermError,
            ),
            (
                "v=spf1 ip4:192.0.2.1 all:x -all",
                OUTSIDE,
                SpfResult::PermError,
            ),
            ("v=spf1 mx/24 -all", OUTSIDE, SpfResult::Fail),
            ("v=spf1 MX/24 -all", "192.0.2.200", SpfResult::Pass),
            ("v=spf1 a/24 -all", "192.0.2.77", SpfResult::Pass),
            (
                "v=spf1 a:other.example/24 -all",
                "192.0.2.77",
                SpfResult::Pass,
            ),
            (
                "v=spf1 a:other.example/24//64 -all",
                "192.0.2.77",
                SpfResult::Pass,
            ),
            ("v=spf1 a//64 -all", "192.0.2.1", SpfResult::Pass),
            ("v=spf1 a/33 -all", OUTSIDE, SpfResult::PermError),
            ("v=spf1 a/ -all", OUTSIDE, SpfResult::PermError),
            ("v=spf1 a: -all", OUTSIDE, SpfResult::PermError),
            ("v=spf1 include -all", OUTSIDE, SpfResult::PermError),
            (
                "v=spf1 redirect=a.example redirect=b.example",
                OUTSIDE,
                SpfResult::PermError,
            ),
            (
                "v=spf1 unknown-mod=x ip4:192.0.2.1 -all",
                OUTSIDE,
                SpfResult::Fail,
            ),
            (
                "v=spf1 ip6:2001:db8::1 ip6:2001:db8::/32 -all",
                OUTSIDE,
                SpfResult::Fail,
            ),
        ] {
            assert_eq!(eval(record, peer).await, expected, "{record} from {peer}");
        }
    }

    #[test]
    fn spf_record_detection() {
        for yes in ["v=spf1", "v=spf1 -all", "V=SPF1 -all", "v=Spf1 a"] {
            assert!(is_spf_record(yes), "{yes}");
        }
        for no in [
            "v=spf10 -all",
            "v=spf1-all",
            "spf1",
            "",
            "v=DMARC1; p=reject",
        ] {
            assert!(!is_spf_record(no), "{no}");
        }
    }

    /// AUDIT_20261126B F4 (Low). RFC 7208 §4.5: the separator after
    /// `v=spf1` is `sep = LWSP` — a space, a tab, or foldable
    /// whitespace — so `v=spf1\t-all` is a well-formed record that
    /// authorizes nothing and must produce **Fail** for an unlisted
    /// sender. `is_spf_record` accepts only a literal space (or the end
    /// of the string) after the version token, so a tab-separated
    /// record is not recognized as a record at all: the domain looks
    /// like it publishes no SPF policy, `check_host` is `None`, and the
    /// envelope is accepted. The `-all` the domain published is never
    /// evaluated — a silent fail-open of exactly the kind §4.6.1 warns
    /// about (an unparseable record must be a PermError, never "no
    /// record"). Rare in practice (a victim-side misconfiguration, not
    /// an attacker-chosen field), but the whole point of the SPF gate
    /// is that a published hard fail can never read as "no opinion".
    #[test]
    fn tab_separated_records_are_records() {
        assert!(
            is_spf_record("v=spf1\t-all"),
            "RFC 7208 §4.5: sep is LWSP, which includes HTAB"
        );
        assert!(is_spf_record("v=spf1\t"));
    }

    /// The same record end to end: with the tab as separator, an
    /// unlisted IP must get Fail (550 at MAIL FROM), and a listed one
    /// Pass — never `None` (accepted, no assertion).
    #[tokio::test]
    async fn tab_separated_records_are_evaluated() {
        assert_eq!(
            eval("v=spf1\tip4:192.0.2.1 -all", "198.51.100.9").await,
            SpfResult::Fail,
            "a tab-separated -all must still produce Fail"
        );
        assert_eq!(
            eval("v=spf1\tip4:192.0.2.1 -all", "192.0.2.1").await,
            SpfResult::Pass
        );
    }
}
