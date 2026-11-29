//! The client's TTL result cache, bounded by entry count.

use super::*;

/// Cache key: lowercase qname + qtype (the class is always IN for the
/// queries this client makes).
pub(crate) type CacheKey = (String, u16);

/// Maximum cached entries; the cache is pruned of expired entries on
/// every insert, and if it is still at capacity it is cleared wholesale
/// — bounded memory against an attacker driving many distinct lookups.
pub(crate) const MAX_CACHE_ENTRIES: usize = 4096;

/// Upper clamp on cached TTLs (an hour): long-lived records are
/// re-fetched at most hourly, which is plenty fresh for mail policy.
pub(crate) const MAX_CACHE_TTL: u64 = 3600;

/// One cached DNS response with its expiry.
#[derive(Debug)]
pub(crate) struct CacheEntry {
    /// The validated response.
    resp: DnsMessage,
    /// When the entry stops being served.
    expires: Instant,
}

/// TTL-based DNS response cache.
///
/// Lifetime follows DNS semantics (RFC 2308): a positive answer lives
/// for the minimum TTL among its records; NXDOMAIN and empty answers
/// (NODATA) live for the SOA-derived negative TTL; anything without TTL
/// information — and every other error code — is not cached at all,
/// because it may be transient.
#[derive(Debug, Default)]
pub(crate) struct DnsCache {
    /// Cached responses (at most [`MAX_CACHE_ENTRIES`]).
    pub(crate) entries: HashMap<CacheKey, CacheEntry>,
}

impl DnsCache {
    /// Look up the cached response for `key`.
    ///
    /// `now` is injected so expiry is deterministic in tests. Returns
    /// `Some(response)` while the entry is live — the stored response,
    /// already validated at insert time, so no re-validation is needed
    /// — and `None` (removing the expired entry) once its TTL has
    /// passed.
    pub(crate) fn get(&mut self, key: &CacheKey, now: Instant) -> Option<DnsMessage> {
        if self.entries.get(key)?.expires <= now {
            self.entries.remove(key);
            return None;
        }
        Some(self.entries.get(key)?.resp.clone())
    }

    /// Store `resp` under `key`, expiring its TTL after `now`, if it
    /// carries cacheable TTL information.
    ///
    /// Responses without TTL information (no answers and no SOA, or a
    /// transient error code) and zero-TTL responses are silently not
    /// stored. Expired entries are pruned on every insert; at capacity
    /// the cache is cleared wholesale (see [`MAX_CACHE_ENTRIES`]).
    /// Returns without storing anything in the not-cacheable case.
    pub(crate) fn insert(&mut self, key: CacheKey, resp: &DnsMessage, now: Instant) {
        let Some(ttl) = cache_ttl(resp).filter(|t| !t.is_zero()) else {
            return;
        };
        self.entries.retain(|_, e| e.expires > now);
        if self.entries.len() >= MAX_CACHE_ENTRIES {
            self.entries.clear();
        }
        self.entries.insert(
            key,
            CacheEntry {
                resp: resp.clone(),
                expires: now + ttl,
            },
        );
    }
}

/// The cache lifetime for the validated response `resp`.
///
/// Returns `Some(ttl)` for cacheable answers — the minimum record TTL
/// for positive responses, the SOA-derived negative TTL for
/// NXDOMAIN/NODATA (RFC 2308 §5), clamped to [`MAX_CACHE_TTL`] — and
/// `None` for anything that must not be cached: empty answers without
/// a SOA (no TTL information) and every non-NXDOMAIN error code
/// (transient by nature).
pub(crate) fn cache_ttl(resp: &DnsMessage) -> Option<Duration> {
    // RFC 2308 Section 5: the negative TTL is min(SOA TTL, SOA MINIMUM).
    let negative = |authorities: &[DnsResourceRecord]| -> Option<u64> {
        authorities.iter().find_map(|rr| match &rr.rdata {
            QType::SOA(_, _, _, _, _, _, minimum) => Some(u64::from((*minimum).min(rr.ttl))),
            _ => None,
        })
    };
    let ttl: u64 = match resp.header.rcode {
        0x00 if !resp.answers.is_empty() => resp.answers.iter().map(|a| u64::from(a.ttl)).min()?,
        // NODATA and NXDOMAIN share the negative-TTL rule.
        0x00 | 0x03 => negative(&resp.authorities)?,
        // SERVFAIL and friends are transient: never cache.
        _ => return None,
    };
    Some(Duration::from_secs(ttl.min(MAX_CACHE_TTL)))
}
