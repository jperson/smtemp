//! [`ProbeLimits`]: the budgets on refused recipients (address probing),
//! per connection and per source IP.

use std::net::IpAddr;
use std::time::Duration;

use super::FailureLimiter;

/// Refused recipients allowed per source IP within
/// [`RCPT_REFUSAL_WINDOW`] (default for `max-refused-rcpt-per-ip`).
pub const DEFAULT_REFUSED_RCPT_PER_IP: u32 = 100;

/// Refused recipients allowed per connection before it is closed (default
/// for `max-refused-rcpt-per-session`).
pub const DEFAULT_REFUSED_RCPT_PER_SESSION: u32 = 20;

/// The fixed window over which refused recipients per IP are counted.
pub const RCPT_REFUSAL_WINDOW: Duration = Duration::from_secs(15 * 60);

/// The limits on refused recipients (address probing): a budget per
/// connection and one per source IP, either of which can be off. Shared
/// by every session.
#[derive(Debug, Default)]
pub struct ProbeLimits {
    /// Refused recipients a connection may have before it is closed; `None`
    /// for no limit.
    pub per_session: Option<u32>,
    /// Refused recipients per source IP per [`RCPT_REFUSAL_WINDOW`]; `None`
    /// for no limit.
    pub per_ip: Option<FailureLimiter>,
}

impl ProbeLimits {
    /// Limits of `per_session` refusals per connection and `per_ip` per
    /// source IP per [`RCPT_REFUSAL_WINDOW`]; 0 turns either off.
    pub fn new(per_session: u32, per_ip: u32) -> Self {
        ProbeLimits {
            per_session: (per_session > 0).then_some(per_session),
            per_ip: (per_ip > 0).then(|| FailureLimiter::new(per_ip, RCPT_REFUSAL_WINDOW)),
        }
    }

    /// Returns why a connection from `ip` that has had `refused` refusals
    /// must not try another recipient (`"session"` or `"ip"`), or `None`
    /// when it may.
    pub fn exhausted(&self, ip: IpAddr, refused: u32) -> Option<&'static str> {
        if self.per_session.is_some_and(|limit| refused >= limit) {
            return Some("session");
        }
        if self.per_ip.as_ref().is_some_and(|l| l.is_blocked(ip)) {
            return Some("ip");
        }
        None
    }

    /// Count one refused recipient from `ip` against its per-IP budget.
    pub fn record_refusal(&self, ip: IpAddr) {
        if let Some(limiter) = &self.per_ip {
            limiter.record_failure(ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session at its own limit is exhausted whatever its IP's count; an
    /// IP over its budget is exhausted for every session; 0 disables each.
    #[test]
    fn probe_limits_per_session_and_per_ip() {
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let limits = ProbeLimits::new(3, 5);
        assert_eq!(limits.exhausted(a, 2), None);
        assert_eq!(limits.exhausted(a, 3), Some("session"));
        for _ in 0..5 {
            limits.record_refusal(a);
        }
        assert_eq!(limits.exhausted(a, 0), Some("ip"), "a new session from a");
        assert_eq!(limits.exhausted(b, 0), None);

        let off = ProbeLimits::new(0, 0);
        for _ in 0..1000 {
            off.record_refusal(a);
        }
        assert_eq!(off.exhausted(a, 1000), None);
    }
}
