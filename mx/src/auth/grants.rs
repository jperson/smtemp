//! Sender grants (`--auth-senders`): the addresses and domains each AUTH
//! login may send as.

use crate::address::split_address;
use anyhow::{Result, bail};
use std::collections::{HashMap, HashSet};

/// What one login may send as.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Grant {
    /// Exact addresses, normalized (see [`normalize`]).
    addresses: HashSet<String>,
    /// Whole domains (`@example.org` in the spec), lowercased.
    domains: HashSet<String>,
}

/// Per-login sender grants, from `--auth-senders`.
///
/// Spec: comma-separated `user=grant|grant|...` entries, where a grant is
/// either an exact address (`alice@example.org`) or a whole domain
/// (`@example.org`). Example:
/// `alice=alice@example.org|@example.net,bob=bob@example.org`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SenderGrants {
    /// Login name -> what that login may send as.
    by_user: HashMap<String, Grant>,
}

impl SenderGrants {
    /// Whether the spec gives `user` a grant (even an empty one).
    pub(super) fn has_grant(&self, user: &str) -> bool {
        self.by_user.contains_key(user)
    }

    /// The logins the spec names.
    pub(super) fn users(&self) -> impl Iterator<Item = &String> {
        self.by_user.keys()
    }

    /// Parse an `--auth-senders` `spec` (format above).
    ///
    /// # Errors
    ///
    /// An entry without `=` or with an empty user, a grant that has no
    /// `@` (including an empty grant list), a grant with an implausible
    /// domain, or a login listed twice.
    pub fn parse(spec: &str) -> Result<Self> {
        let mut by_user: HashMap<String, Grant> = HashMap::new();
        for entry in spec.split(',') {
            let entry = entry.trim();
            let Some((user, grants)) = entry.split_once('=') else {
                bail!("--auth-senders entries must be user=address|@domain, got {entry:?}");
            };
            let user = user.trim();
            if user.is_empty() {
                bail!("--auth-senders entry {entry:?} has no user");
            }
            let mut grant = Grant::default();
            for item in grants.split('|').map(str::trim) {
                let Some((local, domain)) = split_address(item) else {
                    bail!(
                        "--auth-senders grant {item:?} for {user:?} must be an address or @domain"
                    );
                };
                let Some(domain) = domain::normalize_domain(domain) else {
                    bail!("--auth-senders grant {item:?} for {user:?} has an invalid domain");
                };
                if local.is_empty() {
                    grant.domains.insert(domain);
                } else {
                    grant.addresses.insert(normalize(local, &domain));
                }
            }
            if by_user.insert(user.to_string(), grant).is_some() {
                bail!("--auth-senders lists {user:?} more than once");
            }
        }
        Ok(SenderGrants { by_user })
    }

    /// May login `user` send as `local@domain`?
    ///
    /// Returns `true` when `user` has a grant for the exact address or for
    /// the whole domain; `false` for an unknown login, an empty
    /// local-part, or an implausible domain.
    ///
    /// The domain is compared case-insensitively (DNS names are). The
    /// local-part is compared ASCII-case-insensitively too: RFC 5321
    /// leaves its case to the receiving host, and every hosted mailbox here
    /// is case-insensitive, so `Alice@` is the same mailbox as `alice@`.
    /// Being looser here never grants another user's mailbox.
    pub fn permits(&self, user: &str, local: &str, domain: &str) -> bool {
        let Some(grant) = self.by_user.get(user) else {
            return false;
        };
        let Some(domain) = domain::normalize_domain(domain) else {
            return false;
        };
        if local.is_empty() {
            return false;
        }
        grant.domains.contains(&domain) || grant.addresses.contains(&normalize(local, &domain))
    }
}

/// Returns `local@domain` with `local` ASCII-lowercased. `domain` must
/// already be normalized ([`domain::normalize_domain`]).
fn normalize(local: &str, domain: &str) -> String {
    format!("{}@{domain}", local.to_ascii_lowercase())
}
