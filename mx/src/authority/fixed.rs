//! [`StaticAuthority`]: the fallback when no authority file is configured.
//!
//! When no authority is configured, [`StaticAuthority`] serves
//! `--local-domains`: every local-part at a hosted domain is accepted and
//! routes to itself. Footgun: that accepts any address, so never use it on
//! an internet-facing server.

use super::{AuthorityUnavailable, Recipient, RecipientResolver, Resolution, ResolveFuture};
use crate::address::split_address;

/// The fallback authority: every local-part at a hosted domain is
/// accepted and routes to itself, with no user or key. Used when no
/// `--authority` file is configured (development and tests); production
/// runs with a real authority (see the module docs for why).
#[derive(Debug, Clone)]
pub struct StaticAuthority {
    /// Hosted domains, lowercased.
    domains: std::collections::HashSet<String>,
}

impl StaticAuthority {
    /// Host `domains` (lowercased). Every local-part at them accepts;
    /// everything else is [`Resolution::NotHosted`].
    pub fn new(domains: impl IntoIterator<Item = String>) -> Self {
        StaticAuthority {
            domains: domains
                .into_iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
        }
    }
}

impl RecipientResolver for StaticAuthority {
    fn name(&self) -> &str {
        "static"
    }

    fn resolve<'a>(&'a self, address: &'a str) -> ResolveFuture<'a> {
        Box::pin(std::future::ready(self.lookup(address)))
    }
}

impl StaticAuthority {
    /// The in-memory lookup behind [`RecipientResolver::resolve`].
    fn lookup(&self, address: &str) -> Result<Resolution, AuthorityUnavailable> {
        let addr = address.trim().to_ascii_lowercase();
        let Some((_, domain)) = split_address(&addr) else {
            return Err(AuthorityUnavailable(format!(
                "malformed address {address:?}"
            )));
        };
        if self.domains.contains(domain) {
            Ok(Resolution::Accept(Recipient {
                user: None,
                mailbox: addr,
                public_key: None,
                key_generation: None,
                max_message_bytes: None,
                quota_bytes: None,
            }))
        } else {
            Ok(Resolution::NotHosted)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The static fallback: every local-part at a hosted domain accepts,
    /// case-insensitively; other domains are not hosted.
    #[tokio::test]
    async fn static_authority_accepts_any_local_part() {
        let authority = StaticAuthority::new(vec!["Example.ORG".into(), "example.net".into()]);
        assert!(matches!(
            authority.resolve("Anything@EXAMPLE.org").await.unwrap(),
            Resolution::Accept(_)
        ));
        assert_eq!(
            authority.resolve("x@foreign.example").await.unwrap(),
            Resolution::NotHosted
        );
    }
}
