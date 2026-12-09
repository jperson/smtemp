//! DKIM public-key records (RFC 6376 §3.6.1) and fetching them over DNS.

use super::*;

/// A parsed DKIM key record: the TXT record at
/// `{selector}._domainkey.{domain}`. Values are owned because the record is
/// usually fetched over DNS.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DkimKeyRecord {
    /// `v=` — key record version; verifiers accept values beginning with
    /// "DKIM1" (case-insensitive).
    pub version: String,
    /// `k=` — key type; defaults to "rsa".
    pub key_type: String,
    /// `p=` — base64 public key (DER-encoded SubjectPublicKeyInfo for RSA).
    /// An empty value means the key was revoked.
    pub public_key: String,
    /// `s=` — service types; defaults to all (`*`).
    pub service: Vec<String>,
    /// `t=` — flags (`y` = testing, `s` = strict identity), `:`-separated.
    pub flags: Vec<String>,
    /// `h=` — acceptable hash algorithms; empty means all are acceptable.
    pub hashes: Vec<String>,
}

impl DkimKeyRecord {
    /// Parse the tag list `raw` of a DKIM key TXT record, applying the
    /// defaults (`k=rsa`, `s=*`). An empty `p=` (revocation) parses; it is
    /// refused at verification.
    ///
    /// # Errors
    ///
    /// [`DkimError::InvalidKey`] when there is no `p=` tag, and
    /// [`DkimError::DuplicateTag`] when a tag occurs twice.
    pub fn parse(raw: &str) -> Result<Self, DkimError> {
        let mut version = String::new();
        let mut key_type = String::new();
        let mut public_key = None;
        let mut service = Vec::new();
        let mut flags = Vec::new();
        let mut hashes = Vec::new();

        let mut seen = HashSet::new();
        for segment in raw.split(';') {
            let Some((name, value)) = segment.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            note_tag(&mut seen, name)?;
            match name {
                "v" => version = value.to_string(),
                "k" => key_type = value.to_string(),
                "p" => public_key = Some(value.to_string()),
                "s" => service = value.split(':').map(str::trim).map(String::from).collect(),
                "t" => flags = value.split(':').map(str::trim).map(String::from).collect(),
                "h" => hashes = value.split(':').map(str::trim).map(String::from).collect(),
                _ => {} // n= and unknown tags are irrelevant to verification
            }
        }

        let public_key = public_key.ok_or(DkimError::InvalidKey("missing p= tag".to_string()))?;

        Ok(DkimKeyRecord {
            version,
            key_type: if key_type.is_empty() {
                "rsa".to_string()
            } else {
                key_type
            },
            public_key,
            service: if service.is_empty() {
                vec!["*".to_string()]
            } else {
                service
            },
            flags,
            hashes,
        })
    }

    /// Whether the record permits use for email (RFC 6376 Section 3.6.1.4).
    pub(crate) fn permits_email(&self) -> bool {
        self.service
            .iter()
            .any(|s| s == "*" || s.eq_ignore_ascii_case("email"))
    }

    /// Whether `hash` (e.g. "sha256") is acceptable; an empty `h=` tag
    /// accepts all hash algorithms.
    pub(crate) fn accepts_hash(&self, hash: &str) -> bool {
        self.hashes.is_empty() || self.hashes.iter().any(|h| h.eq_ignore_ascii_case(hash))
    }

    /// Whether the record version is usable (absent, or begins with
    /// "DKIM1" case-insensitively).
    pub(crate) fn version_ok(&self) -> bool {
        self.version.is_empty() || self.version.to_ascii_lowercase().starts_with("dkim1")
    }

    /// Whether the `t=s` (strict identity) flag is set.
    pub(crate) fn strict_identity(&self) -> bool {
        self.flags.iter().any(|f| f == "s")
    }
}

/// Fetch the DKIM public key record for signature `sig`: TXT at
/// `{selector}._domainkey.{domain}`, through `resolver` (the shared
/// DNS-over-TLS client).
///
/// Returns the first TXT answer that parses as a key record.
///
/// # Errors
///
/// [`DkimError::KeyLookupFailed`] when the lookup gave no definite answer
/// (a failed or timed-out query, or a server error such as SERVFAIL): a
/// temporary condition, see [`DkimError::is_temporary`].
/// [`DkimError::NoKeyRecord`] when the name definitely has no key: no
/// such name, no TXT records, or none that parses.
pub async fn fetch_public_key(
    resolver: &DnsClient,
    sig: &DkimSignature<'_>,
) -> Result<DkimKeyRecord, DkimError> {
    let name = sig.key_query_name();
    let txts = match resolver
        .lookup(&name, 0x10, |r| match r {
            dns::proto::QType::TXT(txt) => Some(txt),
            _ => None,
        })
        .await
    {
        dns::Lookup::Found(txts) => txts,
        dns::Lookup::Absent => return Err(DkimError::NoKeyRecord(name)),
        dns::Lookup::TempError(reason) => return Err(DkimError::KeyLookupFailed(reason)),
    };
    txts.iter()
        .find_map(|txt| DkimKeyRecord::parse(txt.trim()).ok())
        .ok_or(DkimError::NoKeyRecord(name))
}

#[cfg(test)]
mod tests {
    use crate::*;

    /// DKIM key record tags parse: key type, public key, service type,
    /// flags, and the hash restriction list.
    #[test]
    fn test_parse_key_record() {
        let key = DkimKeyRecord::parse("v=DKIM1; k=rsa; p=MIIBIjAN; s=email; t=s:y; h=sha256:sha1")
            .unwrap();
        assert_eq!(key.version, "DKIM1");
        assert_eq!(key.key_type, "rsa");
        assert_eq!(key.public_key, "MIIBIjAN");
        assert_eq!(key.service, vec!["email"]);
        assert_eq!(key.flags, vec!["s", "y"]);
        assert_eq!(key.hashes, vec!["sha256", "sha1"]);
        assert!(key.permits_email());
        assert!(key.accepts_hash("sha256"));
        assert!(!key.accepts_hash("sha512"));

        // Defaults per RFC 6376 Section 3.6.1.
        let default = DkimKeyRecord::parse("p=abc").unwrap();
        assert_eq!(default.key_type, "rsa");
        assert_eq!(default.service, vec!["*"]);
        assert!(default.hashes.is_empty());
        assert!(default.accepts_hash("sha256"));
        assert!(default.version_ok());
        assert!(default.permits_email());
        assert!(!default.strict_identity());

        // A missing p= tag is unusable; an empty one means revoked.
        assert!(DkimKeyRecord::parse("v=DKIM1; k=rsa").is_err());
        let revoked = DkimKeyRecord::parse("v=DKIM1; p=").unwrap();
        assert!(strip_fws(&revoked.public_key).is_empty());

        // An unknown version is rejected by verification, not parsing.
        let bad_version = DkimKeyRecord::parse("v=DKIM2; p=abc").unwrap();
        assert!(!bad_version.version_ok());
    }

    /// Fetches protonmail's real DKIM key over DNS-over-TLS. Opt-in, because
    /// it touches the network.
    #[tokio::test]
    #[ignore = "hits live DNS (DoT to 1.1.1.1)"]
    async fn live_fetch_public_key() {
        let sig = DkimSignature::parse(
            "v=1; a=rsa-sha256; b=x; bh=x; d=protonmail.com; s=protonmail3; h=From",
        )
        .unwrap();
        let resolver = DnsClient::new("1.1.1.1".parse().unwrap());
        let key = fetch_public_key(&resolver, &sig).await.unwrap();
        assert_eq!(key.key_type, "rsa");
        assert!(key.public_key.len() > 100, "key material looks truncated");
    }
}
