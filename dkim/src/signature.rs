//! `DKIM-Signature` header parsing (RFC 6376 §3.5) and finding the
//! signatures in a message.

use super::*;

/// A parsed `DKIM-Signature` header (RFC 6376 Section 3.5).
///
/// Tag values borrow from the raw header text. FWS inside tag values (e.g.
/// folded `b=`/`bh=` base64) is preserved in the slices; use [`strip_fws`]
/// or the comparison helpers to get the pure values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimSignature<'a> {
    /// `v=` — signature version, must be "1".
    pub version: &'a str,
    /// `a=` — algorithm, e.g. "rsa-sha256" or "ed25519-sha256".
    pub algorithm: &'a str,
    /// `b=` — signature data (base64, possibly folded).
    pub signature: &'a str,
    /// `bh=` — body hash (base64, possibly folded).
    pub body_hash: &'a str,
    /// `c=` header canonicalization ("simple" or "relaxed").
    pub header_canon: &'a str,
    /// `c=` body canonicalization ("simple" or "relaxed").
    pub body_canon: &'a str,
    /// `d=` — signing domain (SDID).
    pub domain: &'a str,
    /// `s=` — selector.
    pub selector: &'a str,
    /// `h=` — signed header field names, in signed order.
    pub signed_headers: Vec<&'a str>,
    /// `i=` — identity (AUID) of the agent on whose behalf the message is
    /// signed; its domain must match `d=`.
    pub identity: Option<&'a str>,
    /// `l=` — body length count.
    pub body_length: Option<usize>,
    /// `t=` — signature timestamp.
    pub timestamp: Option<u64>,
    /// `x=` — signature expiry.
    pub expiry: Option<u64>,
}

impl<'a> DkimSignature<'a> {
    /// Parse the tag list `raw` of a `DKIM-Signature` header value
    /// (everything after the colon). `c=` defaults to `simple/simple`.
    ///
    /// # Errors
    ///
    /// [`DkimError::MissingTag`] for an absent `v`, `a`, `b`, `bh`, `d`,
    /// `s` or `h` tag; [`DkimError::InvalidTag`] for an unusable value
    /// (see its docs).
    pub fn parse(raw: &'a str) -> Result<Self, DkimError> {
        let mut version = None;
        let mut algorithm = None;
        let mut signature = None;
        let mut body_hash = None;
        let mut canon = None;
        let mut domain = None;
        let mut selector = None;
        // Annotated explicitly: the collect target is otherwise left to a
        // diverging inference variable (rust issue #156047).
        let mut signed_headers: Option<Vec<&'a str>> = None;
        let mut identity = None;
        let mut body_length = None;
        let mut timestamp = None;
        let mut expiry = None;

        let mut seen = HashSet::new();
        for segment in raw.split(';') {
            let Some((name, value)) = segment.split_once('=') else {
                continue;
            };
            let name = trim_fws_str(name);
            let value = trim_fws_str(value);
            note_tag(&mut seen, name)?;
            match name {
                "v" => version = Some(value),
                "a" => algorithm = Some(value),
                "b" => signature = Some(value),
                "bh" => body_hash = Some(value),
                "c" => canon = Some(value),
                "d" => domain = Some(value),
                "s" => selector = Some(value),
                "i" => identity = Some(value),
                "h" => {
                    let headers: Vec<&str> = value
                        .split(':')
                        .map(trim_fws_str)
                        .filter(|h| !h.is_empty())
                        .collect();
                    if headers.len() > MAX_SIGNED_HEADERS {
                        return Err(DkimError::InvalidTag("h"));
                    }
                    signed_headers = Some(headers);
                }
                "l" => {
                    body_length = Some(
                        trim_fws_str(value)
                            .parse()
                            .map_err(|_| DkimError::InvalidTag("l"))?,
                    )
                }
                "t" => {
                    timestamp = Some(
                        trim_fws_str(value)
                            .parse()
                            .map_err(|_| DkimError::InvalidTag("t"))?,
                    )
                }
                "x" => {
                    expiry = Some(
                        trim_fws_str(value)
                            .parse()
                            .map_err(|_| DkimError::InvalidTag("x"))?,
                    )
                }
                _ => {} // q=, z= and unknown tags are not needed for verification
            }
        }

        let version = version.ok_or(DkimError::MissingTag("v"))?;
        if version != "1" {
            return Err(DkimError::InvalidTag("v"));
        }

        let (header_canon, body_canon) = match canon {
            Some(c) => match c.split_once('/') {
                Some((h, b)) => (h, b),
                None => (c, "simple"),
            },
            // RFC 6376 Section 3.5: default is "simple/simple".
            None => ("simple", "simple"),
        };

        let signed_headers = signed_headers.ok_or(DkimError::MissingTag("h"))?;
        if signed_headers.is_empty() {
            return Err(DkimError::InvalidTag("h"));
        }
        // RFC 6376 §6.1.1: a signature that doesn't sign From must be
        // ignored, or the From header could be replaced on a genuinely
        // signed message and still verify.
        if !signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("from"))
        {
            return Err(DkimError::InvalidTag("h"));
        }

        // `d=` and `s=` name DNS names (the key lives at
        // `s._domainkey.d`), so neither can be longer than one: RFC 6376
        // §3.5 caps `d=` at 255 octets, and DNS caps any name at 253 in
        // text form. Refused here, before either is used: both are copied
        // into the delivered message, the spool metadata and the log.
        let domain = domain.ok_or(DkimError::MissingTag("d"))?;
        if domain.len() > MAX_DNS_NAME_LEN {
            return Err(DkimError::InvalidTag("d"));
        }
        let selector = selector.ok_or(DkimError::MissingTag("s"))?;
        if selector.len() > MAX_DNS_NAME_LEN {
            return Err(DkimError::InvalidTag("s"));
        }
        if identity.is_some_and(|i| i.len() > MAX_IDENTITY_LEN) {
            return Err(DkimError::InvalidTag("i"));
        }

        Ok(DkimSignature {
            version,
            algorithm: algorithm.ok_or(DkimError::MissingTag("a"))?,
            signature: signature.ok_or(DkimError::MissingTag("b"))?,
            body_hash: body_hash.ok_or(DkimError::MissingTag("bh"))?,
            header_canon,
            body_canon,
            domain,
            selector,
            signed_headers,
            identity,
            body_length,
            timestamp,
            expiry,
        })
    }

    /// Returns the DNS name to query for the public key:
    /// `{selector}._domainkey.{domain}`.
    pub fn key_query_name(&self) -> String {
        format!("{}._domainkey.{}", self.selector, self.domain)
    }

    /// Returns the hash algorithm named by `a=` (the part after the last
    /// '-', e.g. `sha256`).
    ///
    /// # Errors
    ///
    /// [`DkimError::UnsupportedAlgorithm`] when `a=` has no '-'.
    pub(crate) fn hash_algorithm(&self) -> Result<&'a str, DkimError> {
        self.algorithm
            .rsplit_once('-')
            .map(|(_, hash)| hash)
            .ok_or_else(|| DkimError::UnsupportedAlgorithm(self.algorithm.to_string()))
    }

    /// Returns the key algorithm of `a=` (`rsa` in `rsa-sha256`).
    ///
    /// # Errors
    ///
    /// [`DkimError::UnsupportedAlgorithm`] when `a=` has no `-`.
    pub(crate) fn key_algorithm(&self) -> Result<&'a str, DkimError> {
        self.algorithm
            .rsplit_once('-')
            .map(|(key, _)| key)
            .ok_or_else(|| DkimError::UnsupportedAlgorithm(self.algorithm.to_string()))
    }
}

/// One `DKIM-Signature` header found in a message, paired with its parsed
/// tags.
#[derive(Debug)]
pub struct ParsedSignature<'a, 'm> {
    /// The parsed signature tags.
    pub signature: DkimSignature<'m>,
    /// The raw header the signature was parsed from. Note the two
    /// lifetimes: the header lives inside the `RawMessage`, while the
    /// signature's tag values borrow from the original raw message bytes.
    pub header: &'a RawHeader<'m>,
}

/// Find every `DKIM-Signature` in `msg` (multiple are common and all must
/// be checked independently).
///
/// Returns the parsed signatures in header order (topmost first).
/// Signatures that are not valid UTF-8 or fail tag parsing are skipped.
pub fn find_signatures<'a, 'm>(msg: &'a RawMessage<'m>) -> Vec<ParsedSignature<'a, 'm>> {
    signatures(msg).collect()
}

/// The signatures of `msg`, as [`find_signatures`] finds them, parsed
/// lazily: a verifier that evaluates only the topmost [`MAX_SIGNATURES`]
/// takes them from here, so the headers after those are never parsed.
pub(crate) fn signatures<'a, 'm>(
    msg: &'a RawMessage<'m>,
) -> impl Iterator<Item = ParsedSignature<'a, 'm>> + 'a {
    msg.headers
        .iter()
        .filter(|h| h.name_eq("dkim-signature"))
        .filter_map(|h| {
            let raw = std::str::from_utf8(h.raw_value).ok()?;
            DkimSignature::parse(raw)
                .ok()
                .map(|signature| ParsedSignature {
                    signature,
                    header: h,
                })
        })
}
