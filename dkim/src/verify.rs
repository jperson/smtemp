//! Signature verification policy and the cryptographic check (RSA
//! PKCS#1 v1.5 and Ed25519), per signature and per message (RFC 6376 §6.1).

use super::*;
// RSA's Verifier comes from `signature` 2.x (via `rsa`); Ed25519-dalek 3
// uses `signature` 3.x, so its trait is a separate import.
use ed25519_dalek::Verifier as _;

/// Whether the signature's AUID (`i=`) domain aligns with the signing
/// domain (`d=`): equal, or a subdomain, unless the key record sets the
/// strict `t=s` flag (RFC 6376 Section 6.1.1).
pub(crate) fn auid_matches(sig: &DkimSignature, key: &DkimKeyRecord) -> bool {
    let Some(identity) = sig.identity else {
        return true;
    };
    let i_domain = identity
        .rsplit_once('@')
        .map(|(_, d)| d)
        .unwrap_or(identity)
        .to_ascii_lowercase();
    let d = sig.domain.to_ascii_lowercase();

    if key.strict_identity() {
        i_domain == d
    } else {
        i_domain == d || i_domain.ends_with(&format!(".{d}"))
    }
}

/// RFC 8301 §3.2: the smallest RSA key a verifier may accept.
pub const MIN_RSA_BITS: usize = 1024;

/// Whether `sig` covers the whole canonicalised body of `msg`. With `l=`
/// shorter than the body, anything after it is unsigned: content appended to a genuinely signed message would still
/// verify and pass DMARC. With `l=` longer than the body, RFC 6376 §3.5
/// says the signature is invalid. Either way it must not count as
/// verified. [`body_hash`] still computes the `l=`-truncated hash, for
/// conformance.
pub(crate) fn covers_whole_body(msg: &RawMessage, sig: &DkimSignature) -> bool {
    match sig.body_length {
        None => true,
        Some(l) => {
            let mut len = 0usize;
            canonical_body_into(sig.body_canon, msg.body, &mut |chunk| len += chunk.len());
            l == len
        }
    }
}

/// Whether `sig` is expired at `now` (Unix seconds): `x=` is in the past
/// (RFC 6376 Section 3.5). Signatures without `x=` never expire.
pub(crate) fn is_expired(sig: &DkimSignature, now: u64) -> bool {
    sig.expiry.is_some_and(|x| x < now)
}

/// Cryptographically verify the `b=` signature of `signed_data` against the
/// public key in `key` (RFC 6376 Section 6.1, RFC 8463 for Ed25519).
/// Only `*-sha256` signatures are supported.
///
/// Returns `true` when the signature verifies, `false` when it does not
/// match.
///
/// # Errors
///
/// Structural problems: an unsupported key record version, a revoked
/// key, an unsupported or unaccepted hash, an unsupported key type, a
/// malformed or too-short key, or a malformed `b=` value.
pub fn verify_signature(
    sig: &DkimSignature,
    key: &DkimKeyRecord,
    signed_data: &[u8],
) -> Result<bool, DkimError> {
    if !key.version_ok() {
        return Err(DkimError::InvalidKey(format!(
            "unsupported key record version: {}",
            key.version
        )));
    }
    if strip_fws(&key.public_key).is_empty() {
        return Err(DkimError::RevokedKey);
    }

    // RFC 6376 §6.1.2: the key must be of the signature's algorithm
    // (otherwise an ed25519 key could be offered for an rsa-sha256 tag).
    let sig_key = sig.key_algorithm()?;
    if !sig_key.eq_ignore_ascii_case(&key.key_type) {
        return Err(DkimError::KeyTypeMismatch {
            signature: sig_key.to_string(),
            key: key.key_type.clone(),
        });
    }
    let hash = sig.hash_algorithm()?;
    // RFC 8301: SHA-1 is deprecated. Only SHA-256 is implemented, for both
    // rsa-sha256 (RFC 6376) and ed25519-sha256 (RFC 8463).
    if hash != "sha256" {
        return Err(DkimError::UnsupportedAlgorithm(hash.to_string()));
    }
    if !key.accepts_hash(hash) {
        return Err(DkimError::HashNotAccepted(hash.to_string()));
    }

    match key.key_type.to_ascii_lowercase().as_str() {
        "rsa" => verify_rsa(sig, key, signed_data),
        "ed25519" => verify_ed25519(sig, key, signed_data),
        other => Err(DkimError::UnsupportedAlgorithm(other.to_string())),
    }
}

/// Verify `sig`'s `b=` over `signed_data` with the RSA key in `key`:
/// RSA PKCS#1 v1.5 with SHA-256 (RFC 6376 Section 3.3).
///
/// Returns whether the signature matches.
///
/// # Errors
///
/// A malformed key, a key under [`MIN_RSA_BITS`], or a malformed `b=`.
fn verify_rsa(
    sig: &DkimSignature,
    key: &DkimKeyRecord,
    signed_data: &[u8],
) -> Result<bool, DkimError> {
    let key_bytes = BASE64_STANDARD
        .decode(strip_fws(&key.public_key))
        .map_err(|e| DkimError::InvalidKey(e.to_string()))?;

    // RFC 6376 specifies a DER SubjectPublicKeyInfo; accept bare PKCS#1
    // RSAPublicKey for robustness (some legacy records use it).
    let public_key = RsaPublicKey::from_public_key_der(&key_bytes)
        .or_else(|_| RsaPublicKey::from_pkcs1_der(&key_bytes))
        .map_err(|e| DkimError::InvalidKey(e.to_string()))?;
    // RFC 8301 §3.2: keys under 1024 bits MUST NOT be accepted; they are
    // cheap to factor, so anyone could forge for the domain. The rsa
    // crate already refuses keys over 4096 bits, which bounds the CPU cost.
    let bits = public_key.n().bits();
    if bits < MIN_RSA_BITS {
        return Err(DkimError::WeakKey(bits));
    }

    let sig_bytes = BASE64_STANDARD
        .decode(strip_fws(sig.signature))
        .map_err(|e| DkimError::InvalidSignature(e.to_string()))?;
    let signature = Pkcs1v15Signature::try_from(sig_bytes.as_slice())
        .map_err(|e| DkimError::InvalidSignature(e.to_string()))?;

    let verifying_key: VerifyingKey<rsa::sha2::Sha256> = VerifyingKey::new(public_key);
    Ok(verifying_key.verify(signed_data, &signature).is_ok())
}

/// Verify `sig`'s `b=` over `signed_data` with the Ed25519 key in `key`:
/// PureEdDSA over the SHA-256 digest of the canonicalized data (RFC
/// 8463). The `p=` tag is the base64 of the raw 32-byte public key.
///
/// Returns whether the signature matches.
///
/// # Errors
///
/// A malformed or wrong-length key, or a malformed `b=`.
fn verify_ed25519(
    sig: &DkimSignature,
    key: &DkimKeyRecord,
    signed_data: &[u8],
) -> Result<bool, DkimError> {
    let key_bytes: [u8; 32] = BASE64_STANDARD
        .decode(strip_fws(&key.public_key))
        .map_err(|e| DkimError::InvalidKey(e.to_string()))?
        .try_into()
        .map_err(|_| DkimError::InvalidKey("ed25519 public key must be 32 bytes".to_string()))?;
    let public_key = ed25519_dalek::VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| DkimError::InvalidKey(e.to_string()))?;

    let sig_bytes = BASE64_STANDARD
        .decode(strip_fws(sig.signature))
        .map_err(|e| DkimError::InvalidSignature(e.to_string()))?;
    let signature = ed25519_dalek::Signature::from_slice(&sig_bytes)
        .map_err(|e| DkimError::InvalidSignature(e.to_string()))?;

    let digest = Sha256::digest(signed_data);
    Ok(public_key.verify(digest.as_slice(), &signature).is_ok())
}

/// The outcome of checking one DKIM signature.
///
/// `body_hash_ok` and `signature_ok` are independent: the body hash checks
/// the message body against the `bh=` tag, while the signature check
/// verifies the signed header data (including the `bh=` tag as written)
/// against the published public key. A message is DKIM-verified only when
/// both are true.
#[derive(Debug, Clone, PartialEq)]
pub struct DkimResult<'a> {
    /// The parsed signature tags.
    pub signature: DkimSignature<'a>,
    /// The canonicalized body's hash matched the `bh=` tag.
    pub body_hash_ok: bool,
    /// The RSA/Ed25519 verification of the signed header data succeeded
    /// against the published public key.
    pub signature_ok: bool,
    /// The first structural error encountered, if any.
    pub error: Option<DkimError>,
}

/// Verify the signature `parsed` of `msg` against the key record `key`
/// at time `now` (Unix seconds). This is the DNS-free core of the
/// verifier and is fully testable offline.
///
/// Returns the result. Expiry, a partial-body `l=`, a key that doesn't
/// permit email, and a misaligned `i=` are checked first, in that order;
/// any of them records the error and skips the cryptographic check.
pub fn verify_with_key<'m>(
    msg: &RawMessage<'m>,
    parsed: &ParsedSignature<'_, 'm>,
    key: &DkimKeyRecord,
    now: u64,
) -> DkimResult<'m> {
    let sig = &parsed.signature;
    let body_hash_ok = body_hash_matches(msg, sig).unwrap_or(false);

    let mut signature_ok = false;
    let mut error = None;

    if is_expired(sig, now) {
        error = Some(DkimError::Expired);
    } else if !covers_whole_body(msg, sig) {
        error = Some(DkimError::PartialBody);
    } else if !key.permits_email() {
        error = Some(DkimError::ServiceNotPermitted);
    } else if !auid_matches(sig, key) {
        error = Some(DkimError::DomainMismatch);
    } else {
        match signed_header_data(msg, sig, parsed.header) {
            Ok(data) => match verify_signature(sig, key, &data) {
                Ok(ok) => signature_ok = ok,
                Err(e) => error = Some(e),
            },
            Err(e) => error = Some(e),
        }
    }

    DkimResult {
        signature: sig.clone(),
        body_hash_ok,
        signature_ok,
        error,
    }
}

/// The most signatures [`verify_dkim`] evaluates per message. Each
/// signature costs a key lookup, a full body canonicalization + hash, and
/// a public-key operation; without a cap a
/// 1 MiB message could carry >10,000 signature headers. Legitimate mail
/// carries a handful (author domain, ESP, a forwarder or two), so the
/// topmost (most recently added) signatures are evaluated and the rest
/// are ignored — an ignored signature simply contributes no pass.
pub const MAX_SIGNATURES: usize = 5;

/// The longest `d=` or `s=` a signature may have: a DNS name's 253
/// octets in text form (RFC 1035 §2.3.4).
pub const MAX_DNS_NAME_LEN: usize = dns::proto::MAX_NAME_OCTETS;

/// The longest `i=` a signature may have: a 64-octet local-part, `@`,
/// and a DNS name (RFC 5321 §4.5.3.1).
pub const MAX_IDENTITY_LEN: usize = 64 + 1 + MAX_DNS_NAME_LEN;

/// The most `h=` entries a signature may list. Real signatures name a few
/// dozen headers even with heavy oversigning; a longer list is refused as
/// an invalid `h=` tag, so the signature contributes no pass. Header
/// selection is linear regardless, so this only bounds the work and
/// memory one signature can ask for.
pub const MAX_SIGNED_HEADERS: usize = 256;

/// Verify every DKIM signature on the raw message `raw`: fetch each
/// signer's public key through `resolver` ([`fetch_keys`]), then check the
/// body hashes and cryptographically verify the signed header data
/// ([`verify_with_keys`], at the current time). At most
/// [`MAX_SIGNATURES`] signatures (the topmost) are evaluated.
///
/// The verification step is CPU work (canonicalization, hashing, a public
/// key operation per signature); a server should call the two halves
/// itself and run [`verify_with_keys`] off its async workers.
///
/// Returns one result per evaluated signature (a failed key lookup is
/// recorded as that result's error); an empty result means the message
/// had no parseable DKIM signature or could not be split into headers
/// and body.
pub async fn verify_dkim<'m>(raw: &'m [u8], resolver: &DnsClient) -> Vec<DkimResult<'m>> {
    let keys = fetch_keys(raw, resolver).await;
    verify_with_keys(raw, &keys, unix_now())
}

/// The public-key lookup for each signature [`verify_with_keys`] will
/// evaluate, in the same order: the key record, or why it couldn't be
/// fetched.
pub type KeyLookups = Vec<Result<DkimKeyRecord, DkimError>>;

/// The DNS half of verification: find the signatures on the raw message
/// `raw` (the topmost [`MAX_SIGNATURES`]) and fetch each signer's public
/// key through `resolver`. No canonicalization or cryptography happens
/// here.
///
/// Returns one lookup per signature, in order (empty when the message has
/// no parseable signature or can't be split into headers and body); pass
/// it, with the same `raw`, to [`verify_with_keys`].
pub async fn fetch_keys(raw: &[u8], resolver: &DnsClient) -> KeyLookups {
    let Ok(msg) = parse_raw_message(raw) else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for parsed in signatures(&msg).take(MAX_SIGNATURES) {
        keys.push(fetch_public_key(resolver, &parsed.signature).await);
    }
    keys
}

/// The CPU half of verification, with no I/O: check each signature on the
/// raw message `raw` against its key from `keys` (from [`fetch_keys`] on
/// the same `raw`) at time `now` (Unix seconds; see [`verify_with_key`]).
/// A signature whose lookup failed gets that error and no signature check;
/// its body hash is still checked.
///
/// Returns one result per signature that has a lookup, in order.
pub fn verify_with_keys<'m>(
    raw: &'m [u8],
    keys: &[Result<DkimKeyRecord, DkimError>],
    now: u64,
) -> Vec<DkimResult<'m>> {
    let Ok(msg) = parse_raw_message(raw) else {
        return Vec::new();
    };
    // The same parse and the same selection as `fetch_keys`, so the
    // signatures pair up with their lookups.
    signatures(&msg)
        .take(MAX_SIGNATURES)
        .zip(keys)
        .map(|(parsed, key)| match key {
            Ok(key) => verify_with_key(&msg, &parsed, key, now),
            Err(e) => DkimResult {
                body_hash_ok: body_hash_matches(&msg, &parsed.signature).unwrap_or(false),
                signature: parsed.signature.clone(),
                signature_ok: false,
                error: Some(e.clone()),
            },
        })
        .collect()
}

/// Returns the current time in Unix seconds (0 if the clock is before
/// 1970).
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
