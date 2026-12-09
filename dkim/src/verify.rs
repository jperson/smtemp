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

#[cfg(test)]
mod tests {
    use crate::fixtures::parsed;
    use crate::*;
    use mailparse::parse_raw_message;
    use rsa::pkcs8::EncodePublicKey as _;
    use rsa::signature::{SignatureEncoding as _, Signer as _};

    /// RFC 6376 Section 3.6.1 AUID alignment: `i=` equal to or a
    /// subdomain of `d=` aligns, unless the key record sets `t=s`.
    #[test]
    fn test_auid_matching() {
        let key = DkimKeyRecord::parse("v=DKIM1; p=abc").unwrap();
        let parse_i = |i: &'static str| DkimSignature::parse(i).unwrap();

        let sub =
            parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=@sub.example.org");
        let same =
            parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=@example.org");
        let upper =
            parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=user@EXAMPLE.ORG");
        let other =
            parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=@other.net");
        let prefix =
            parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=@notexample.org");

        assert!(auid_matches(&sub, &key)); // subdomain
        assert!(auid_matches(&same, &key)); // exact
        assert!(auid_matches(&upper, &key)); // case-insensitive
        assert!(!auid_matches(&other, &key));
        assert!(!auid_matches(&prefix, &key)); // no prefix match

        // t=s: the AUID domain must equal d= exactly.
        let strict = DkimKeyRecord::parse("v=DKIM1; p=abc; t=s").unwrap();
        assert!(!auid_matches(&sub, &strict));
        assert!(auid_matches(&same, &strict));

        // No i= tag: always aligned.
        let no_i = DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From")
            .unwrap();
        assert!(auid_matches(&no_i, &key));
    }

    /// The `x=` expiry comparison: exactly at the timestamp is not yet
    /// expired, one second later is.
    #[test]
    fn test_expiry() {
        let sig =
            DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=d; s=s; h=From; x=1000").unwrap();
        assert!(is_expired(&sig, 1001));
        assert!(!is_expired(&sig, 1000)); // x= == now is not yet expired
        assert!(!is_expired(&sig, 999));

        let no_x = DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=d; s=s; h=From").unwrap();
        assert!(!is_expired(&no_x, u64::MAX));
    }

    /// RSA end-to-end: sign the test message's DKIM-Signature with a
    /// generated RSA key, publish the matching key record, and verify -
    /// the full RFC 6376 verification path.
    #[test]
    fn rsa_sign_and_verify_end_to_end() {
        use rsa::pkcs1v15::SigningKey;
        use rsa::pkcs8::EncodePublicKey as _;
        use rsa::signature::Signer;

        let mut rng = rand_core::OsRng;
        let private = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let public_der = private.to_public_key().to_public_key_der().unwrap();
        let key = DkimKeyRecord::parse(&format!(
            "v=DKIM1; k=rsa; p={}",
            BASE64_STANDARD.encode(public_der.as_bytes())
        ))
        .unwrap();

        let template = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=sel1;\r\n\th=From:Subject; bh=PLACEHOLDER_BH; b=PLACEHOLDER_SIG\r\nFrom: Test Sender <test@example.org>\r\nSubject: Sign test\r\n\r\nTest body.\r\n";

        // 1. Compute the real body hash and splice it in (the bh= tag is
        //    itself signed, so it must be final before signing).
        let step0 = parse_raw_message(template.as_bytes()).unwrap();
        let sig0 = &find_signatures(&step0)[0].signature;
        let bh = body_hash(&step0, sig0).unwrap();
        let step1 = template.replace("PLACEHOLDER_BH", &bh);

        // 2. Build the signed header data. The b= value is deleted from the
        //    data, so the placeholder never enters the signature.
        let msg1 = parse_raw_message(step1.as_bytes()).unwrap();
        let parsed1 = &find_signatures(&msg1)[0];
        let data = signed_header_data(&msg1, &parsed1.signature, parsed1.header).unwrap();

        // 3. Sign and splice the signature in.
        let signing_key: SigningKey<rsa::sha2::Sha256> = SigningKey::new(private);
        let signature = signing_key.sign(&data);
        let sig_bytes: Box<[u8]> = signature.into();
        let final_message = step1.replace("PLACEHOLDER_SIG", &BASE64_STANDARD.encode(sig_bytes));

        // 4. Verify the intact message.
        let final_bytes = final_message.as_bytes().to_vec();
        let msg = parse_raw_message(&final_bytes).unwrap();
        let parsed = &find_signatures(&msg)[0];
        let result = verify_with_key(&msg, parsed, &key, 0);
        assert!(result.body_hash_ok, "body hash should match");
        assert!(result.signature_ok, "signature should verify");
        assert_eq!(result.error, None);

        // 5. Tampered signed header: body hash still matches, signature
        //    fails.
        let tampered_hdr = final_message.replace("Sign test", "Sign test!");
        let msg2 = parse_raw_message(tampered_hdr.as_bytes()).unwrap();
        let parsed2 = &find_signatures(&msg2)[0];
        let r2 = verify_with_key(&msg2, parsed2, &key, 0);
        assert!(r2.body_hash_ok);
        assert!(!r2.signature_ok);

        // 6. Tampered body: body hash fails, but the signature still
        //    verifies — it covers the bh= tag as written, not the body.
        //    Overall DKIM verdict must require BOTH to pass.
        let tampered_body = final_message.replace("Test body.", "Test body tampered.");
        let msg3 = parse_raw_message(tampered_body.as_bytes()).unwrap();
        let parsed3 = &find_signatures(&msg3)[0];
        let r3 = verify_with_key(&msg3, parsed3, &key, 0);
        assert!(!r3.body_hash_ok);
        assert!(r3.signature_ok);
    }

    /// Ed25519 end-to-end (RFC 8463): sign with a generated Ed25519
    /// key and verify through the same path.
    #[test]
    fn ed25519_sign_and_verify_end_to_end() {
        use ed25519_dalek::{Signer as _, SigningKey};

        // A fixed seed: the test only needs a stable, deterministic key.
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let key = DkimKeyRecord::parse(&format!(
            "v=DKIM1; k=ed25519; p={}",
            BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes())
        ))
        .unwrap();

        let template = "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=sel1;\r\n\th=From:Subject; bh=PLACEHOLDER_BH; b=PLACEHOLDER_SIG\r\nFrom: Ed Example <ed@example.org>\r\nSubject: Ed sign test\r\n\r\nEd test body.\r\n";

        let step0 = parse_raw_message(template.as_bytes()).unwrap();
        let sig0 = &find_signatures(&step0)[0].signature;
        let bh = body_hash(&step0, sig0).unwrap();
        let step1 = template.replace("PLACEHOLDER_BH", &bh);

        let msg1 = parse_raw_message(step1.as_bytes()).unwrap();
        let parsed1 = &find_signatures(&msg1)[0];
        let data = signed_header_data(&msg1, &parsed1.signature, parsed1.header).unwrap();

        // RFC 8463: PureEdDSA over the SHA-256 digest of the canonicalized
        // signed header data.
        let signature = signing_key.sign(Sha256::digest(&data).as_slice());
        let final_message = step1.replace(
            "PLACEHOLDER_SIG",
            &BASE64_STANDARD.encode(signature.to_bytes()),
        );

        // Positive: intact message verifies.
        let final_bytes = final_message.as_bytes().to_vec();
        let msg = parse_raw_message(&final_bytes).unwrap();
        let parsed = &find_signatures(&msg)[0];
        let result = verify_with_key(&msg, parsed, &key, 0);
        assert!(result.body_hash_ok, "body hash should match");
        assert!(result.signature_ok, "signature should verify");
        assert_eq!(result.error, None);

        // Negative: tampered signed header fails verification.
        let tampered = final_message.replace("Ed sign test", "Ed sign test!");
        let msg2 = parse_raw_message(tampered.as_bytes()).unwrap();
        let parsed2 = &find_signatures(&msg2)[0];
        let r2 = verify_with_key(&msg2, parsed2, &key, 0);
        assert!(r2.body_hash_ok);
        assert!(!r2.signature_ok);

        // Negative: an Ed25519 key must not verify via an RSA key record.
        let wrong_type = DkimKeyRecord::parse(&format!(
            "v=DKIM1; k=rsa; p={}",
            BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes())
        ))
        .unwrap();
        let r3 = verify_with_key(&msg, parsed, &wrong_type, 0);
        assert!(!r3.signature_ok);
        assert_eq!(
            r3.error,
            Some(DkimError::KeyTypeMismatch {
                signature: "ed25519".into(),
                key: "rsa".into()
            }),
            "refused before any cryptography (RFC 6376 section 6.1.2)"
        );
    }

    /// A signature made by a different key must not verify: the body
    /// hash may match, the signature must not.
    #[test]
    fn verify_rejects_mismatched_key() {
        use rsa::pkcs8::EncodePublicKey as _;

        // A DIFFERENT key than the one that signed: the signature must not
        // verify.
        let mut rng = rand_core::OsRng;
        let other = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let other_der = other.to_public_key().to_public_key_der().unwrap();
        let wrong_key = DkimKeyRecord::parse(&format!(
            "v=DKIM1; k=rsa; p={}",
            BASE64_STANDARD.encode(other_der.as_bytes())
        ))
        .unwrap();

        let msg = parsed();
        let parsed = &find_signatures(&msg)[0];
        let result = verify_with_key(&msg, parsed, &wrong_key, 0);
        assert!(!result.signature_ok);
    }

    /// No matter how many signature headers a message carries, at most MAX_SIGNATURES are evaluated (each one
    /// costs a DNS lookup, a body hash, and a public-key operation). The
    /// resolver points at a closed local port, so every key lookup fails
    /// fast and offline.
    #[tokio::test]
    async fn signature_count_is_capped() {
        let mut raw = Vec::new();
        for i in 0..50 {
            raw.extend_from_slice(
                format!(
                    "DKIM-Signature: v=1; a=rsa-sha256; d=d{i}.invalid; s=s; h=From; bh=AAAA; b=AAAA\r\n"
                )
                .as_bytes(),
            );
        }
        raw.extend_from_slice(b"From: a@example.org\r\n\r\nbody\r\n");

        let resolver = DnsClient::with_timeout(
            "127.0.0.1".parse().unwrap(),
            std::time::Duration::from_millis(500),
        );
        let results = verify_dkim(&raw, &resolver).await;
        assert_eq!(results.len(), MAX_SIGNATURES);
        // The topmost signatures are the ones evaluated.
        assert_eq!(results[0].signature.domain, "d0.invalid");
    }

    /// Sign `template` (with `PLACEHOLDER_BH`/`PLACEHOLDER_SIG` in its
    /// DKIM-Signature) with a fresh Ed25519 key; returns the signed bytes
    /// and the matching key record.
    fn ed25519_signed(template: &[u8]) -> (Vec<u8>, DkimKeyRecord) {
        use ed25519_dalek::{Signer as _, SigningKey};

        fn replace(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
            let at = hay.windows(from.len()).position(|w| w == from).unwrap();
            [&hay[..at], to, &hay[at + from.len()..]].concat()
        }

        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let key = DkimKeyRecord::parse(&format!(
            "v=DKIM1; k=ed25519; p={}",
            BASE64_STANDARD.encode(signing_key.verifying_key().to_bytes())
        ))
        .unwrap();

        let step0 = parse_raw_message(template).unwrap();
        let bh = body_hash(&step0, &find_signatures(&step0)[0].signature).unwrap();
        let step1 = replace(template, b"PLACEHOLDER_BH", bh.as_bytes());
        let msg1 = parse_raw_message(&step1).unwrap();
        let parsed1 = &find_signatures(&msg1)[0];
        let data = signed_header_data(&msg1, &parsed1.signature, parsed1.header).unwrap();
        let signature = signing_key.sign(Sha256::digest(&data).as_slice());
        let signed = replace(
            &step1,
            b"PLACEHOLDER_SIG",
            BASE64_STANDARD.encode(signature.to_bytes()).as_bytes(),
        );
        (signed, key)
    }

    /// DKIM works on the raw view, so a signed message whose headers the
    /// typed grammar rejects — non-UTF-8 bytes, or comments nested past
    /// mailparse's bound — still verifies, and deep nesting never reaches
    /// the recursive grammar at all.
    #[test]
    fn verifies_messages_the_typed_parser_rejects() {
        let deep = format!("{}{}", "(".repeat(100_000), ")".repeat(100_000));
        let templates: [Vec<u8>; 2] = [
            b"DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=sel1; h=From:Subject; bh=PLACEHOLDER_BH; b=PLACEHOLDER_SIG\r\nFrom: ed@example.org\r\nSubject: caf\xe9\r\n\r\nbody\r\n".to_vec(),
            format!("DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=sel1; h=From:Received; bh=PLACEHOLDER_BH; b=PLACEHOLDER_SIG\r\nReceived: {deep}a@b\r\nFrom: ed@example.org\r\n\r\nbody\r\n").into_bytes(),
        ];
        for template in templates {
            assert!(mailparse::parse_message(&template).is_err());
            let (signed, key) = ed25519_signed(&template);
            // On a worker-sized stack, as in the server.
            let ok = std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || {
                    let msg = parse_raw_message(&signed).unwrap();
                    let parsed = &find_signatures(&msg)[0];
                    let r = verify_with_key(&msg, parsed, &key, 0);
                    r.body_hash_ok && r.signature_ok
                })
                .unwrap()
                .join()
                .unwrap();
            assert!(ok, "signature should verify");
        }
    }

    // Verifier policy: weak keys, partial-body `l=`, and signatures that
    // don't sign From. Each is tested by genuinely signing a message, then
    // attacking it.

    /// RSA-sign `template` (with `BH`/`SIG` placeholders) using a fresh key
    /// of `bits`; returns the signed message and the key record.
    fn rsa_signed(template: &str, bits: usize) -> (Vec<u8>, DkimKeyRecord) {
        let private = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, bits).unwrap();
        let der = private.to_public_key().to_public_key_der().unwrap();
        let key = DkimKeyRecord::parse(&format!(
            "v=DKIM1; k=rsa; p={}",
            BASE64_STANDARD.encode(der.as_bytes())
        ))
        .unwrap();
        let m0 = parse_raw_message(template.as_bytes()).unwrap();
        let bh = body_hash(&m0, &find_signatures(&m0)[0].signature).unwrap();
        let step1 = template.replace("BH", &bh);
        let m1 = parse_raw_message(step1.as_bytes()).unwrap();
        let p = &find_signatures(&m1)[0];
        let data = signed_header_data(&m1, &p.signature, p.header).unwrap();
        let signer: rsa::pkcs1v15::SigningKey<rsa::sha2::Sha256> =
            rsa::pkcs1v15::SigningKey::new(private);
        let sig = BASE64_STANDARD.encode(signer.sign(&data).to_vec());
        (step1.replace("SIG", &sig).into_bytes(), key)
    }

    fn verify(msg: &[u8], key: &DkimKeyRecord) -> DkimResult<'static> {
        let msg: &'static [u8] = Box::leak(msg.to_vec().into_boxed_slice());
        let m: &'static RawMessage<'static> = Box::leak(Box::new(parse_raw_message(msg).unwrap()));
        let p = &find_signatures(m)[0];
        verify_with_key(m, p, key, 0)
    }

    const SIGNED: &str = "DKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=victim.example; s=s; h=From:Subject; bh=BH; b=SIG\r\nFrom: ceo@victim.example\r\nSubject: hi\r\n\r\nhello\r\n";

    /// `verify_with_keys` pairs each signature with its lookup from
    /// `fetch_keys` order: a fetched key verifies, a failed lookup records
    /// its error (with the body hash still checked), and a missing lookup
    /// means no result.
    #[test]
    fn verify_with_keys_pairs_signatures_with_lookups() {
        let (msg, key) = rsa_signed(SIGNED, 1024);
        let ok = verify_with_keys(&msg, &[Ok(key)], 0);
        assert_eq!(ok.len(), 1);
        assert!(
            ok[0].signature_ok && ok[0].body_hash_ok,
            "{:?}",
            ok[0].error
        );

        let failed = verify_with_keys(
            &msg,
            &[Err(DkimError::NoKeyRecord(
                "s._domainkey.victim.example".into(),
            ))],
            0,
        );
        assert!(!failed[0].signature_ok);
        assert!(failed[0].body_hash_ok, "the body hash is still checked");
        assert_eq!(
            failed[0].error,
            Some(DkimError::NoKeyRecord("s._domainkey.victim.example".into()))
        );

        assert!(verify_with_keys(&msg, &[], 0).is_empty());
    }

    /// RFC 8301: a 512-bit key never verifies; 1024 bits does.
    #[test]
    fn weak_rsa_keys_are_refused() {
        let (msg, key) = rsa_signed(SIGNED, 512);
        let r = verify(&msg, &key);
        assert!(!r.signature_ok);
        assert!(
            matches!(r.error, Some(DkimError::WeakKey(512))),
            "{:?}",
            r.error
        );

        let (msg, key) = rsa_signed(SIGNED, 1024);
        assert!(verify(&msg, &key).signature_ok);
    }

    /// `l=`: content appended past the signed length must not verify, and
    /// an `l=` covering exactly the body still does.
    #[test]
    fn partial_body_signatures_never_verify() {
        let template = SIGNED.replace("s=s;", "s=s; l=7;");
        let (msg, key) = rsa_signed(&template, 1024);
        assert!(
            verify(&msg, &key).signature_ok,
            "l= equal to the body length"
        );

        let mut tampered = msg.clone();
        tampered.extend_from_slice(b"ATTACKER: wire money to 1234\r\n");
        let r = verify(&tampered, &key);
        assert!(!r.signature_ok, "appended content must not verify");
        assert!(
            matches!(r.error, Some(DkimError::PartialBody)),
            "{:?}",
            r.error
        );

        // l= longer than the body is invalid too (RFC 6376 §3.5).
        let template = SIGNED
            .replace("s=s;", "s=s; l=7;")
            .replace("hello\r\n", "hi\r\n");
        let m0 = parse_raw_message(template.as_bytes()).unwrap();
        let sig = &find_signatures(&m0)[0].signature;
        assert!(!covers_whole_body(&m0, sig));
    }

    /// RFC 6376 §6.1.1: a signature that doesn't sign From is ignored, so
    /// swapping From on a genuinely signed message can't pass.
    #[test]
    fn signatures_must_sign_from() {
        assert!(matches!(
            DkimSignature::parse("v=1; a=rsa-sha256; d=d; s=s; bh=x; b=x; h=Subject:To"),
            Err(DkimError::InvalidTag("h"))
        ));
        let swapped = b"DKIM-Signature: v=1; a=rsa-sha256; d=victim.example; s=s; h=Subject; bh=x; b=x\r\nFrom: CEO <ceo@victim.example>\r\nSubject: hi\r\n\r\nhello\r\n";
        let m = parse_raw_message(swapped).unwrap();
        assert!(find_signatures(&m).is_empty(), "the signature is ignored");
        assert!(DkimSignature::parse("v=1; a=rsa-sha256; d=d; s=s; bh=x; b=x; h=FROM:to").is_ok());
    }
}
