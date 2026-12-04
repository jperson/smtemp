//! DKIM verification (RFC 6376, RFC 8463) built on the [`mailparse`]
//! crate: canonicalization, body hashing, signed-header-data
//! construction, public-key records, and cryptographic verification
//! (RSA PKCS#1 v1.5 and Ed25519, SHA-256).
//!
//! Implemented:
//! - `DKIM-Signature` tag parsing ([`DkimSignature::parse`])
//! - relaxed/simple header and body canonicalization (RFC 6376 Section 3.4)
//! - body hash (`bh=`) computation and verification ([`body_hash`],
//!   [`body_hash_matches`], [`verify_body_hashes`])
//! - construction of the signed header data: `h=` selection bottom-up with
//!   each header instance used at most once, followed by the
//!   `DKIM-Signature` header with the `b=` value emptied
//!   ([`signed_header_data`])
//! - retrieval of the DKIM public key record over the shared DNS
//!   client ([`fetch_public_key`]), and cryptographic verification of
//!   the `b=` signature (RSA + Ed25519; [`verify_with_key`],
//!   [`verify_dkim`])
//! - `x=` expiry enforcement

use base64::prelude::*;
use rsa::RsaPublicKey;
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::pkcs1v15::{Signature as Pkcs1v15Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::signature::Verifier;
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

use dns::DnsClient;

use mailparse::{RawHeader, RawMessage, is_fws, is_wsp, parse_raw_message, trim_fws};

/// Errors from DKIM signature parsing, key handling, and verification.
#[derive(Debug, Clone, PartialEq, Error)]
pub enum DkimError {
    /// A required tag (v/a/b/bh/d/s/h) is absent.
    #[error("missing required tag: {0}")]
    MissingTag(&'static str),

    /// A present tag with an unusable value: `v=` other than 1, `l=`,
    /// `t=` or `x=` not a number, or an `h=` that is empty, lists more
    /// than [`MAX_SIGNED_HEADERS`] names, or does not sign From; a `d=` or
    /// `s=` longer than [`MAX_DNS_NAME_LEN`], or an `i=` longer than
    /// [`MAX_IDENTITY_LEN`].
    #[error("invalid value for tag: {0}")]
    InvalidTag(&'static str),

    /// The a= or k= names an algorithm this verifier does not implement.
    #[error("unsupported hash or key algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// The DNS query for the key record failed (resolver unreachable,
    /// timeout, invalid name).
    #[error("DNS lookup for the public key failed: {0}")]
    KeyLookupFailed(String),

    /// No TXT answer at the key-record name parses as a DKIM key record
    /// (including NXDOMAIN and empty answers).
    #[error("no usable DKIM key record found at {0}")]
    NoKeyRecord(String),

    /// The key record has an empty p= tag (explicit revocation).
    #[error("public key is revoked (empty p= tag)")]
    RevokedKey,

    /// The key record does not decode to a usable public key.
    #[error("invalid public key: {0}")]
    InvalidKey(String),

    /// The key record's h= tag does not list the signature's hash.
    #[error("hash algorithm {0} is not accepted by the public key record")]
    HashNotAccepted(String),

    /// The key record's s= tag does not include "email".
    #[error("key record does not permit the email service")]
    ServiceNotPermitted,

    /// The `i=` identity's domain is neither `d=` nor (unless the key sets
    /// `t=s`) a subdomain of it.
    #[error("AUID (i=) domain does not match the signing domain (d=)")]
    DomainMismatch,

    /// The signature's x= timestamp is in the past.
    #[error("signature expired (x= is in the past)")]
    Expired,

    /// The b= value does not decode to a valid signature for the key
    /// type.
    #[error("invalid signature encoding: {0}")]
    InvalidSignature(String),

    /// The signature's `l=` does not cover the whole body, so content
    /// outside the signature could have been appended. Such a signature
    /// is never treated as verified.
    #[error("body length (l=) does not cover the whole message body")]
    PartialBody,

    /// The RSA key is shorter than RFC 8301's 1024-bit minimum.
    #[error("RSA key too short: {0} bits (RFC 8301 requires at least 1024)")]
    WeakKey(usize),

    /// A tag name occurs twice in a signature or key record, which makes
    /// the whole tag list invalid (RFC 6376 §3.2).
    #[error("duplicate tag: {0}")]
    DuplicateTag(String),

    /// The key record's `k=` is not the key algorithm of the signature's
    /// `a=` (RFC 6376 §6.1.2).
    #[error("key type {key} does not match the signature algorithm {signature}")]
    KeyTypeMismatch {
        /// The key algorithm named by the signature's `a=`.
        signature: String,
        /// The key record's `k=`.
        key: String,
    },
}

impl DkimError {
    /// Whether this outcome may change on retry: only a key lookup that
    /// got no definite answer ([`DkimError::KeyLookupFailed`]). A verifier
    /// must not treat such a signature as having failed for good (a
    /// DMARC rejection over it would refuse legitimate mail for a DNS
    /// hiccup); every other error is permanent.
    pub fn is_temporary(&self) -> bool {
        matches!(self, DkimError::KeyLookupFailed(_))
    }
}

/// Check the tag name `name` of a tag list against the names already in
/// `seen`, recording it. A set, not a list: the number of tags is
/// attacker-chosen and unbounded (unknown tags are allowed), so a linear
/// scan per tag would make parsing quadratic.
///
/// # Errors
///
/// [`DkimError::DuplicateTag`] when `name` was already seen (RFC 6376
/// §3.2).
fn note_tag<'t>(seen: &mut HashSet<&'t str>, name: &'t str) -> Result<(), DkimError> {
    if !seen.insert(name) {
        return Err(DkimError::DuplicateTag(name.to_string()));
    }
    Ok(())
}

mod canon;
mod key;
mod signature;
mod verify;

pub use canon::*;
pub use key::*;
pub use signature::*;
pub use verify::*;

#[cfg(test)]
mod tests {
    use super::*;
    use mailparse::parse_raw_message;

    // A real-world-style signed message (trimmed from an actual received
    // mail). The bh= tag below is the hash of this fixture's body
    // (cross-checked against openssl), not of the original message's.
    const TEST_MESSAGE: &str = r#"Delivered-To: jrperson@gmail.com
Received: by 2002:a05:6841:8607:b0:18c1:ca90:59ae with SMTP id mh7csp748466nlc;
        Fri, 1 Nov 2024 18:16:08 -0700 (PDT)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@protonmail.com header.s=protonmail3 header.b=OcGMbHQ7;
       spf=pass smtp.mailfrom=jason.person@protonmail.com
Return-Path: <jason.person@protonmail.ch>
Received: from mail-40140.protonmail.ch (mail-40140.protonmail.ch. [185.70.40.140])
        by mx.google.com with ESMTPS id ffacd0b85a97d-381c10cd3cbsi3282451f8f.50.2024.11.01.18.16.08
        for <jrperson@gmail.com>;
        Fri, 01 Nov 2024 18:16:08 -0700 (PDT)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=protonmail.com; s=protonmail3; t=1730510168; x=1730769368; bh=LoQNOtBdVrW1DkKLO+B8DbyvRjaJPX2KKa3t84PnfxY=; h=Date:To:From:Subject:Message-ID:Feedback-ID:From:To:Cc:Date:
	 Subject:Reply-To:Feedback-ID:Message-ID:BIMI-Selector:
	 List-Unsubscribe:List-Unsubscribe-Post; b=OcGMbHQ7D6awrQVpP/eSLuPPz8cUpAuPS+IegdH602vdGJcgEHHGGG2VSghVbIX
	 9R51b1Jcuf23BFIClp/mpdaGQSNOJ2YLiS9iE0MG+NeO2nMTDui8mObGj5g0ZmSlCV
	 dXMlV6KdvNXpA==
Date: Sat, 02 Nov 2024 01:16:06 +0000
To: "jrperson@gmail.com" <jrperson@gmail.com>
From: Jason Person <jason.person@protonmail.com>
Subject: Test
Message-ID: <zuZRjJOl1NxzLHjkiYvxLU6XuKH9KZ2UnlMXEZmWnFTHP9Qyh5XX71DDO9WerlL4O2_feN8gF1oJ5wq3K6pZWq_7d2GZ7F8UNZOgq0Dr8g=@protonmail.com>
Feedback-ID: 3806480:user:proton
X-Pm-Message-ID: 5fe347cca9a4a7d19512d22b89519abebb39badd
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4"

--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: base64

VGVzdA==
--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

PGh0bWw+PGhlYWQ+PC9oZWFkPjxib2R5PjxkaXYgZGlyPSJhdXRvPlRlc3Q8L2Rpdj48L2JvZHk
+CjwvaHRtbD4=
--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4--
"#;

    /// The test message with CRLF line endings, as DKIM canonicalization
    /// would see it on the wire.
    fn message_bytes() -> Vec<u8> {
        TEST_MESSAGE.replace('\n', "\r\n").into_bytes()
    }

    /// The parsed test message, borrowed for 'static (the backing bytes
    /// are intentionally leaked; fine for tests).
    fn parsed() -> mailparse::RawMessage<'static> {
        // Leaks the message bytes so the RawMessage can borrow them with
        // 'static; fine for tests.
        let bytes: &'static [u8] = Box::leak(message_bytes().into_boxed_slice());
        parse_raw_message(bytes).unwrap()
    }

    /// RFC 6376 Section 3.4.5's own relaxed header example, plus the
    /// collapse rules the RFC pins down.
    #[test]
    fn test_relaxed_headers_canonicalization() {
        // RFC 6376 Section 3.4.5 example: "A: X\r\nB : Y\t\r\n\t Z  \r\n"
        // canonicalizes to "a:X\r\nb:Y Z\r\n".
        assert_eq!(relaxed_header(b"A", b" X"), b"a:X");
        assert_eq!(relaxed_header(b"B ", b"Y \t\r\n\t Z  "), b"b:Y Z");
    }

    /// Simple header canonicalization keeps the header byte-exact.
    #[test]
    fn test_simple_header_canonicalization() {
        assert_eq!(simple_header(b"A", b" X\r\n"), b"A: X\r\n");
    }

    /// Relaxed body canonicalization: strip trailing WSP per line,
    /// collapse interior WSP runs, remove trailing empty lines.
    #[test]
    fn test_relaxed_body_canonicalization() {
        // RFC 6376 Section 3.4.5 example.
        let body = b" C \r\nD \t E\r\n\r\n\r\n";
        assert_eq!(relaxed_body(body), b" C\r\nD E\r\n");
    }

    /// The RFC 6376 Section 3.4.3/3.4.4 edge cases: empty bodies,
    /// missing final CRLF, and empty-line handling for both algorithms.
    #[test]
    fn test_body_canonicalization_edges() {
        // Trailing empty lines collapse to a single CRLF.
        assert_eq!(relaxed_body(b"abc\r\n\r\n\r\n"), b"abc\r\n");
        assert_eq!(simple_body(b"abc\r\n\r\n\r\n"), b"abc\r\n");
        // Missing final CRLF is added.
        assert_eq!(relaxed_body(b"abc"), b"abc\r\n");
        assert_eq!(simple_body(b"abc"), b"abc\r\n");
        // Whitespace-only lines count as empty for relaxed, but not simple.
        assert_eq!(relaxed_body(b"abc\r\n \t\r\n"), b"abc\r\n");
        assert_eq!(simple_body(b"abc\r\n \t\r\n"), b"abc\r\n \t\r\n");
        // A completely empty body is a single CRLF.
        assert_eq!(relaxed_body(b""), b"\r\n");
        assert_eq!(simple_body(b""), b"\r\n");
    }

    /// Every DKIM-Signature tag parses into the right field, including
    /// folded `b=` values.
    #[test]
    fn test_parse_signature_tags() {
        let raw = "v=1; a=rsa-sha256; c=relaxed/relaxed; d=protonmail.com; \
                   s=protonmail3; t=1730510168; x=1730769368; \
                   bh=evU+ZAhaA7uoDunwy9tpxgyXQlVvxX0ZJTSDyRIcuew=; \
                   h=Date:To:From:Subject; i=@protonmail.com; b=OcGMbHQ7D6awrQVpP/eSLuPPz8cUpAuPS\r\n\t dXMlV6KdvNXpA==";
        let sig = DkimSignature::parse(raw).unwrap();

        assert_eq!(sig.version, "1");
        assert_eq!(sig.algorithm, "rsa-sha256");
        assert_eq!(sig.header_canon, "relaxed");
        assert_eq!(sig.body_canon, "relaxed");
        assert_eq!(sig.domain, "protonmail.com");
        assert_eq!(sig.selector, "protonmail3");
        assert_eq!(sig.timestamp, Some(1730510168));
        assert_eq!(sig.expiry, Some(1730769368));
        assert_eq!(
            sig.body_hash,
            "evU+ZAhaA7uoDunwy9tpxgyXQlVvxX0ZJTSDyRIcuew="
        );
        assert_eq!(sig.signed_headers, vec!["Date", "To", "From", "Subject"]);
        assert_eq!(sig.identity, Some("@protonmail.com"));
        assert_eq!(
            sig.key_query_name(),
            "protonmail3._domainkey.protonmail.com"
        );
        // The b= value keeps its folds; strip_fws yields pure base64.
        assert_eq!(
            strip_fws(sig.signature),
            "OcGMbHQ7D6awrQVpP/eSLuPPz8cUpAuPSdXMlV6KdvNXpA=="
        );
    }

    /// Malformed signature tag lists are rejected: wrong version,
    /// missing required tags, empty `h=`; `c=` with only the header
    /// algorithm defaults the body algorithm to simple.
    #[test]
    fn test_parse_rejects_missing_and_invalid_tags() {
        assert!(DkimSignature::parse("v=2; a=rsa-sha256; b=x; bh=x; d=d; s=s; h=From").is_err());
        assert!(DkimSignature::parse("a=rsa-sha256; b=x; bh=x; d=d; s=s; h=From").is_err());
        assert!(DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=d; s=s; h=").is_err());
        // c= with only the header algorithm defaults the body to simple.
        let sig = DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=d; s=s; h=From; c=relaxed")
            .unwrap();
        assert_eq!((sig.header_canon, sig.body_canon), ("relaxed", "simple"));
    }

    /// Removing the `b=` value for signing produces the signed form:
    /// the tag name and separators survive, the value is gone.
    #[test]
    fn test_dkim_sig_without_b() {
        let raw = b"v=1; a=rsa-sha256; d=x.com; s=s; bh=abc=; h=From; b=OcGM\r\n\t bHQ7==";
        assert_eq!(
            dkim_sig_without_b(raw),
            b"v=1; a=rsa-sha256; d=x.com; s=s; bh=abc=; h=From; b="
        );
    }

    /// The computed body hash of the test message matches the fixture's
    /// `bh=` value, and the comparison helpers agree.
    #[test]
    fn body_hash_of_signed_message() {
        let msg = parsed();
        let sigs = find_signatures(&msg);
        assert_eq!(sigs.len(), 1);

        let sig = &sigs[0].signature;
        assert_eq!(sig.domain, "protonmail.com");
        assert_eq!(sig.body_canon, "relaxed");

        let computed = body_hash(&msg, sig).unwrap();
        assert_eq!(
            computed, "LoQNOtBdVrW1DkKLO+B8DbyvRjaJPX2KKa3t84PnfxY=",
            "computed body hash must match the signature's bh= tag"
        );

        assert!(body_hash_matches(&msg, sig).unwrap());
        assert_eq!(verify_body_hashes(&msg), vec![(sig.clone(), true)]);
    }

    /// The signed header data of a real-world-shaped message is
    /// assembled in `h=` order with canonicalization and CRLF folding
    /// exactly as RFC 6376 Section 3.7 prescribes.
    #[test]
    fn signed_header_data_of_real_message() {
        let msg = parsed();
        let sigs = find_signatures(&msg);
        let parsed = &sigs[0];

        let data = signed_header_data(&msg, &parsed.signature, parsed.header).unwrap();

        // First h= entry is Date; relaxed-canonicalized, each header is
        // followed by CRLF.
        assert!(data.starts_with(b"date:Sat, 02 Nov 2024 01:16:06 +0000\r\n"));
        // The DKIM-Signature (b= emptied) is last, with no trailing CRLF.
        assert!(data.ends_with(b"b="));
        // All six distinct signed headers present in the message are
        // included exactly once each (h= lists several names twice, but the
        // message has only one instance of each).
        let expected_lines: [&[u8]; 4] = [
            b"date:Sat, 02 Nov 2024 01:16:06 +0000\r\n",
            b"to:\"jrperson@gmail.com\" <jrperson@gmail.com>\r\n",
            b"from:Jason Person <jason.person@protonmail.com>\r\n",
            b"subject:Test\r\n",
        ];
        for line in expected_lines {
            assert!(
                data.windows(line.len()).any(|w| w == line),
                "signed header data is missing: {:?}",
                String::from_utf8_lossy(line)
            );
        }
    }

    /// RFC 6376 Section 5.4.2: `h=` selects headers bottom-up, and each
    /// header instance is used at most once - over-subscription stops
    /// at the instances that exist.
    #[test]
    fn header_selection_is_bottom_up_and_single_use() {
        let raw = b"X-Test: one\r\nSubject: s\r\nX-Test: two\r\n\r\nbody\r\n";
        let msg = parse_raw_message(raw).unwrap();

        let sig = DkimSignature::parse(
            "v=1; a=rsa-sha256; b=abc; bh=abc; d=x.com; s=sel; c=relaxed/relaxed; h=from:x-test:x-test",
        )
        .unwrap();
        // Stand-in signature header (its own b= handling is tested above).
        let stand_in = msg.headers.iter().find(|h| h.name_eq("subject")).unwrap();

        let data = signed_header_data(&msg, &sig, stand_in).unwrap();
        // Bottom-up: "two" is selected before "one".
        assert!(data.starts_with(b"x-test:two\r\nx-test:one\r\n"));
        // The signature header itself is appended last, without trailing CRLF.
        assert!(data.ends_with(b"subject:s"));
    }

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

    /// RFC 6376 section 3.2: a tag that occurs twice invalidates the whole
    /// tag list, in a signature (where two `d=` could be read differently)
    /// and in a key record.
    #[test]
    fn duplicate_tags_invalidate_the_tag_list() {
        let sig = "v=1; a=rsa-sha256; d=good.example; s=s; h=From; bh=x; b=y; d=evil.example";
        assert_eq!(
            DkimSignature::parse(sig).unwrap_err(),
            DkimError::DuplicateTag("d".into())
        );
        assert!(
            DkimSignature::parse("v=1; a=rsa-sha256; d=good.example; s=s; h=From; bh=x; b=y")
                .is_ok()
        );
        assert_eq!(
            DkimKeyRecord::parse("v=DKIM1; k=rsa; p=AAAA; p=BBBB").unwrap_err(),
            DkimError::DuplicateTag("p".into())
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

    /// Header selection with the per-name index keeps RFC 6376 §5.4.2
    /// semantics: bottom-up, each instance used once, case-insensitive,
    /// absent or exhausted names contribute nothing.
    #[test]
    fn signed_header_selection_order() {
        let raw = b"X-A: 1\r\nx-b: 2\r\nX-A: 3\r\nDKIM-Signature: v=1; a=rsa-sha256; c=simple/simple; d=d; s=s; bh=x; b=; h=x-a:X-B:X-A:X-A:missing:from\r\n\r\n";
        let msg = parse_raw_message(raw).unwrap();
        let parsed = &find_signatures(&msg)[0];
        let data = signed_header_data(&msg, &parsed.signature, parsed.header).unwrap();
        let data = String::from_utf8(data).unwrap();
        assert!(
            data.starts_with("X-A: 3\r\nx-b: 2\r\nX-A: 1\r\nDKIM-Signature:"),
            "{data:?}"
        );
    }

    /// An `h=` list over MAX_SIGNED_HEADERS is refused, and selection is
    /// linear: a list at the cap against 200,000 headers finishes promptly.
    #[test]
    fn signed_header_list_is_bounded_and_linear() {
        let names = |n: usize| vec!["z"; n].join(":");
        let too_long = format!(
            "v=1; a=rsa-sha256; d=d; s=s; bh=x; b=x; h=from:{}",
            names(MAX_SIGNED_HEADERS)
        );
        assert!(matches!(
            DkimSignature::parse(&too_long),
            Err(DkimError::InvalidTag("h"))
        ));

        let mut raw = format!(
            "DKIM-Signature: v=1; a=rsa-sha256; d=d; s=s; bh=x; b=x; h=from:{}\r\n",
            names(MAX_SIGNED_HEADERS - 1)
        );
        for i in 0..200_000 {
            raw.push_str(&format!("X-F{i}: v\r\n"));
        }
        raw.push_str("\r\nbody\r\n");
        let msg = parse_raw_message(raw.as_bytes()).unwrap();
        let parsed = &find_signatures(&msg)[0];
        let started = std::time::Instant::now();
        signed_header_data(&msg, &parsed.signature, parsed.header).unwrap();
        // A quadratic scan would be ~51M comparisons here; linear is ~1 ms.
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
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

/// Verifier policy: weak keys, partial-body `l=`, and signatures that don't
/// sign From. Each is tested by genuinely signing a message, then attacking
/// it.
#[cfg(test)]
mod verifier_policy_tests {
    use super::*;
    use rsa::pkcs8::EncodePublicKey as _;
    use rsa::signature::{SignatureEncoding as _, Signer as _};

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

/// Bounded work over attacker-chosen structure: tag lists and body line
/// structure cost time and memory linear in the bytes, never per pair of
/// tags or per line allocated.
#[cfg(test)]
mod bounded_work_tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// The canonicalization before streaming: per-line vectors, joined.
    /// Kept as an oracle for the streaming version.
    fn reference_body(alg: &str, body: &[u8]) -> Vec<u8> {
        let mut lines: Vec<Vec<u8>> = body
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .map(|line| {
                if alg != "relaxed" {
                    return line.to_vec();
                }
                let mut out = Vec::new();
                let mut pending_wsp = false;
                for &b in line {
                    if is_wsp(b) {
                        pending_wsp = true;
                    } else {
                        if pending_wsp {
                            out.push(b' ');
                        }
                        out.push(b);
                        pending_wsp = false;
                    }
                }
                out
            })
            .collect();
        while lines.last().is_some_and(|l| l.is_empty()) {
            lines.pop();
        }
        if lines.is_empty() {
            return b"\r\n".to_vec();
        }
        let mut out = lines.join(&b"\r\n"[..]);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// The streaming canonicalization produces exactly what the per-line
    /// one did, for both algorithms, over every short combination of the
    /// bytes that matter (text, WSP, CR, LF).
    #[test]
    fn streaming_body_canonicalization_matches_reference() {
        let alphabet = *b"a \t\r\n";
        // Every string of up to 7 symbols.
        let mut bodies: Vec<Vec<u8>> = vec![Vec::new()];
        let mut last: Vec<Vec<u8>> = vec![Vec::new()];
        for _ in 0..7 {
            last = last
                .iter()
                .flat_map(|b| {
                    alphabet.iter().map(move |&c| {
                        let mut b = b.clone();
                        b.push(c);
                        b
                    })
                })
                .collect();
            bodies.extend(last.iter().cloned());
        }
        for body in &bodies {
            for alg in ["relaxed", "simple"] {
                assert_eq!(
                    canonicalize_body(alg, body),
                    reference_body(alg, body),
                    "{alg} {:?}",
                    String::from_utf8_lossy(body)
                );
            }
        }
    }

    /// `l=` hashing is unchanged: the hash covers exactly the first `l`
    /// canonical bytes.
    #[test]
    fn body_length_truncates_the_streamed_hash() {
        let raw = b"From: a@example.org\r\n\r\nline one\r\n  line   two \r\n\r\n";
        let msg = parse_raw_message(raw).unwrap();
        let canon = relaxed_body(msg.body);
        for l in [0, 1, 5, canon.len() - 1, canon.len(), canon.len() + 10] {
            let tags =
                format!("v=1; a=rsa-sha256; c=relaxed/relaxed; d=d; s=s; h=From; bh=x; b=x; l={l}");
            let sig = DkimSignature::parse(&tags).unwrap();
            let expected = BASE64_STANDARD.encode(Sha256::digest(&canon[..l.min(canon.len())]));
            assert_eq!(body_hash(&msg, &sig).unwrap(), expected, "l={l}");
        }
    }

    /// A signature with tens of thousands of distinct tags parses in
    /// linear time (the duplicate-tag check was a list scan per tag:
    /// 64,000 tags took 4.7 s in a release build).
    #[test]
    fn many_tags_parse_in_linear_time() {
        let mut raw = String::from("v=1; a=rsa-sha256; d=d; s=s; h=From; bh=x; b=x");
        for i in 0..200_000 {
            raw.push_str(&format!("; t{i}=x"));
        }
        let started = Instant::now();
        assert!(DkimSignature::parse(&raw).is_ok());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        // A duplicate anywhere is still found.
        raw.push_str("; t7=y");
        assert_eq!(
            DkimSignature::parse(&raw),
            Err(DkimError::DuplicateTag("t7".to_string()))
        );
    }

    /// Millions of one-byte body lines under a relaxed signature cost one
    /// pass, not one allocation per line.
    #[test]
    fn many_body_lines_hash_in_one_pass() {
        let mut raw = b"From: a@example.org\r\n\r\n".to_vec();
        for _ in 0..1_000_000 {
            raw.extend_from_slice(b"x\r\n");
        }
        let msg = parse_raw_message(&raw).unwrap();
        let sig = DkimSignature::parse(
            "v=1; a=rsa-sha256; c=relaxed/relaxed; d=d; s=s; h=From; bh=x; b=x",
        )
        .unwrap();
        let started = Instant::now();
        assert!(body_hash(&msg, &sig).is_ok());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
    }

    /// `d=`, `s=` and `i=` longer than a DNS name (or an address) can be
    /// make the signature invalid: they would only be copied, unbounded,
    /// into headers, metadata and logs.
    #[test]
    fn name_tags_are_bounded() {
        let sig = |d: &str, s: &str, i: &str| {
            DkimSignature::parse(&format!(
                "v=1; a=rsa-sha256; d={d}; s={s}; i={i}; h=From; bh=x; b=x"
            ))
            .map(|_| ())
        };
        let longest = format!("{}.example", "a".repeat(MAX_DNS_NAME_LEN - 8));
        assert_eq!(longest.len(), MAX_DNS_NAME_LEN);
        let at = |d: &str| format!("u@{d}");
        assert_eq!(sig(&longest, &longest, &at(&longest)), Ok(()));
        let over = format!("a{longest}");
        assert_eq!(sig(&over, "s", &at("x")), Err(DkimError::InvalidTag("d")));
        assert_eq!(sig("x", &over, &at("x")), Err(DkimError::InvalidTag("s")));
        let long_i = format!("{}@{longest}", "u".repeat(65));
        assert_eq!(sig("x", "s", &long_i), Err(DkimError::InvalidTag("i")));
    }
}
