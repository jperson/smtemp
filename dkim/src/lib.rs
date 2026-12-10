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

use dns::Resolver;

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

/// The signed test message the canonicalization and verification tests
/// share.
#[cfg(test)]
mod fixtures {
    use dns::{Lookup, Resolver};
    use mailparse::parse_raw_message;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    /// A resolver with fixed TXT answers by name; every other name, and
    /// every other record type, is absent. `failing` makes every TXT
    /// lookup a temporary error.
    #[derive(Default)]
    pub(crate) struct TxtFixture {
        pub(crate) txt: HashMap<String, Vec<String>>,
        pub(crate) failing: bool,
    }

    impl Resolver for TxtFixture {
        async fn txt(&self, domain: &str) -> Lookup<String> {
            if self.failing {
                return Lookup::TempError("SERVFAIL".into());
            }
            match self.txt.get(domain) {
                Some(txts) => Lookup::Found(txts.clone()),
                None => Lookup::Absent,
            }
        }
        async fn a(&self, _: &str) -> Lookup<Ipv4Addr> {
            Lookup::Absent
        }
        async fn aaaa(&self, _: &str) -> Lookup<Ipv6Addr> {
            Lookup::Absent
        }
        async fn mx(&self, _: &str) -> Lookup<(u16, String)> {
            Lookup::Absent
        }
        async fn ptr(&self, _: &str) -> Lookup<String> {
            Lookup::Absent
        }
    }

    // A real-world-style signed message (trimmed from an actual received
    // mail). The bh= tag below is the hash of this fixture's body
    // (cross-checked against openssl), not of the original message's.
    pub(crate) const TEST_MESSAGE: &str = r#"Delivered-To: jrperson@gmail.com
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
    pub(crate) fn message_bytes() -> Vec<u8> {
        TEST_MESSAGE.replace('\n', "\r\n").into_bytes()
    }

    /// The parsed test message, borrowed for 'static (the backing bytes
    /// are intentionally leaked; fine for tests).
    pub(crate) fn parsed() -> mailparse::RawMessage<'static> {
        // Leaks the message bytes so the RawMessage can borrow them with
        // 'static; fine for tests.
        let bytes: &'static [u8] = Box::leak(message_bytes().into_boxed_slice());
        parse_raw_message(bytes).unwrap()
    }
}
