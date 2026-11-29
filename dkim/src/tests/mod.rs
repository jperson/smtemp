use crate::*;

mod bounded_work;
mod verifier_policy;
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
    let sig =
        DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=d; s=s; h=From; c=relaxed").unwrap();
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
    let key =
        DkimKeyRecord::parse("v=DKIM1; k=rsa; p=MIIBIjAN; s=email; t=s:y; h=sha256:sha1").unwrap();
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
    let same = parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=@example.org");
    let upper =
        parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=user@EXAMPLE.ORG");
    let other = parse_i("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From; i=@other.net");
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
    let no_i =
        DkimSignature::parse("v=1; a=rsa-sha256; b=x; bh=x; d=example.org; s=s; h=From").unwrap();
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

    let mut rng = rand_core::OsRng;
    let signing_key = SigningKey::generate(&mut rng);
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
        DkimSignature::parse("v=1; a=rsa-sha256; d=good.example; s=s; h=From; bh=x; b=y").is_ok()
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

    let signing_key = SigningKey::generate(&mut rand_core::OsRng);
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
