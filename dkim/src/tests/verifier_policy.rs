//! Verifier policy: weak keys, partial-body `l=`, and signatures that don't
//! sign From. Each is tested by genuinely signing a message, then attacking
//! it.

use crate::*;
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
