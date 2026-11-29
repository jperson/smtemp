//! Bounded work over attacker-chosen structure: tag lists and body line
//! structure cost time and memory linear in the bytes, never per pair of
//! tags or per line allocated.

use crate::*;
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
    let sig =
        DkimSignature::parse("v=1; a=rsa-sha256; c=relaxed/relaxed; d=d; s=s; h=From; bh=x; b=x")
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
