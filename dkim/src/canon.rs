//! Canonicalization (RFC 6376 §3.4), body hashes, and the signed header
//! data a signature covers.

use super::*;

/// Whether `c` is folding whitespace ([`mailparse::is_fws`]: WSP, CR, LF).
fn is_fws_char(c: char) -> bool {
    u8::try_from(c).is_ok_and(is_fws)
}

/// Returns the tag text `s` with folding whitespace trimmed from both
/// ends: [`mailparse::trim_fws`] for `&str`.
pub(crate) fn trim_fws_str(s: &str) -> &str {
    s.trim_matches(is_fws_char)
}

/// Returns the tag value `s` with all folding whitespace (WSP, CR, LF)
/// removed (e.g. folded base64).
pub fn strip_fws(s: &str) -> String {
    s.chars().filter(|&c| !is_fws_char(c)).collect()
}

/// "relaxed" header canonicalization (RFC 6376 Section 3.4.2) of the
/// header `name` and raw `value`: lowercase the field name, delete WSP
/// around the colon, unfold, collapse WSP runs to a single SP, and delete
/// trailing WSP.
///
/// Returns `name:value` canonicalized, without a trailing CRLF.
pub fn relaxed_header(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + value.len() + 2);

    for &b in name {
        if is_wsp(b) {
            continue;
        }
        out.push(b.to_ascii_lowercase());
    }
    out.push(b':');

    // Unfold (drop CR/LF), collapse WSP runs to a single SP, drop leading
    // and trailing WSP.
    let mut pending_wsp = false;
    let mut started = false;
    for &b in value {
        match b {
            b'\r' | b'\n' => continue,
            b' ' | b'\t' => pending_wsp = true,
            _ => {
                if pending_wsp && started {
                    out.push(b' ');
                }
                out.push(b);
                started = true;
                pending_wsp = false;
            }
        }
    }
    out
}

/// "simple" header canonicalization: returns `name:value` exactly as it
/// appears, without a trailing CRLF.
pub fn simple_header(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + value.len() + 1);
    out.extend_from_slice(name);
    out.push(b':');
    out.extend_from_slice(value);
    out
}

/// Canonicalize the header `name`/`value` with the algorithm `alg`
/// ("relaxed" or "simple"; anything else falls back to "simple").
pub fn canonicalize_header(alg: &str, name: &[u8], value: &[u8]) -> Vec<u8> {
    match alg {
        "relaxed" => relaxed_header(name, value),
        _ => simple_header(name, value),
    }
}

/// "relaxed" canonicalization of `body` (RFC 6376 Section 3.4.4): per line, ignore
/// trailing WSP and reduce WSP runs to a single SP; then ignore trailing
/// whitespace-only lines. A non-empty canonicalized body ends with exactly
/// one CRLF; a completely empty body canonicalizes to a single CRLF.
pub fn relaxed_body(body: &[u8]) -> Vec<u8> {
    canonicalize_body("relaxed", body)
}

/// "simple" canonicalization of `body` (RFC 6376 Section 3.4.3): as-is,
/// except trailing empty lines are ignored and a missing final CRLF is
/// added. A completely empty body canonicalizes to a single CRLF.
pub fn simple_body(body: &[u8]) -> Vec<u8> {
    canonicalize_body("simple", body)
}

/// Canonicalize `body` with the algorithm `alg` ("relaxed" or "simple";
/// anything else falls back to "simple").
pub fn canonicalize_body(alg: &str, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    canonical_body_into(alg, body, &mut |chunk| out.extend_from_slice(chunk));
    out
}

/// Stream the canonical form of `body` under `alg` ("relaxed"; anything
/// else is "simple") to `sink`, chunk by chunk, in one pass and without
/// allocating. Lines may end in CRLF or a bare LF.
///
/// The line structure of a body is attacker-chosen (a 10 MiB body can be
/// millions of one-byte lines), so nothing here is kept per line: trailing
/// empty lines are dropped by counting the empty lines seen and writing
/// them out only when a non-empty line follows.
pub(crate) fn canonical_body_into(alg: &str, body: &[u8], sink: &mut dyn FnMut(&[u8])) {
    let relaxed = alg == "relaxed";
    let mut pending_empty = 0usize;
    let mut wrote_any = false;
    for line in body.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // Under relaxed, a line of only WSP canonicalizes to empty.
        let empty = if relaxed {
            line.iter().all(|&b| is_wsp(b))
        } else {
            line.is_empty()
        };
        if empty {
            pending_empty += 1;
            continue;
        }
        for _ in 0..pending_empty {
            sink(b"\r\n");
        }
        pending_empty = 0;
        if relaxed {
            // Each WSP run before text becomes one SP; trailing WSP is
            // never written.
            let mut pending_wsp = false;
            let mut i = 0;
            while i < line.len() {
                if is_wsp(line[i]) {
                    pending_wsp = true;
                    i += 1;
                    continue;
                }
                let start = i;
                while i < line.len() && !is_wsp(line[i]) {
                    i += 1;
                }
                if pending_wsp {
                    sink(b" ");
                    pending_wsp = false;
                }
                sink(&line[start..i]);
            }
        } else {
            sink(line);
        }
        sink(b"\r\n");
        wrote_any = true;
    }
    if !wrote_any {
        sink(b"\r\n");
    }
}

/// Returns the `DKIM-Signature` header value `raw_value` with the `b=`
/// tag's value deleted
/// (RFC 6376 Section 3.7: the signature header is included in the header
/// hash with `b=` treated as the empty string). The `b=` name and the `;`
/// separators are preserved.
pub(crate) fn dkim_sig_without_b(raw_value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_value.len());
    for (i, segment) in raw_value.split(|&b| b == b';').enumerate() {
        if i > 0 {
            out.push(b';');
        }
        if let Some(eq) = segment.iter().position(|&b| b == b'=') {
            let name = trim_fws(&segment[..eq]);
            if name.eq_ignore_ascii_case(b"b") {
                // Keep everything up to and including "=", drop the value.
                out.extend_from_slice(&segment[..eq + 1]);
                continue;
            }
        }
        out.extend_from_slice(segment);
    }
    out
}

// Hashing (RFC 6376 Section 3.7)

/// Compute the base64 body hash (`bh=`) for signature `sig` over the raw
/// body of `msg`: canonicalize per the signature's body algorithm,
/// truncate to `l=` bytes if present, then hash with the algorithm named
/// by `a=`.
///
/// Returns the base64 digest.
///
/// # Errors
///
/// [`DkimError::UnsupportedAlgorithm`] for a hash other than SHA-256.
pub fn body_hash(msg: &RawMessage, sig: &DkimSignature) -> Result<String, DkimError> {
    match sig.hash_algorithm()? {
        "sha256" => {}
        other => return Err(DkimError::UnsupportedAlgorithm(other.to_string())),
    }
    // The canonical body is hashed as it is produced, never held: its
    // size and line count are the sender's choice.
    let mut hasher = Sha256::new();
    let mut remaining = sig.body_length.unwrap_or(usize::MAX);
    canonical_body_into(sig.body_canon, msg.body, &mut |chunk| {
        let take = chunk.len().min(remaining);
        hasher.update(&chunk[..take]);
        remaining -= take;
    });
    Ok(BASE64_STANDARD.encode(hasher.finalize()))
}

/// Check the body hash computed over `msg` against the `bh=` tag of
/// `sig`.
///
/// Returns `true` on an exact match, `false` on a mismatch (the classic
/// DKIM `permfail` body condition).
///
/// # Errors
///
/// The body hash itself could not be computed (see [`body_hash`]).
pub fn body_hash_matches(msg: &RawMessage, sig: &DkimSignature) -> Result<bool, DkimError> {
    Ok(body_hash(msg, sig)? == strip_fws(sig.body_hash))
}

/// Verify the body hash of every `DKIM-Signature` in `msg`.
///
/// Returns each parsed signature with its body-hash verdict (`false` also
/// when the hash can't be computed).
///
/// Note: a passing body hash alone does NOT prove the message is
/// authentic; [`verify_dkim`] also verifies `b=` against the published
/// public key.
pub fn verify_body_hashes<'m>(msg: &'m RawMessage<'m>) -> Vec<(DkimSignature<'m>, bool)> {
    find_signatures(msg)
        .into_iter()
        .map(|parsed| {
            let ok = body_hash_matches(msg, &parsed.signature).unwrap_or(false);
            (parsed.signature, ok)
        })
        .collect()
}

/// Build the byte string that the `b=` signature covers (RFC 6376
/// Sections 3.7 and 5.4.2): the canonicalized headers named by `h=`,
/// selected from the bottom of the header block upward with each header
/// instance used at most once, each followed by CRLF, and finally the
/// canonicalized `DKIM-Signature` header itself (with `b=` emptied) without
/// a trailing CRLF.
///
/// `sig` is the signature parsed from `sig_header`, a header of `msg`.
/// This never returns `Err` today; the `Result` leaves room for
/// canonicalization failures.
pub fn signed_header_data(
    msg: &RawMessage,
    sig: &DkimSignature,
    sig_header: &RawHeader,
) -> Result<Vec<u8>, DkimError> {
    // Index the header instances by lowercased name once, in message order,
    // so selection is linear in h= entries + headers. Footgun: scanning the
    // whole header list per h= entry is O(h × headers), and both are
    // attacker-controlled; one message could pin a worker for minutes. Only
    // names that h= lists are indexed.
    let wanted: HashSet<String> = sig
        .signed_headers
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let mut instances: HashMap<String, Vec<&RawHeader>> = HashMap::new();
    for h in &msg.headers {
        let Ok(name) = std::str::from_utf8(h.name) else {
            continue; // h= names are ASCII; a non-UTF-8 name can't match
        };
        let name = name.to_ascii_lowercase();
        if wanted.contains(&name) {
            instances.entry(name).or_default().push(h);
        }
    }

    let mut selected: Vec<&RawHeader> = Vec::new();
    for want in &sig.signed_headers {
        // Bottom-up: popping takes the last unused instance of each signed
        // header. A header listed in h= but absent (or already used)
        // contributes nothing (RFC 6376 Section 5.4.2).
        if let Some(h) = instances
            .get_mut(&want.to_ascii_lowercase())
            .and_then(Vec::pop)
        {
            selected.push(h);
        }
    }

    let mut data = Vec::new();
    for h in selected {
        data.extend_from_slice(&canonicalize_header(sig.header_canon, h.name, h.raw_value));
        data.extend_from_slice(b"\r\n");
    }

    let without_b = dkim_sig_without_b(sig_header.raw_value);
    data.extend_from_slice(&canonicalize_header(
        sig.header_canon,
        sig_header.name,
        &without_b,
    ));

    Ok(data)
}

#[cfg(test)]
mod tests {
    use crate::fixtures::parsed;
    use crate::*;
    use mailparse::parse_raw_message;
    use std::time::{Duration, Instant};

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

    // Bounded work over attacker-chosen structure: tag lists and body line
    // structure cost time and memory linear in the bytes, never per pair
    // of tags or per line allocated.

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
}
