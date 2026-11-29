//! Canonicalization (RFC 6376 §3.4), body hashes, and the signed header
//! data a signature covers.

use super::*;

/// Is byte `b` a WSP (space or tab)? RFC 6376 Section 3.4 folds
/// CRLF + WSP; WSP here is the character class test.
pub(crate) fn is_wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Returns `s` with folding whitespace (WSP, CR, LF) trimmed from both
/// ends.
pub(crate) fn trim_fws(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// Returns the tag value `s` with all folding whitespace (WSP, CR, LF)
/// removed (e.g. folded base64).
pub fn strip_fws(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect()
}

/// Returns `s` with folding whitespace (WSP, CR, LF) trimmed from both
/// ends.
fn trim_fws_bytes(s: &[u8]) -> &[u8] {
    let is_fws = |b: &u8| is_wsp(*b) || *b == b'\r' || *b == b'\n';
    let start = s.iter().position(|b| !is_fws(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !is_fws(b)).map_or(start, |i| i + 1);
    &s[start..end]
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
            let name = trim_fws_bytes(&segment[..eq]);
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
