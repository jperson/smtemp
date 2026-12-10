//! SASL helpers for AUTH (RFC 4954): decoding a base64 response and an
//! RFC 4616 PLAIN message.

/// Decode the base64 AUTH token `input` (surrounding whitespace ignored).
/// The special initial response `=` means an empty response (RFC 4954
/// Section 4).
///
/// Returns the decoded bytes, or `None` if `input` is not UTF-8 or not
/// valid standard base64.
pub fn decode_b64(input: &[u8]) -> Option<Vec<u8>> {
    if input == b"=" {
        return Some(Vec::new());
    }
    let text = std::str::from_utf8(input).ok()?;
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
}

/// Decode the RFC 4616 PLAIN message `input`: `authzid NUL authcid NUL
/// passwd`.
///
/// Returns `(authcid, passwd)`, or `None` unless there are exactly three
/// UTF-8 fields and the authorization identity is empty or equal to the
/// authentication identity (the only form this server supports).
pub fn decode_plain(input: &[u8]) -> Option<(String, String)> {
    let parts: Vec<&[u8]> = input.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let authzid = std::str::from_utf8(parts[0]).ok()?;
    let authcid = std::str::from_utf8(parts[1]).ok()?;
    let passwd = std::str::from_utf8(parts[2]).ok()?;
    if !authzid.is_empty() && authzid != authcid {
        return None;
    }
    Some((authcid.to_string(), passwd.to_string()))
}
