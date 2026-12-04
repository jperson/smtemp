//! Whitespace in header values (RFC 5322 §3.2.2): the WSP and folding
//! whitespace (FWS) character classes, trimming, and unfolding.

/// Whether `b` is WSP: a space or horizontal tab (RFC 5234 §B.1). A line
/// starting with WSP continues the header field before it.
pub fn is_wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Whether `b` can be part of folding whitespace (RFC 5322 §3.2.2): WSP,
/// or the CR or LF of a fold.
pub fn is_fws(b: u8) -> bool {
    is_wsp(b) || b == b'\r' || b == b'\n'
}

/// Returns `value` with folding whitespace ([`is_fws`]) trimmed from both
/// ends. Interior whitespace, folds included, is kept.
///
/// ```
/// assert_eq!(mailparse::trim_fws(b" \r\n\ta b\t "), b"a b");
/// ```
pub fn trim_fws(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|&b| !is_fws(b))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|&b| !is_fws(b))
        .map_or(start, |p| p + 1);
    &value[start..end]
}

/// Unfold the raw header value `value` (RFC 5322 §2.2.3): remove the CR
/// and LF of folded lines, keeping the whitespace after them.
///
/// ```
/// assert_eq!(mailparse::unfold(b" a,\r\n\tb"), b" a,\tb");
/// ```
pub fn unfold(value: &[u8]) -> Vec<u8> {
    value
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only folding whitespace is trimmed, only at the ends; an all-space
    /// value trims to empty.
    #[test]
    fn trim_fws_trims_only_the_ends() {
        assert_eq!(trim_fws(b""), b"");
        assert_eq!(trim_fws(b" \t\r\n"), b"");
        assert_eq!(trim_fws(b"a"), b"a");
        assert_eq!(trim_fws(b"\r\n\ta\r\n\tb \r\n"), b"a\r\n\tb");
        assert_eq!(
            trim_fws(b"\x0ba\x0c"),
            b"\x0ba\x0c",
            "VT and FF are not FWS"
        );
        assert_eq!(trim_fws(b" \xffa\xff "), b"\xffa\xff");
    }

    /// Unfolding drops every CR and LF, bare ones included, and nothing
    /// else.
    #[test]
    fn unfold_drops_only_line_breaks() {
        assert_eq!(unfold(b""), b"");
        assert_eq!(unfold(b"a\r\n b\n\tc\rd"), b"a b\tcd");
        assert_eq!(unfold(b" \t"), b" \t");
    }
}
