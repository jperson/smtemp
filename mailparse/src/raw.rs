//! The raw, byte-exact view of a message: where the header block ends,
//! and its fields in order with their exact bytes and spans. Built by
//! iterative byte scanning only, so it accepts any bytes and never fails
//! on header syntax.

use crate::{MailHeaderError, is_wsp};

/// A single message header with its raw, unparsed bytes preserved.
///
/// Order and duplicates are retained in `ParsedMessage::headers` (typed view); this is
/// the representation to use for byte-exact operations such as DKIM
/// canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHeader<'m> {
    /// Field name without the trailing colon, exactly as it appeared.
    pub name: &'m [u8],
    /// Everything after the colon up to the end of the last (folded) line,
    /// excluding the final line terminator. Embedded CRLF/LF of folded
    /// continuation lines and all whitespace are preserved verbatim.
    pub raw_value: &'m [u8],
    /// Where the whole field lies in the header block it was scanned from:
    /// from the first byte of its name to just past the line terminator of
    /// its last (folded) line. Removing exactly these bytes removes the
    /// field and nothing else.
    pub span: std::ops::Range<usize>,
}

impl RawHeader<'_> {
    /// Returns whether this header's name equals `name`, ignoring ASCII
    /// case (header field names are case-insensitive per RFC 5322) and
    /// any whitespace before the colon (the obsolete `From :` form, RFC
    /// 5322 §4.5).
    pub fn name_eq(&self, name: &str) -> bool {
        let end = self
            .name
            .iter()
            .rposition(|&b| !is_wsp(b))
            .map_or(0, |p| p + 1);
        self.name[..end].eq_ignore_ascii_case(name.as_bytes())
    }
}

/// A message split into its raw headers and body, with no typed parse.
///
/// This is the view for security checks on untrusted bytes (DKIM
/// canonicalization, header scanning): it is built by iterative byte
/// scanning only, so it never runs the recursive pest grammar, accepts
/// non-UTF-8 header bytes, and cannot fail on header syntax. Footgun:
/// parse untrusted mail only through this view, never `parse_message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMessage<'m> {
    /// All headers in their original order, duplicates preserved.
    pub headers: Vec<RawHeader<'m>>,
    /// Raw body bytes: everything after the blank line separating headers
    /// from the body. Line terminators are preserved verbatim.
    pub body: &'m [u8],
}

/// Split the message `raw` into a [`RawMessage`]: byte-exact headers and
/// the body, with no typed parse.
///
/// # Errors
///
/// [`MailHeaderError::MissingSeparator`] when there is no header/body
/// separator; nothing else.
///
/// ```
/// let raw = b"From: Alice <alice@example.com>\r\nSubject: \xff\r\n\r\nHello\r\n";
/// let msg = mailparse::parse_raw_message(raw).unwrap();
/// assert_eq!(msg.headers.len(), 2);
/// assert_eq!(msg.body, b"Hello\r\n");
/// ```
pub fn parse_raw_message(raw: &[u8]) -> Result<RawMessage<'_>, MailHeaderError> {
    let (header_block, body) = split_message(raw)?;
    Ok(RawMessage {
        headers: extract_raw_headers(header_block),
        body,
    })
}

/// Split the raw message `raw` at the first blank line.
///
/// Returns `(header_block, body)`. The header block retains the line
/// terminator of its final header (each header grammar rule consumes its
/// own terminator). Accepts CRLF, LF, or mixed line endings. An empty
/// input yields empty headers and body; an input beginning with a blank
/// line yields an empty header block.
///
/// # Errors
///
/// [`MailHeaderError::MissingSeparator`] for a non-empty input with no
/// blank line.
pub fn split_message(raw: &[u8]) -> Result<(&[u8], &[u8]), MailHeaderError> {
    if raw.is_empty() {
        return Ok((&[], &[]));
    }
    let (header_len, body_start) = find_separator(raw).ok_or(MailHeaderError::MissingSeparator)?;
    Ok((&raw[..header_len], &raw[body_start..]))
}

/// Find the blank line that ends the header block of `raw` (an empty line,
/// terminated by CRLF or LF, at the start of `raw` or after a line's LF).
/// This is the one definition of where headers end: [`split_message`] and
/// every header scan use it.
///
/// Returns `(header_len, body_start)`: the header block is
/// `raw[..header_len]` (including its last header's terminator) and the
/// body `raw[body_start..]`. `None` when there is no blank line.
pub fn find_separator(raw: &[u8]) -> Option<(usize, usize)> {
    let blank_at = |i: usize| match raw.get(i) {
        Some(b'\n') => Some(i + 1),
        Some(b'\r') if raw.get(i + 1) == Some(&b'\n') => Some(i + 2),
        _ => None,
    };
    if let Some(body) = blank_at(0) {
        return Some((0, body));
    }
    (0..raw.len())
        .filter(|&i| raw[i] == b'\n')
        .find_map(|i| blank_at(i + 1).map(|body| (i + 1, body)))
}

/// Split `header_block` into [`RawHeader`]s, preserving order,
/// duplicates, folding, and exact bytes. Never fails.
///
/// A line starting with a space or tab continues the field before it. A
/// line that has no colon and isn't a continuation is malformed: it is
/// skipped, and it ends the field before it, so continuation lines after
/// it belong to no field (they are skipped too).
pub fn extract_raw_headers(header_block: &[u8]) -> Vec<RawHeader<'_>> {
    /// A header being accumulated across its folded lines.
    struct HeaderAcc<'a> {
        /// The field name.
        name: &'a [u8],
        /// Offset of the value's first byte (just after the colon).
        value_start: usize,
        /// Offset just past the value's last line content.
        value_end: usize,
        /// Offset of the field's first byte.
        start: usize,
        /// Offset just past the field's last line terminator.
        end: usize,
    }

    let mut acc: Vec<HeaderAcc> = Vec::new();
    let mut line_start = 0usize;
    // Whether continuation lines extend the last field (false after a
    // malformed line).
    let mut open = false;

    for (i, &b) in header_block.iter().enumerate() {
        if b != b'\n' {
            continue;
        }
        let content_end = if i > line_start && header_block[i - 1] == b'\r' {
            i - 1
        } else {
            i
        };
        let line = &header_block[line_start..content_end];

        if line.first().copied().is_some_and(is_wsp) {
            // Folded continuation: extend the previous header's raw value.
            if let Some(last) = acc.last_mut().filter(|_| open) {
                last.value_end = content_end;
                last.end = i + 1;
            }
        } else if let Some(colon) = line.iter().position(|&c| c == b':') {
            acc.push(HeaderAcc {
                name: &header_block[line_start..line_start + colon],
                value_start: line_start + colon + 1,
                value_end: content_end,
                start: line_start,
                end: i + 1,
            });
            open = true;
        } else {
            open = false;
        }

        line_start = i + 1;
    }

    // Tolerate a final header line without a line terminator.
    if line_start < header_block.len() {
        let line = &header_block[line_start..];
        if line.first().copied().is_some_and(is_wsp) {
            if let Some(last) = acc.last_mut().filter(|_| open) {
                last.value_end = header_block.len();
                last.end = header_block.len();
            }
        } else if let Some(colon) = line.iter().position(|&c| c == b':') {
            acc.push(HeaderAcc {
                name: &header_block[line_start..line_start + colon],
                value_start: line_start + colon + 1,
                value_end: header_block.len(),
                start: line_start,
                end: header_block.len(),
            });
        }
    }

    acc.into_iter()
        .map(|h| RawHeader {
            name: h.name,
            raw_value: &header_block[h.value_start..h.value_end],
            span: h.start..h.end,
        })
        .collect()
}

/// Returns the header block of the raw message `raw`: up to the first
/// empty line ([`find_separator`]), or all of `raw` when there is none.
/// Unlike [`split_message`] this never fails, so checks that must look at
/// every message (separator or not) scan the same block.
///
/// ```
/// assert_eq!(mailparse::header_block(b"A: 1\r\n\r\nbody"), b"A: 1\r\n");
/// assert_eq!(mailparse::header_block(b"A: 1\r\n"), b"A: 1\r\n");
/// ```
pub fn header_block(raw: &[u8]) -> &[u8] {
    &raw[..find_separator(raw).map_or(raw.len(), |(header_len, _)| header_len)]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each field's span covers exactly its bytes, folded lines and the
    /// terminator included, so cutting it removes that field only.
    #[test]
    fn raw_header_spans_cover_whole_fields() {
        let block = b"A: 1\r\nB: 2\r\n\tcontinued\r\nC: 3\n";
        let headers = extract_raw_headers(block);
        let spans: Vec<&[u8]> = headers.iter().map(|h| &block[h.span.clone()]).collect();
        assert_eq!(
            spans,
            [&b"A: 1\r\n"[..], b"B: 2\r\n\tcontinued\r\n", b"C: 3\n"]
        );
        assert_eq!(headers[1].raw_value, b" 2\r\n\tcontinued");
    }

    /// A line with no colon ends the field before it: a continuation line
    /// after it is not appended there (it belongs to no field).
    #[test]
    fn malformed_line_ends_the_previous_field() {
        let block = b"From: a@x.example\r\ngarbage\r\n more@y.example\r\nSubject: s\r\n";
        let headers = extract_raw_headers(block);
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0].raw_value, b" a@x.example");
        assert_eq!(&block[headers[0].span.clone()], b"From: a@x.example\r\n");
        assert!(headers[1].name_eq("subject"));
    }

    /// The obsolete `From :` form (space before the colon) is still From.
    #[test]
    fn name_eq_ignores_space_before_the_colon() {
        let headers = extract_raw_headers(b"From : a@x.example\r\n");
        assert!(headers[0].name_eq("from"));
        assert!(!headers[0].name_eq("from "));
    }

    /// The separator is the first empty line, after CRLF or LF, or at the
    /// very start; there may be none.
    #[test]
    fn find_separator_finds_the_first_blank_line() {
        assert_eq!(find_separator(b"A: 1\r\n\r\nbody"), Some((6, 8)));
        assert_eq!(find_separator(b"A: 1\n\nbody"), Some((5, 6)));
        assert_eq!(find_separator(b"A: 1\n\r\nbody"), Some((5, 7)));
        assert_eq!(find_separator(b"\r\nbody"), Some((0, 2)));
        assert_eq!(find_separator(b"A: 1\r\nB: 2\r\n"), None);
        assert_eq!(
            find_separator(b"A: 1\r\n \r\n\r\nb"),
            Some((9, 11)),
            "a WSP line is a continuation"
        );
    }

    #[test]
    fn test_split_message() {
        // CRLF throughout
        let (h, b) = split_message(b"A: 1\r\nB: 2\r\n\r\nbody").unwrap();
        assert_eq!(h, b"A: 1\r\nB: 2\r\n");
        assert_eq!(b, b"body");

        // LF throughout
        let (h, b) = split_message(b"A: 1\nB: 2\n\nbody").unwrap();
        assert_eq!(h, b"A: 1\nB: 2\n");
        assert_eq!(b, b"body");

        // CRLF headers, LF-only separator
        let (h, b) = split_message(b"A: 1\r\n\nbody").unwrap();
        assert_eq!(h, b"A: 1\r\n");
        assert_eq!(b, b"body");

        // Empty body
        let (h, b) = split_message(b"A: 1\r\n\r\n").unwrap();
        assert_eq!(h, b"A: 1\r\n");
        assert!(b.is_empty());

        // Empty header block
        let (h, b) = split_message(b"\r\nbody").unwrap();
        assert!(h.is_empty());
        assert_eq!(b, b"body");

        // Empty message
        let (h, b) = split_message(b"").unwrap();
        assert!(h.is_empty());
        assert!(b.is_empty());

        // No separator
        assert!(split_message(b"A: 1\r\nB: 2\r\n").is_err());
    }

    #[test]
    fn raw_message_accepts_non_utf8_headers() {
        let raw = b"Subject: \xff\xfe\r\nFrom: a@b\r\n\r\nbody";
        // The typed parser refuses what the raw scanner must accept.
        #[cfg(feature = "typed")]
        assert!(matches!(
            crate::parse_message(raw),
            Err(MailHeaderError::InvalidUtf8)
        ));
        let msg = parse_raw_message(raw).unwrap();
        assert_eq!(msg.headers.len(), 2);
        assert_eq!(msg.body, b"body");
    }

    /// The header block is the part before the separator, or the whole
    /// message without one.
    #[test]
    fn header_block_without_a_separator_is_everything() {
        assert_eq!(header_block(b""), b"");
        assert_eq!(header_block(b"\r\nbody"), b"");
        assert_eq!(header_block(b"A: 1\nB: 2\n\nC: 3\n"), b"A: 1\nB: 2\n");
        assert_eq!(header_block(b"A: 1\r\n folded"), b"A: 1\r\n folded");
    }
}
