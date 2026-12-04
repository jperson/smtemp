//! RFC 2047 encoded-words (`=?charset?B|Q?text?=`) in header values:
//! decoding them as a mail client would before displaying the value.

/// Decode the RFC 2047 encoded-words in `value` (`=?charset?B|Q?text?=`)
/// to their raw bytes, whatever the charset: no charset conversion is
/// done, so the result suits checks that look only at ASCII (every common
/// charset is an ASCII superset). Anything that isn't a well-formed
/// encoded-word is kept as it is.
///
/// Linear in `value`, which is attacker-chosen and can be megabytes (a
/// folded header): a candidate that turns out not to be an encoded-word
/// never makes the scan go back over the rest of the value. The end of
/// each candidate's text (the next `?=`) comes from `NextCloser`, which
/// only moves forward; a `B` text is checked for base64 characters
/// before it is decoded (that check stops at the next candidate's `?`);
/// a `Q` text stops decoding at the next candidate's `=?`, an invalid
/// escape.
///
/// ```
/// let decoded = mailparse::decode_encoded_words(b"=?utf-8?B?Y2Vv?= =?x?Q?a=40b_c?=");
/// assert_eq!(decoded, b"ceo a@b c");
/// ```
pub fn decode_encoded_words(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut closer = NextCloser::new(value);
    let mut i = 0;
    while i < value.len() {
        if value[i..].starts_with(b"=?")
            && let Some((decoded, end)) = decode_one_word(value, i, &mut closer)
        {
            out.extend_from_slice(&decoded);
            i = end;
            continue;
        }
        out.push(value[i]);
        i += 1;
    }
    out
}

/// Finds the next `?=` in a value, for searches that start further and
/// further on: the last answer is kept and reused while it is still
/// ahead of the search, so every byte is scanned about once in all.
struct NextCloser<'v> {
    /// The value searched.
    value: &'v [u8],
    /// Where the last search started.
    from: usize,
    /// Its answer: the offset of the first `?=` at or after `from`, or
    /// `None` when there is none.
    found: Option<usize>,
}

impl<'v> NextCloser<'v> {
    fn new(value: &'v [u8]) -> Self {
        let mut closer = NextCloser {
            value,
            from: 0,
            found: None,
        };
        closer.found = closer.scan(0);
        closer
    }

    /// The offset of the first `?=` at or after `start`.
    fn at_or_after(&mut self, start: usize) -> Option<usize> {
        // The last answer holds for any later start up to it, and "none
        // after `from`" holds for any later start.
        let still_valid = start >= self.from && self.found.is_none_or(|p| p >= start);
        if !still_valid {
            self.from = start;
            self.found = self.scan(start);
        }
        self.found
    }

    fn scan(&self, start: usize) -> Option<usize> {
        self.value
            .get(start..)?
            .windows(2)
            .position(|w| w == b"?=")
            .map(|p| start + p)
    }
}

/// Decode the encoded-word that starts at `value[start..]` (with `=?`),
/// using `closer` to find where its text ends.
///
/// Returns the decoded bytes and the offset just past the encoded-word,
/// or `None` when it isn't one.
fn decode_one_word(
    value: &[u8],
    start: usize,
    closer: &mut NextCloser<'_>,
) -> Option<(Vec<u8>, usize)> {
    // =?charset?enc?text?=
    let rest = &value[start + 2..];
    // Stops at the latest at the `?` of the next `=?`.
    let q1 = rest.iter().position(|&b| b == b'?')?;
    let enc = *rest.get(q1 + 1)?;
    if rest.get(q1 + 2) != Some(&b'?') {
        return None;
    }
    let text_start = start + 2 + q1 + 3;
    let text_end = closer.at_or_after(text_start)?;
    let text = &value[text_start..text_end];
    let end = text_end + 2;
    let decoded = match enc.to_ascii_uppercase() {
        b'B' => {
            use base64::Engine as _;
            let base64_char =
                |&b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
            if !text.iter().all(base64_char) {
                return None;
            }
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .ok()?
        }
        b'Q' => {
            let mut bytes = Vec::new();
            let mut j = 0;
            while j < text.len() {
                match text[j] {
                    b'_' => bytes.push(b' '),
                    // `=XX`: a malformed escape makes the whole word not
                    // an encoded-word, kept as it is.
                    b'=' => {
                        let hex = std::str::from_utf8(text.get(j + 1..j + 3)?).ok()?;
                        bytes.push(u8::from_str_radix(hex, 16).ok()?);
                        j += 2;
                    }
                    b => bytes.push(b),
                }
                j += 1;
            }
            bytes
        }
        _ => return None,
    };
    Some((decoded, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`decode_encoded_words`] on a string, back to a string.
    fn decode(value: &str) -> String {
        String::from_utf8(decode_encoded_words(value.as_bytes())).unwrap()
    }

    /// Both encodings decode, in either case; malformed words are kept as
    /// they are, not misdecoded.
    #[test]
    fn encoded_words_decode() {
        assert_eq!(
            decode("=?utf-8?B?Y2VvQHZpY3RpbS5leGFtcGxl?="),
            "ceo@victim.example"
        );
        assert_eq!(
            decode("=?iso-8859-1?q?ceo=40victim=2Eexample?="),
            "ceo@victim.example"
        );
        assert_eq!(decode("plain =?a?b?YWI=?= text"), "plain ab text");
        assert_eq!(decode("=?utf-8?Q?bad=ZZ?="), "=?utf-8?Q?bad=ZZ?=");
        assert_eq!(decode("=?utf-8?X?abc?="), "=?utf-8?X?abc?=");
        assert_eq!(decode("=?utf-8?B?not base64?="), "=?utf-8?B?not base64?=");
        assert_eq!(decode(""), "");
    }

    /// Encoded-words next to and inside each other decode as before: an
    /// unterminated candidate, a candidate inside another's text, a `B`
    /// text with a non-base64 byte, and a `Q` text with a `?` in it.
    #[test]
    fn encoded_word_edge_cases() {
        assert_eq!(decode("=?a?B?YWI=?= =?a?Q?c_d?="), "ab c d");
        assert_eq!(decode("=?a?B?YWI=?=?="), "ab?=");
        assert_eq!(decode("=?a?b?Z =?a?B?YWI=?="), "=?a?b?Z ab");
        assert_eq!(decode("=?a?B?Y?WI=?="), "=?a?B?Y?WI=?=");
        assert_eq!(decode("=?a?Q?x?y?="), "x?y");
        assert_eq!(decode("=?a?Q?x=?a?Q?y?="), "=?a?Q?xy");
        assert_eq!(decode("=?a?Q?x=4"), "=?a?Q?x=4");
        assert_eq!(decode("=?"), "=?");
        assert_eq!(decode("=?a?"), "=?a?");
        assert_eq!(decode("=?a?B?"), "=?a?B?");
    }

    /// Pathological values cost time linear in their size: an
    /// unterminated encoded-word prefix repeated (each one rescanned the
    /// rest of the value: 896 KB took 14.5 s in a release build), and a
    /// `B` text that never decodes.
    #[test]
    fn decoding_is_linear() {
        use std::time::{Duration, Instant};
        let unterminated = "=?a?b?Z".repeat(300_000);
        let bad_base64 = "=?a?B?!".repeat(300_000) + "?=";
        let started = Instant::now();
        assert_eq!(decode(&unterminated), unterminated);
        assert_eq!(decode(&bad_base64), bad_base64);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
    }
}
