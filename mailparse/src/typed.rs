//! The typed header view (RFC 5322/2045 fields parsed by the pest
//! grammar `grammar/mail.pest`), behind the `typed` feature. The server
//! uses only the raw byte view in the crate root.

use super::*;

use pest::Parser;
// The pest parser and its generated `Rule` enum are machinery; the
// generated code cannot carry documentation, so the lint is scoped off
// here and `Rule` is re-exported for the rest of the crate.
#[allow(missing_docs)]
mod pest_parser {

    /// RFC 5322/2045/6376 header parser (grammar: `grammar/mail.pest`).
    #[derive(pest_derive::Parser)]
    #[grammar = "../grammar/mail.pest"]
    pub struct MailParser;
}
use pest_parser::{MailParser, Rule};

mod fields;
mod types;
pub use types::*;

/// The deepest comment nesting the typed parse accepts.
///
/// Real mail nests comments at most two or three levels deep. Each level
/// costs several recursive pest frames, so the bound keeps the parse far
/// below a 2 MiB thread stack (a tokio worker's default) even in debug
/// builds; `deep_nesting_is_refused_not_overflowed` pins that.
pub const MAX_COMMENT_DEPTH: usize = 64;
/// Does `src` possibly nest comments deeper than `limit`?
///
/// A cheap, conservative pre-scan run before the pest parse: the depth it
/// computes is never below the depth the grammar could reach, so a `false`
/// here guarantees the recursive `comment` rule stays within `limit`.
///
/// - Every `(` counts and every `)` decrements (saturating), whether or
///   not it sits in a quoted string or an unstructured header, which can
///   only over-count.
/// - A `\` skips the next byte, matching `quoted_pair` (the only grammar
///   rule that consumes a backslash where a comment can follow). Without
///   that skip, `\)` would undercount and hide real nesting.
/// - Depth is never reset at line ends: the grammar's `ctext` admits CR
///   and LF, so one comment can run across several header lines.
fn comment_depth_exceeds(src: &[u8], limit: usize) -> bool {
    let mut depth = 0usize;
    let mut bytes = src.iter();
    while let Some(&b) = bytes.next() {
        match b {
            b'\\' => {
                bytes.next();
            }
            b'(' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}
/// A fully parsed message: ordered raw headers, the typed header view, and
/// the raw body.
#[derive(Debug)]
pub struct ParsedMessage<'m> {
    /// All headers in their original order, duplicates preserved.
    pub headers: Vec<RawHeader<'m>>,
    /// Best-effort typed (RFC 5322/MIME) view. Headers that fail typed
    /// parsing are still available in `headers`.
    pub typed: MailHeaders<'m>,
    /// Raw body bytes: everything after the blank line separating headers
    /// from the body. Line terminators are preserved verbatim (CRLF or LF).
    pub body: &'m [u8],
}
/// Parse the complete RFC 5322 message `raw`: header block, blank-line
/// separator, and body.
///
/// The header block must be valid UTF-8 (typical for mail headers). For
/// byte-level access on messages with non-UTF-8 headers, use
/// [`parse_raw_message`] (or [`split_message`] and
/// [`extract_raw_headers`]) instead.
///
/// # Errors
///
/// [`MailHeaderError::MissingSeparator`], [`MailHeaderError::InvalidUtf8`],
/// or any typed-parse error from [`parse_headers`].
///
/// # Example
///
/// ```
/// let raw = b"From: Alice <alice@example.com>\r\nSubject: Hi\r\n\r\nHello\r\n";
/// let msg = mailparse::parse_message(raw).unwrap();
///
/// assert_eq!(msg.headers.len(), 2);
/// assert!(msg.headers[0].name_eq("from"));
/// assert_eq!(msg.headers[1].raw_value, b" Hi");
/// assert_eq!(msg.body, b"Hello\r\n");
/// assert_eq!(msg.typed.from.as_ref().unwrap()[0].local_part, "alice");
/// ```
pub fn parse_message(raw: &[u8]) -> Result<ParsedMessage<'_>, MailHeaderError> {
    let (header_block, body) = split_message(raw)?;
    let headers = extract_raw_headers(header_block);
    let header_str = std::str::from_utf8(header_block).map_err(|_| MailHeaderError::InvalidUtf8)?;
    let typed = parse_headers(header_str)?;
    Ok(ParsedMessage {
        headers,
        typed,
        body,
    })
}
/// Parse the header block `src` (each header terminated by CRLF or LF)
/// into the typed [`MailHeaders`] view.
///
/// Headers the grammar can't match as a known field fall back to
/// `optional_field`, so most malformed headers don't fail the parse.
///
/// # Errors
///
/// [`MailHeaderError::TooDeeplyNested`] for a block that nests comments
/// deeper than [`MAX_COMMENT_DEPTH`] (checked before the grammar runs);
/// [`MailHeaderError::InvalidHeader`] if the grammar fails; and the
/// typed-view errors: a duplicate singleton field (`From`, `Sender`,
/// `Reply-To`, `To`, `Cc`, `Bcc`, `Message-ID`, `In-Reply-To`,
/// `References`, `Subject`), an unparseable `Date`, `Resent-Date` or
/// `Received` date, or a `Sender`/`Resent-Sender`/`Message-ID`/
/// `Content-ID` without its mailbox or msg-id.
pub fn parse_headers(src: &str) -> Result<MailHeaders<'_>, MailHeaderError> {
    if comment_depth_exceeds(src.as_bytes(), MAX_COMMENT_DEPTH) {
        return Err(MailHeaderError::TooDeeplyNested);
    }
    let pairs = MailParser::parse(Rule::fields, src).map_err(|_| MailHeaderError::InvalidHeader)?;
    pairs.try_into()
}
#[cfg(test)]
mod tests {
    use super::*;

    const TEST_MESSAGE: &str = r#"Delivered-To: jrperson@gmail.com
Received: by mx.google.com with SMTP id mh7csp748466nlc;
        Fri, 1 Nov 2024 18:16:08 -0700 (PDT)
Authentication-Results: mx.google.com;
       dkim=pass header.i=@protonmail.com;
       spf=pass smtp.mailfrom=jason.person@protonmail.com
Return-Path: <jason.person@protonmail.ch>
Received: from mail-40140.protonmail.ch by mx.google.com with ESMTPS id abc123;
        Fri, 01 Nov 2024 18:16:08 -0700 (PDT)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=protonmail.com; s=protonmail3; t=1730510168; x=1730769368; bh=evU+ZAhaA7uoDunwy9tpxgyXQlVvxX0ZJTSDyRIcuew=; h=Date:To:From:Subject:Message-ID:Feedback-ID:From:To:Cc:Date:
 Subject:Reply-To:Feedback-ID:Message-ID:
 List-Unsubscribe:List-Unsubscribe-Post; b=OcGMbHQ7D6awrQVpP/eSLuPPz8cUpAuPS+IegdH602vdGJcgEHHGGG2VSghVbIX
 9R51b1Jcuf23BFIClp/mpdaGQSNOJ2YLiS9iE0MG+NeO2nMTDui8mObGj5g0ZmSlCV
 dXMlV6KdvNXpA==
Date: Sat, 02 Nov 2024 01:16:06 +0000
To: "jrperson@gmail.com" <jrperson@gmail.com>
From: Jason Person <jason.person@protonmail.com>
Subject: Test
Message-ID: <zuZRjJOl1NxzLHjkiYvxLU6XuKH9KZ2UnlMXEZmWnFTHP9Qyh5XX71DDO9WerlL4O2@protonmail.com>
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4"

--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: base64

VGVzdA==
--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4--
"#;

    // A realistic message: folded DKIM-Signature, trace headers interleaved
    // with optional fields, duplicates, MIME headers, and a multipart body.
    #[test]
    fn parse_message_full() {
        let raw = TEST_MESSAGE.replace('\n', "\r\n").into_bytes();

        let msg = parse_message(&raw).unwrap();

        // Raw headers: order and duplicates preserved.
        assert_eq!(msg.headers.len(), 13);
        assert!(msg.headers[0].name_eq("delivered-to"));
        assert_eq!(
            msg.headers.iter().filter(|h| h.name_eq("received")).count(),
            2
        );

        // Raw values preserve folding whitespace verbatim.
        let dkim = msg
            .headers
            .iter()
            .find(|h| h.name_eq("dkim-signature"))
            .unwrap();
        let dkim_val = String::from_utf8_lossy(dkim.raw_value);
        assert!(dkim_val.starts_with(" v=1; a=rsa-sha256"));
        assert!(dkim_val.ends_with("dXMlV6KdvNXpA=="));
        assert!(dkim_val.contains("\r\n 9R51b1")); // fold preserved

        let subject = msg.headers.iter().find(|h| h.name_eq("subject")).unwrap();
        assert_eq!(subject.raw_value, b" Test");

        // Typed view: DKIM-Signature retained with its raw tag list.
        assert_eq!(msg.typed.dkim.len(), 1);
        assert!(msg.typed.dkim[0].raw.starts_with("v=1; a=rsa-sha256"));

        let from = msg.typed.from.as_ref().unwrap();
        assert_eq!(from[0].local_part, "jason.person");
        assert_eq!(from[0].domain, "protonmail.com");

        assert!(msg.typed.subject.is_some_and(|s| s == "Test"));

        // Trace: one entry per Received, with Return-Path attached to its block.
        assert_eq!(msg.typed.trace.len(), 2);
        assert_eq!(msg.typed.trace[0].return_path, None);
        assert_eq!(
            msg.typed.trace[1].return_path,
            Some("<jason.person@protonmail.ch>")
        );
        assert!(!msg.typed.trace[1].received_tokens.is_empty());

        // MIME headers.
        let mh = msg.typed.mime_header.as_ref().unwrap();
        assert!(mh.mime_version.is_some());
        let ct = mh.content_type.as_ref().unwrap();
        assert_eq!(ct.content_type, "multipart");
        assert_eq!(ct.content_subtype, "alternative");
        assert_eq!(ct.parameters[0].0, "boundary");

        // Body: raw bytes after the blank line, verbatim.
        assert!(
            msg.body
                .starts_with(b"--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4\r\n")
        );
        assert!(
            msg.body
                .ends_with(b"--b1=_DAe4ebKwgsZsACinmSR6tfFOA3greGoFYImur3b4--\r\n")
        );
        assert!(msg.body.windows(7).any(|w| w == b"VGVzdA="));
    }

    #[test]
    fn parse_message_lf_only() {
        let raw = b"From: foo@bar.com\nSubject: Hi\nX-Folded: one\n two\n\nbody line\nstill body\n";
        let msg = parse_message(raw).unwrap();

        assert_eq!(msg.headers.len(), 3);
        let folded = msg.headers.iter().find(|h| h.name_eq("x-folded")).unwrap();
        assert_eq!(folded.raw_value, b" one\n two");

        assert_eq!(msg.body, b"body line\nstill body\n");
    }

    /// Field values start right after the colon, whatever the spacing:
    /// no space, several spaces, or a tab all give the same value, and
    /// no value character is cut off.
    #[test]
    fn field_values_do_not_depend_on_spacing_after_the_colon() {
        for sep in ["", " ", "   ", "\t"] {
            let src = format!(
                "Date:{sep}Sat, 20 Nov 2021 14:22:01 -0800\r\n\
                 Subject:{sep}xyz\r\n\
                 Comments:{sep}note\r\n\
                 Keywords:{sep}alpha, beta\r\n\
                 Resent-Date:{sep}Sun, 21 Nov 2021 10:00:00 +0000\r\n"
            );
            let mh = parse_headers(&src).unwrap_or_else(|e| panic!("{sep:?}: {e}"));
            assert_eq!(mh.subject, Some("xyz"), "{sep:?}");
            assert_eq!(mh.comments, vec!["note"], "{sep:?}");
            assert_eq!(mh.keywords, vec!["alpha, beta"], "{sep:?}");
            let date = mh.orig_date.as_ref().expect("Date parsed");
            assert_eq!(date.timestamp().as_second(), 1_637_446_921, "{sep:?}");
            assert_eq!(mh.resent_date.len(), 1, "{sep:?}");
            assert!(
                mh.optional_field.is_empty(),
                "{sep:?}: {:?}",
                mh.optional_field
            );
        }
    }

    /// `n` comments nested inside each other, e.g. `((()))` for 3.
    fn nested(n: usize) -> String {
        format!("{}{}", "(".repeat(n), ")".repeat(n))
    }

    /// Run `f` on a thread with a 2 MiB stack — the size of a tokio
    /// worker's — so an overflow would show up here as an abort.
    fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap()
    }

    /// Deeply nested comments are refused before the grammar runs (they
    /// would overflow the stack); the raw view still works.
    #[test]
    fn deep_nesting_is_refused_not_overflowed() {
        for header in ["Received", "From", "To", "Message-ID"] {
            for depth in [MAX_COMMENT_DEPTH + 1, 1_000, 100_000] {
                let msg = format!(
                    "{header}: {}a@b\r\nSubject: x\r\n\r\nbody\r\n",
                    nested(depth)
                );
                let (typed, raw) = on_worker_stack(move || {
                    let typed = parse_message(msg.as_bytes()).map(|_| ());
                    let raw = parse_raw_message(msg.as_bytes()).map(|m| m.headers.len());
                    (typed, raw)
                });
                assert!(
                    matches!(typed, Err(MailHeaderError::TooDeeplyNested)),
                    "{header} at depth {depth}: {typed:?}"
                );
                assert_eq!(raw.unwrap(), 2, "raw view unaffected");
            }
        }
    }

    /// Nesting folded across lines (the grammar's `ctext` admits CR/LF, so
    /// a comment can span lines) is counted across the whole block.
    #[test]
    fn deep_nesting_across_lines_is_refused() {
        let folded = "(\r\n ".repeat(10_000);
        let msg = format!("From: {folded}{}a@b\r\n\r\n", ")".repeat(10_000));
        let r = on_worker_stack(move || parse_message(msg.as_bytes()).map(|_| ()));
        assert!(matches!(r, Err(MailHeaderError::TooDeeplyNested)));
    }

    /// Escaped parentheses can't hide real nesting from the pre-scan:
    /// in `(\)` the `\)` is a quoted-pair, not a close.
    #[test]
    fn escaped_parens_do_not_hide_nesting() {
        let evasive = "(\\)".repeat(10_000);
        assert!(comment_depth_exceeds(evasive.as_bytes(), MAX_COMMENT_DEPTH));
        let msg = format!("From: {evasive}{}a@b\r\n\r\n", ")".repeat(10_000));
        let r = on_worker_stack(move || parse_message(msg.as_bytes()).map(|_| ()));
        assert!(matches!(r, Err(MailHeaderError::TooDeeplyNested)));
    }

    /// Nesting up to the bound still parses, on a worker-sized stack, in
    /// whatever build profile the tests run under.
    #[test]
    fn nesting_at_the_bound_parses() {
        for header in ["Received", "From"] {
            let msg = format!(
                "{header}: {}a@b\r\nSubject: x\r\n\r\nbody\r\n",
                nested(MAX_COMMENT_DEPTH)
            );
            let r = on_worker_stack(move || parse_message(msg.as_bytes()).map(|_| ()));
            assert!(
                !matches!(r, Err(MailHeaderError::TooDeeplyNested)),
                "{header}: {r:?}"
            );
        }
        // Ordinary comments are untouched.
        let msg = b"From: Alice (the (real) one) <alice@example.com>\r\n\r\n";
        let parsed = parse_message(msg).unwrap();
        assert_eq!(parsed.typed.from.as_ref().unwrap()[0].local_part, "alice");
    }
}
