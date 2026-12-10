//! SMTP replies: the [`Reply`] type, the ones the protocol sends itself
//! (syntax errors, sequencing, line limits, shutdown, the time limit),
//! and the common positive ones a policy returns (`250 Ok`, the `354` for
//! DATA).

use std::borrow::Cow;

/// One SMTP reply (RFC 5321 §4.2): a three-digit code and its text.
///
/// The text holds everything after the code on each line, the enhanced
/// status code (RFC 3463) included, as `"4.3.0 Mailbox check failed"`.
/// A multi-line reply's lines are joined with `\n`; on the wire every
/// line but the last gets the `code-` prefix and the last `code ` (see
/// [`Reply::to_bytes`]). A `\r` in the text is never sent, so text built
/// from untrusted data can't end a line early.
///
/// The [kind](Reply::class) of reply comes from the code, so a refusal
/// can't be labelled permanent while it says "try again later".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The reply code, 200 to 599.
    code: u16,
    /// The text after the code, lines joined with `\n`.
    text: Cow<'static, str>,
}

/// What a reply code says about the command (RFC 5321 §4.2.1, by its
/// first digit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyClass {
    /// 2xx: the command succeeded.
    Completed,
    /// 3xx: the command was accepted; more input is wanted (`354` for
    /// DATA, `334` for an AUTH challenge).
    Intermediate,
    /// 4xx: refused for now; the client may retry.
    Transient,
    /// 5xx: refused for good.
    Permanent,
}

impl Reply {
    /// The reply `code` with the fixed `text` (lines joined with `\n`).
    ///
    /// # Panics
    ///
    /// If `code` isn't between 200 and 599 (at compile time for a
    /// `const`).
    pub const fn new(code: u16, text: &'static str) -> Reply {
        assert!(
            code >= 200 && code <= 599,
            "an SMTP reply code is 200 to 599"
        );
        Reply {
            code,
            text: Cow::Borrowed(text),
        }
    }

    /// The reply `code` with the `text` built at runtime (lines joined
    /// with `\n`).
    ///
    /// # Panics
    ///
    /// If `code` isn't between 200 and 599.
    pub fn owned(code: u16, text: impl Into<String>) -> Reply {
        assert!(
            (200..=599).contains(&code),
            "an SMTP reply code is 200 to 599"
        );
        Reply {
            code,
            text: Cow::Owned(text.into()),
        }
    }

    /// Returns the reply code.
    pub fn code(&self) -> u16 {
        self.code
    }

    /// Returns the kind of reply, from the code's first digit.
    pub fn class(&self) -> ReplyClass {
        match self.code / 100 {
            2 => ReplyClass::Completed,
            3 => ReplyClass::Intermediate,
            4 => ReplyClass::Transient,
            _ => ReplyClass::Permanent,
        }
    }

    /// Returns the text after the code, lines joined with `\n`.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Returns the enhanced status code (RFC 3463) the text starts with,
    /// such as `"4.3.0"`, if it has one: three dot-separated numbers whose
    /// first matches the reply's class (2, 4 or 5).
    pub fn enhanced(&self) -> Option<&str> {
        let first = self.text.split('\n').next()?;
        let candidate = first.split(' ').next()?;
        let mut parts = candidate.split('.');
        let class = parts.next()?;
        let numeric =
            |s: &str| !s.is_empty() && s.len() <= 3 && s.bytes().all(|b| b.is_ascii_digit());
        let well_formed = matches!(class, "2" | "4" | "5")
            && u16::from(class.as_bytes()[0] - b'0') == self.code / 100
            && parts.next().is_some_and(numeric)
            && parts.next().is_some_and(numeric)
            && parts.next().is_none();
        well_formed.then_some(candidate)
    }

    /// Returns the reply as sent: one `code-text` line per line of the
    /// text but the last, which is `code text`, each ending in CRLF. A
    /// `\r` in the text is dropped.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.text.len() + 8);
        let mut lines = self.text.split('\n').peekable();
        while let Some(line) = lines.next() {
            let separator = if lines.peek().is_some() { '-' } else { ' ' };
            out.extend_from_slice(format!("{}{separator}", self.code).as_bytes());
            out.extend(line.bytes().filter(|&b| b != b'\r'));
            out.extend_from_slice(b"\r\n");
        }
        out
    }
}

/// `250 Ok` generic positive reply.
pub const OK: Reply = Reply::new(250, "Ok");
/// `354` reply that starts message-data mode.
pub const SEND_DATA: Reply = Reply::new(354, "End data with <CR>.<CR><LF>");
/// `221` reply that closes the session.
pub const QUIT: Reply = Reply::new(221, "Bye");
/// `500` reply for unrecognized commands.
pub const UNKNOWN: Reply = Reply::new(500, "Unknown");
/// `501` reply for malformed arguments.
pub const SYNTAX_ERR: Reply = Reply::new(501, "5.5.4 Syntax error");
/// `503` reply for commands out of sequence (kept for policy use).
pub const INVALID_SEQ: Reply = Reply::new(503, "5.5.1 Invalid sequence.");
/// `503` reply for a transaction command (MAIL, RCPT, DATA) before
/// HELO/EHLO (RFC 5321 §4.1.4).
pub const NEED_HELO: Reply = Reply::new(503, "5.5.1 Send HELO/EHLO first");
/// `503` reply for a repeated MAIL FROM.
pub const MULTI_MAIL: Reply = Reply::new(503, "5.5.1 Multiple MAIL FROM commands not allowed.");
/// Reply when a command line exceeds [`Limits::max_cmd_line`](crate::Limits::max_cmd_line).
pub const LINE_TOO_LONG: Reply = Reply::new(500, "5.5.2 Line too long");
/// Reply when a message-data line exceeds [`Limits::max_data_line`](crate::Limits::max_data_line); the rest
/// of the transfer is discarded.
pub const DATA_LINE_TOO_LONG: Reply =
    Reply::new(552, "5.3.4 Line exceeds fixed maximum message line size");
/// `421` sent when the server shuts down between transactions (RFC
/// 5321 §3.8): the client must retry later.
pub const SHUTTING_DOWN: Reply = Reply::new(421, "4.3.2 Service shutting down, try again later");
/// `421` sent when the connection reaches its [`SmtpSession::deadline`](crate::SmtpSession::deadline)
/// while waiting for the client.
pub const TIME_LIMIT: Reply = Reply::new(421, "4.4.2 Connection time limit reached, closing");

/// Reply to a client `*` that aborts an AUTH exchange (RFC 4954 §4).
pub const AUTH_ABORTED: Reply = Reply::new(501, "5.7.0 Authentication aborted");

#[cfg(test)]
mod tests {
    use super::*;

    /// Single and multi-line replies render as RFC 5321 §4.2.1 lines; a
    /// `\r` in the text is dropped, so it can't end a line early.
    #[test]
    fn replies_render_as_wire_lines() {
        assert_eq!(OK.to_bytes(), b"250 Ok\r\n");
        assert_eq!(Reply::new(334, "").to_bytes(), b"334 \r\n");
        assert_eq!(
            Reply::owned(250, "mx.example Hello\nSIZE 10\nHELP").to_bytes(),
            b"250-mx.example Hello\r\n250-SIZE 10\r\n250 HELP\r\n"
        );
        assert_eq!(
            Reply::owned(250, "a\r\n250 injected").to_bytes(),
            b"250-a\r\n250 250 injected\r\n"
        );
    }

    /// The class comes from the code, and the enhanced status code is
    /// found only when it is well formed and of the same class.
    #[test]
    fn class_and_enhanced_code() {
        assert_eq!(OK.class(), ReplyClass::Completed);
        assert_eq!(SEND_DATA.class(), ReplyClass::Intermediate);
        assert_eq!(SHUTTING_DOWN.class(), ReplyClass::Transient);
        assert_eq!(SYNTAX_ERR.class(), ReplyClass::Permanent);

        assert_eq!(SYNTAX_ERR.enhanced(), Some("5.5.4"));
        assert_eq!(SHUTTING_DOWN.enhanced(), Some("4.3.2"));
        assert_eq!(OK.enhanced(), None);
        assert_eq!(Reply::new(550, "4.1.1 wrong class").enhanced(), None);
        assert_eq!(Reply::new(550, "5.1 short").enhanced(), None);
        assert_eq!(Reply::new(550, "5.1.1.1 long").enhanced(), None);
        assert_eq!(Reply::new(550, "5.x.1 letters").enhanced(), None);
    }

    #[test]
    #[should_panic(expected = "200 to 599")]
    fn out_of_range_codes_are_refused() {
        let _ = Reply::owned(99, "no");
    }
}
