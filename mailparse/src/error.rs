//! The error type of the message splitting and the typed parse.

use thiserror::Error;

/// Errors from the typed header parse and message splitting.
#[derive(Error, Debug)]
pub enum MailHeaderError {
    /// The header block did not match the grammar, a singleton field
    /// (other than From) appeared twice, a `Date`/`Resent-Date` did not
    /// parse, or a field lacked a required msg-id or mailbox part.
    #[error("Invalid header")]
    InvalidHeader,

    /// A `Received` date could not be parsed as RFC 2822.
    #[error("InvalidDate")]
    InvalidDate,

    /// A `Sender`/`Resent-Sender` field had no mailbox, or `From`
    /// appeared twice.
    #[error("InvalidMailbox")]
    InvalidMailbox,

    /// The message had no blank line separating headers from the body.
    #[error("Missing header/body separator")]
    MissingSeparator,

    /// The header block was not valid UTF-8; use the byte-level API
    /// ([`crate::split_message`] + [`crate::extract_raw_headers`]) instead.
    #[error("Header block is not valid UTF-8")]
    InvalidUtf8,

    /// The header block nests comments deeper than
    /// `MAX_COMMENT_DEPTH`. The typed parse is refused rather than
    /// attempted: the grammar's `comment` rule is recursive, and unbounded
    /// nesting would overflow the stack and abort the process (an abort,
    /// not a panic, so callers can't catch it). The raw view
    /// ([`crate::parse_raw_message`]) is unaffected.
    #[error("Header comments nested too deeply")]
    TooDeeplyNested,
}
