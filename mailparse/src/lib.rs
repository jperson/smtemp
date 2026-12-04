//! RFC 5322/2045/2047 mail header parsing, in two views:
//!
//! - **raw** ([`RawHeader`], [`parse_raw_message`]): byte-exact, ordered,
//!   duplicates preserved, folding whitespace verbatim. This is what DKIM
//!   canonicalization and the server's header checks consume. It never
//!   fails on header syntax. Header values from it are read further by
//!   [`mailbox_list`] (addresses) and [`decode_encoded_words`] (RFC 2047),
//!   both byte-level and bounded, for checks on untrusted mail.
//! - **typed** (`MailHeaders`, `parse_message`, `parse_headers`; the
//!   `typed` cargo feature): the best-effort RFC view (addresses, dates,
//!   MIME) from the pest grammar `grammar/mail.pest`. Unknown or malformed
//!   headers degrade to `optional_field`, but building the view is
//!   stricter: a duplicate singleton field (From, To, Subject, ...), an
//!   unparseable date, or an address field without a mailbox fails it.
//!   Off by default: the server uses only the raw view, so a second parser
//!   can't disagree with it in production.
//!
//! The modules, one concern each (everything is re-exported here):
//!
//! | Module | Concern |
//! |---|---|
//! | `error` | [`MailHeaderError`] |
//! | `whitespace` | WSP/FWS classes, [`trim_fws`], [`unfold`] |
//! | `raw` | the header block and its fields ([`RawMessage`], [`header_block`]) |
//! | `address` | mailbox-lists ([`mailbox_list`]) |
//! | `encoded_word` | RFC 2047 ([`decode_encoded_words`]) |
//! | `typed` | the pest grammar view (`typed` feature) |

mod address;
mod encoded_word;
mod error;
mod raw;
mod whitespace;

pub use address::{MAX_MAILBOXES, mailbox_list};
pub use encoded_word::decode_encoded_words;
pub use error::MailHeaderError;
pub use raw::{
    RawHeader, RawMessage, extract_raw_headers, find_separator, header_block, parse_raw_message,
    split_message,
};
pub use whitespace::{is_fws, is_wsp, trim_fws, unfold};

#[cfg(feature = "typed")]
mod typed;
#[cfg(feature = "typed")]
pub use typed::*;
