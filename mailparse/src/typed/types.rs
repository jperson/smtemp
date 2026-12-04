//! The types of the typed header view: [`MailHeaders`] and the field
//! values it holds.

use jiff::Zoned;
use std::collections::HashMap;

/// Placeholder for a zoned date. Unused; kept for API compatibility.
#[derive(Debug, Default)]
pub struct DateZoned;

/// One mailbox from an address field.
#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct Mailbox<'p> {
    /// The display name, empty when absent ("Jason Person").
    pub display_name: &'p str,
    /// The part before the @ ("jason.person").
    pub local_part: &'p str,
    /// The part after the @ ("example.org").
    pub domain: &'p str,
}

/// One message identifier (<left@right>).
#[derive(Debug, Default, Eq, PartialEq)]
pub struct MsgId<'p> {
    /// The part before the @.
    pub id_left: &'p str,
    /// The part after the @.
    pub id_right: &'p str,
}

/// One trace entry: a Return-Path (if seen) plus one Received line.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct Trace<'p> {
    /// The Return-Path angle-addr, when the block carried one.
    pub return_path: Option<&'p str>,
    /// The Received line's tokens (from/by/via/with/id/for), in order.
    pub received_tokens: Vec<&'p str>,
    /// The Received line's date; `Zoned::default()` when there is no
    /// Received line or it carries no date (an unparseable date fails the
    /// typed parse).
    pub date_time: Zoned,
}

/// A parsed `DKIM-Signature` header. The raw tag list is retained verbatim
/// (with folding); consumers parse the individual tags per RFC 6376.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DkimHeader<'p> {
    /// Everything after the `DKIM-Signature:` colon, trimmed of surrounding
    /// whitespace. Folded lines are preserved.
    pub raw: &'p str,
}

/// The MIME-Version header (major.minor).
#[derive(Debug, Default)]
pub struct MimeVersion<'p> {
    /// The major version digits.
    pub major: &'p str,
    /// The minor version digits.
    pub minor: &'p str,
}

/// The Content-Type header with its parameters.
#[derive(Debug, Default)]
pub struct ContentType<'p> {
    /// The discrete/composite type ("text", "multipart").
    pub content_type: &'p str,
    /// The subtype ("plain", "alternative").
    pub content_subtype: &'p str,
    /// Last-seen parameter's attribute.
    pub attribute: &'p str,
    /// Last-seen parameter's value.
    pub value: &'p str,
    /// All parameters in order of appearance.
    pub parameters: Vec<(&'p str, &'p str)>,
}

/// The Content-Transfer-Encoding header.
#[derive(Debug, Default)]
pub struct ContentEncoding<'p> {
    /// The encoding mechanism ("base64", "quoted-printable", ...).
    pub mechanism: &'p str,
}

/// The Content-Description header.
#[derive(Debug, Default)]
pub struct ContentDescription<'p> {
    /// The description text.
    pub description: &'p str,
}

/// The Content-Disposition header. Not populated yet: the typed parse
/// recognizes the header but extracts nothing from it.
#[derive(Debug, Default)]
pub struct ContentDisposition<'p> {
    /// The disposition type ("inline", "attachment").
    pub disposition: &'p str,
}

/// The MIME entity headers of the message.
#[derive(Debug, Default)]
pub struct MimeHeader<'p> {
    /// MIME-Version, if present.
    pub mime_version: Option<MimeVersion<'p>>,
    /// Content-Type, if present.
    pub content_type: Option<ContentType<'p>>,
    /// Content-Transfer-Encoding, if present.
    pub content_encoding: Option<ContentEncoding<'p>>,
    /// Content-ID, if present.
    pub content_id: Option<MsgId<'p>>,
    /// Content-Description, if present.
    pub content_description: Option<ContentDescription<'p>>,
    /// Content-Disposition; currently always `None` (see
    /// [`ContentDisposition`]).
    pub content_disposition: Option<ContentDisposition<'p>>,
}

/// The typed RFC 5322/2045 view of the message headers, fields bucketed
/// by name. Repeatable fields (trace, resent, DKIM, Comments, Keywords)
/// accumulate in lists; a repeated singleton field fails the parse (see
/// [`crate::parse_headers`]). Headers the grammar can't match degrade to
/// `optional_field`.
#[derive(Debug, Default)]
pub struct MailHeaders<'h> {
    /// Trace entries, in message order (one per `Received` line, with
    /// `Return-Path` attached to its block).
    pub trace: Vec<Trace<'h>>,

    /// `Resent-Date` values.
    pub resent_date: Vec<Zoned>,
    /// `Resent-From` mailboxes.
    pub resent_from: Vec<Mailbox<'h>>,
    /// `Resent-Sender` mailboxes.
    pub resent_sender: Vec<Mailbox<'h>>,
    /// `Resent-To` mailboxes.
    pub resent_to: Vec<Mailbox<'h>>,
    /// `Resent-Cc` mailboxes.
    pub resent_cc: Vec<Mailbox<'h>>,
    /// `Resent-Bcc` mailboxes.
    pub resent_bcc: Vec<Mailbox<'h>>,
    /// `Resent-Message-ID` values.
    pub resent_msg_id: Vec<MsgId<'h>>,

    /// All `DKIM-Signature` headers, in message order.
    pub dkim: Vec<DkimHeader<'h>>,

    /// The `Date` field.
    pub orig_date: Option<Zoned>,
    /// The `From` mailboxes.
    pub from: Option<Vec<Mailbox<'h>>>,
    /// The `Sender` mailbox.
    pub sender: Option<Mailbox<'h>>,
    /// The `Reply-To` mailboxes.
    pub reply_to: Option<Vec<Mailbox<'h>>>,
    /// The `To` mailboxes.
    pub to: Option<Vec<Mailbox<'h>>>,
    /// The `Cc` mailboxes.
    pub cc: Option<Vec<Mailbox<'h>>>,
    /// The `Bcc` mailboxes.
    pub bcc: Option<Vec<Mailbox<'h>>>,
    /// The `Message-ID`.
    pub message_id: Option<MsgId<'h>>,
    /// The `In-Reply-To` identifiers.
    pub in_reply_to: Option<Vec<MsgId<'h>>>,
    /// The `References` identifiers.
    pub references: Option<Vec<MsgId<'h>>>,
    /// The `Subject` text.
    pub subject: Option<&'h str>,
    /// `Comments` values.
    pub comments: Vec<&'h str>,
    /// `Keywords` values.
    pub keywords: Vec<&'h str>,

    /// The MIME entity headers, when any are present.
    pub mime_header: Option<MimeHeader<'h>>,

    /// Every header the grammar matched only as an optional field
    /// (unrecognized or malformed), as name → value; duplicates overwrite.
    pub optional_field: HashMap<&'h str, &'h str>,
}
