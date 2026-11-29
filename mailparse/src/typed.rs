//! The typed header view (RFC 5322/2045 fields parsed by the pest
//! grammar `grammar/mail.pest`), behind the `typed` feature. The server
//! uses only the raw byte view in the crate root.

use super::*;

use jiff::Zoned;
use jiff::fmt::rfc2822;
use pest::Parser;
use pest::iterators::{Pair, Pairs};
use std::collections::HashMap;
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
/// [`parse_headers`]). Headers the grammar can't match degrade to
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

/// Collect every mailbox (local_part/domain pair) reachable in `pairs`,
/// skipping display names, comments, folding whitespace, and other noise
/// pairs. `display_name` pairs attach to the next mailbox. Groups are
/// recursed into, yielding their member mailboxes.
macro_rules! mailboxes {
    ($rules:ident) => {{
        fn walk<'p, I>(pairs: I, out: &mut Vec<Mailbox<'p>>)
        where
            I: IntoIterator<Item = Pair<'p, Rule>>,
        {
            let mut pending_display: Option<&'p str> = None;
            let mut current: Option<Mailbox<'p>> = None;

            for p in pairs {
                match p.as_rule() {
                    Rule::display_name => pending_display = Some(p.as_str().trim()),
                    Rule::local_part => {
                        current = Some(Mailbox {
                            display_name: pending_display.take().unwrap_or(""),
                            local_part: p.as_str().trim(),
                            domain: "",
                        });
                    }
                    Rule::domain => {
                        if let Some(mut m) = current.take() {
                            m.domain = p.as_str().trim();
                            out.push(m);
                        }
                    }
                    _ => walk(p.into_inner(), out),
                }
            }
        }

        let mut out: Vec<Mailbox> = Vec::new();
        walk($rules, &mut out);
        out
    }};
}

/// Collect every msg-id (`id_left`/`id_right` pair) reachable in `pairs`,
/// skipping comments, folding whitespace, and other noise pairs.
macro_rules! msg_ids {
    ($rules:ident) => {{
        fn walk<'p, I>(pairs: I, out: &mut Vec<MsgId<'p>>)
        where
            I: IntoIterator<Item = Pair<'p, Rule>>,
        {
            let mut current: Option<MsgId<'p>> = None;

            for p in pairs {
                match p.as_rule() {
                    Rule::id_left => {
                        current = Some(MsgId {
                            id_left: p.as_str().trim(),
                            id_right: "",
                        })
                    }
                    Rule::id_right => {
                        if let Some(mut m) = current.take() {
                            m.id_right = p.as_str().trim();
                            out.push(m);
                        }
                    }
                    _ => walk(p.into_inner(), out),
                }
            }
        }

        let mut out: Vec<MsgId> = Vec::new();
        walk($rules, &mut out);
        out
    }};
}

impl<'p> TryFrom<Pairs<'p, Rule>> for MailHeaders<'p> {
    type Error = MailHeaderError;
    fn try_from(pairs: Pairs<'p, Rule>) -> Result<Self, Self::Error> {
        let mut mh = MailHeaders::default();

        for item in pairs.into_iter() {
            match item.as_rule() {
                // Trace fields
                Rule::trace => trace(&mut mh, item)?,
                Rule::return_path => return_path(&mut mh, item)?,
                Rule::received => received(&mut mh, item)?,

                Rule::resent_date => resent_date(&mut mh, item)?,
                Rule::resent_from => resent_from(&mut mh, item)?,
                Rule::resent_sender => resent_sender(&mut mh, item)?,
                Rule::resent_to => resent_to(&mut mh, item)?,
                Rule::resent_cc => resent_cc(&mut mh, item)?,
                Rule::resent_bcc => resent_bcc(&mut mh, item)?,
                Rule::resent_msg_id => resent_msg_id(&mut mh, item)?,
                Rule::dkim_header => dkim_header(&mut mh, item)?,

                // Originator fields
                Rule::orig_date => orig_date(&mut mh, item)?,
                Rule::from => from(&mut mh, item)?,
                Rule::sender => sender(&mut mh, item)?,
                Rule::reply_to => reply_to(&mut mh, item)?,

                //Destination fields
                Rule::to => to(&mut mh, item)?,
                Rule::cc => cc(&mut mh, item)?,
                Rule::bcc => bcc(&mut mh, item)?,

                //Identification fields
                Rule::message_id => message_id(&mut mh, item)?,
                Rule::in_reply_to => in_reply_to(&mut mh, item)?,
                Rule::references => references(&mut mh, item)?,

                //Informational fields
                Rule::subject => subject(&mut mh, item)?,
                Rule::comments => comments(&mut mh, item)?,
                Rule::keywords => keywords(&mut mh, item)?,

                //Mime
                Rule::mime_header => mime_header(&mut mh, item)?,

                //Optional fields
                Rule::optional_field => optional_field(&mut mh, item)?,

                // The `fields` grammar only produces the rules above;
                // new grammar rules must be handled here.
                _ => {}
            }
        }

        Ok(mh)
    }
}

/// Returns the value of the field `item` matched: everything after the
/// first `:` (the one ending the field name), trimmed. The grammar only
/// matches a field with its name and colon, so the colon is always there;
/// an empty string is returned otherwise.
fn field_value<'p>(item: &Pair<'p, Rule>) -> &'p str {
    item.as_str()
        .split_once(':')
        .map(|(_, v)| v)
        .unwrap_or("")
        .trim()
}

// Field handlers: each takes the typed view `mh` being built and the
// grammar pair `item` for one field, and records the field in `mh`.

/// Record a trace block (`Return-Path` plus `Received` lines): one
/// [`Trace`] per `Received` line, each carrying the block's Return-Path,
/// or a single Return-Path-only entry.
///
/// # Errors
///
/// [`MailHeaderError::InvalidDate`] for an unparseable `Received` date.
fn trace<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let mut return_path: Option<&'p str> = None;
    let mut receiveds: Vec<Pair<'p, Rule>> = Vec::new();

    for rule in item.into_inner() {
        match rule.as_rule() {
            Rule::return_path => return_path = Some(field_value(&rule)),
            Rule::received => receiveds.push(rule),
            _ => continue,
        }
    }

    // Each Received line is its own trace entry, as in real messages.
    let no_receiveds = receiveds.is_empty();
    for received in receiveds {
        let mut th = Trace {
            return_path,
            ..Default::default()
        };
        for token in received.into_inner() {
            match token.as_rule() {
                Rule::received_token => th.received_tokens.push(token.as_str().trim()),
                Rule::received_date => {
                    th.date_time = rfc2822::parse(token.as_str().trim())
                        .map_err(|_| MailHeaderError::InvalidDate)?
                }
                _ => continue,
            }
        }
        mh.trace.push(th);
    }

    // A trace block may be just a Return-Path with no Received lines.
    if no_receiveds && return_path.is_some() {
        mh.trace.push(Trace {
            return_path,
            ..Default::default()
        });
    }

    Ok(())
}

/// Record a standalone `Return-Path` header (not part of a trace block)
/// as its own [`Trace`] entry. Never fails.
fn return_path<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let value = field_value(&item);
    mh.trace.push(Trace {
        return_path: Some(value),
        ..Default::default()
    });
    Ok(())
}

/// Record a standalone `Received` header (not part of a trace block) as
/// its own [`Trace`] entry.
///
/// # Errors
///
/// [`MailHeaderError::InvalidDate`] for an unparseable date.
fn received<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let mut th = Trace::default();
    for token in item.into_inner() {
        match token.as_rule() {
            Rule::received_token => th.received_tokens.push(token.as_str().trim()),
            Rule::received_date => {
                th.date_time = rfc2822::parse(token.as_str().trim())
                    .map_err(|_| MailHeaderError::InvalidDate)?
            }
            _ => continue,
        }
    }
    mh.trace.push(th);
    Ok(())
}

/// Append a `Resent-Date` value (see [`field_value`]).
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for an unparseable date.
fn resent_date<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    mh.resent_date
        .push(rfc2822::parse(field_value(&item)).map_err(|_| MailHeaderError::InvalidHeader)?);

    Ok(())
}

/// Append the mailboxes of a `Resent-From` field. Never fails.
fn resent_from<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    mh.resent_from.extend(mailboxes!(rules));
    Ok(())
}

/// Append the mailboxes of a `Resent-To` field. Never fails.
fn resent_to<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    mh.resent_to.extend(mailboxes!(rules));
    Ok(())
}

/// Append the mailboxes of a `Resent-Cc` field. Never fails.
fn resent_cc<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    mh.resent_cc.extend(mailboxes!(rules));
    Ok(())
}

/// Append the mailboxes of a `Resent-Bcc` field. Never fails.
fn resent_bcc<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    mh.resent_bcc.extend(mailboxes!(rules));
    Ok(())
}

/// Append the msg-ids of a `Resent-Message-ID` field. Never fails.
fn resent_msg_id<'p>(
    mh: &mut MailHeaders<'p>,
    item: Pair<'p, Rule>,
) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    mh.resent_msg_id.extend(msg_ids!(rules));
    Ok(())
}

/// Append a `DKIM-Signature` header's trimmed tag list. Never fails.
fn dkim_header<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let raw = field_value(&item);
    mh.dkim.push(DkimHeader { raw });
    Ok(())
}

/// Append the first mailbox of a `Resent-Sender` field.
///
/// # Errors
///
/// [`MailHeaderError::InvalidMailbox`] when it has no mailbox.
fn resent_sender<'p>(
    mh: &mut MailHeaders<'p>,
    item: Pair<'p, Rule>,
) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    let m = mailboxes!(rules)
        .into_iter()
        .next()
        .ok_or(MailHeaderError::InvalidMailbox)?;
    mh.resent_sender.push(m);
    Ok(())
}

// Originator fields

/// Record the `Date` field (see [`field_value`]); a repeated `Date`
/// is ignored.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for an unparseable date.
fn orig_date<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.orig_date.is_none() {
        mh.orig_date =
            Some(rfc2822::parse(field_value(&item)).map_err(|_| MailHeaderError::InvalidHeader)?)
    }
    Ok(())
}

/// Record the `From` mailboxes.
///
/// # Errors
///
/// [`MailHeaderError::InvalidMailbox`] for a second `From`.
fn from<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.from.is_none() {
        let rules = item.into_inner();
        mh.from = Some(mailboxes!(rules));
    } else {
        return Err(MailHeaderError::InvalidMailbox);
    }

    Ok(())
}

/// Record the first `Sender` mailbox.
///
/// # Errors
///
/// [`MailHeaderError::InvalidMailbox`] when it has no mailbox;
/// [`MailHeaderError::InvalidHeader`] for a second `Sender`.
fn sender<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.sender.is_none() {
        let rules = item.into_inner();
        let m = mailboxes!(rules)
            .into_iter()
            .next()
            .ok_or(MailHeaderError::InvalidMailbox)?;
        mh.sender = Some(m);
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }
    Ok(())
}

/// Record the `Reply-To` mailboxes.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `Reply-To`.
fn reply_to<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.reply_to.is_none() {
        let rules = item.into_inner();
        mh.reply_to = Some(mailboxes!(rules));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }
    Ok(())
}

// Destination fields

/// Record the `To` mailboxes.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `To`.
fn to<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.to.is_none() {
        let rules = item.into_inner();
        mh.to = Some(mailboxes!(rules));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

/// Record the `Cc` mailboxes.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `Cc`.
fn cc<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.cc.is_none() {
        let rules = item.into_inner();
        mh.cc = Some(mailboxes!(rules));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

/// Record the `Bcc` mailboxes.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `Bcc`.
fn bcc<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.bcc.is_none() {
        let rules = item.into_inner();
        mh.bcc = Some(mailboxes!(rules));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

// Identification fields

/// Record the first msg-id of `Message-ID`.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] when it has no msg-id, or for a
/// second `Message-ID`.
fn message_id<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.message_id.is_none() {
        let rules = item.into_inner();
        let m = msg_ids!(rules)
            .into_iter()
            .next()
            .ok_or(MailHeaderError::InvalidHeader)?;
        mh.message_id = Some(m);
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

/// Record the `In-Reply-To` msg-ids.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `In-Reply-To`.
fn in_reply_to<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.in_reply_to.is_none() {
        let rules = item.into_inner();
        mh.in_reply_to = Some(msg_ids!(rules));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

/// Record the `References` msg-ids.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `References`.
fn references<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.references.is_none() {
        let rules = item.into_inner();
        mh.references = Some(msg_ids!(rules));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

// Informational fields

/// Record the `Subject` text (see [`field_value`]).
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] for a second `Subject`.
fn subject<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if mh.subject.is_none() {
        mh.subject = Some(field_value(&item));
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

/// Append a `Comments` value (see [`field_value`]). Never fails.
fn comments<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    mh.comments.push(field_value(&item));
    Ok(())
}

/// Append a `Keywords` value (see [`field_value`]). Never fails.
fn keywords<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    mh.keywords.push(field_value(&item));
    Ok(())
}

// MIME

/// Record a MIME header (creating [`MailHeaders::mime_header`] on first
/// use) by dispatching to the handler for its kind.
///
/// # Errors
///
/// Whatever that handler returns (see [`content_id`]).
fn mime_header<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();

    if mh.mime_header.is_none() {
        mh.mime_header = Some(MimeHeader::default());
    }

    for rule in rules {
        match rule.as_rule() {
            Rule::mime_version => mime_version(mh, rule)?,
            Rule::content_type => content_type(mh, rule)?,
            Rule::content_encoding => content_encoding(mh, rule)?,
            Rule::content_id => content_id(mh, rule)?,
            Rule::content_description => content_description(mh, rule)?,
            Rule::content_disposition => content_disposition(mh, rule)?,
            _ => continue,
        }
    }
    Ok(())
}

/// Record `MIME-Version` (a later one replaces an earlier). Never fails.
fn mime_version<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    let mut ver = MimeVersion::default();

    for rule in rules {
        match rule.as_rule() {
            Rule::major => ver.major = rule.as_str().trim(),
            Rule::minor => ver.minor = rule.as_str().trim(),
            _ => continue,
        }
    }

    if let Some(mh) = &mut mh.mime_header {
        mh.mime_version = Some(ver);
    }

    Ok(())
}

/// Record `Content-Type` with its parameters (a later one replaces an
/// earlier). Never fails.
fn content_type<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    let mut ctype = ContentType::default();

    for rule in rules {
        match rule.as_rule() {
            Rule::r#type => ctype.content_type = rule.as_str().trim(),
            Rule::subtype => ctype.content_subtype = rule.as_str().trim(),
            Rule::parameter => {
                let mut attr = "";
                let mut val = "";
                for rule in rule.into_inner() {
                    match rule.as_rule() {
                        Rule::attribute => attr = rule.as_str().trim(),
                        Rule::value => val = rule.as_str().trim(),
                        _ => continue,
                    }
                }
                ctype.attribute = attr;
                ctype.value = val;
                ctype.parameters.push((attr, val));
            }
            _ => continue,
        }
    }

    if let Some(mh) = &mut mh.mime_header {
        mh.content_type = Some(ctype);
    }
    Ok(())
}

/// Record `Content-Transfer-Encoding` (a later one replaces an earlier).
/// Never fails.
fn content_encoding<'p>(
    mh: &mut MailHeaders<'p>,
    item: Pair<'p, Rule>,
) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();
    let mut enc = ContentEncoding::default();

    for rule in rules {
        match rule.as_rule() {
            Rule::mechanism => enc.mechanism = rule.as_str().trim(),
            _ => continue,
        }
    }

    if let Some(mh) = &mut mh.mime_header {
        mh.content_encoding = Some(enc);
    }
    Ok(())
}

/// Record the first msg-id of `Content-ID`.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] when it has no msg-id (or, never in
/// practice, when called before [`mime_header`] created the MIME view).
fn content_id<'p>(mh: &mut MailHeaders<'p>, item: Pair<'p, Rule>) -> Result<(), MailHeaderError> {
    if let Some(mh) = &mut mh.mime_header {
        let rules = item.into_inner();
        let m = msg_ids!(rules)
            .into_iter()
            .next()
            .ok_or(MailHeaderError::InvalidHeader)?;
        mh.content_id = Some(m);
    } else {
        return Err(MailHeaderError::InvalidHeader);
    }

    Ok(())
}

/// Record `Content-Description`. Never fails.
fn content_description<'p>(
    mh: &mut MailHeaders<'p>,
    item: Pair<'p, Rule>,
) -> Result<(), MailHeaderError> {
    let rules = item.into_inner();

    if let Some(mh) = &mut mh.mime_header {
        for rule in rules {
            match rule.as_rule() {
                Rule::description => {
                    mh.content_description = Some(ContentDescription {
                        description: rule.as_str().trim(),
                    })
                }
                _ => continue,
            }
        }
    }

    Ok(())
}

/// Accept `Content-Disposition` without recording anything yet (see
/// [`ContentDisposition`]). Never fails.
fn content_disposition<'p>(
    mh: &mut MailHeaders<'p>,
    item: Pair<'p, Rule>,
) -> Result<(), MailHeaderError> {
    // TODO: parse disposition type and parameters
    let _ = (mh, item);
    Ok(())
}

/// Record an optional (unrecognized or malformed) field in
/// [`MailHeaders::optional_field`] as trimmed name → value.
///
/// # Errors
///
/// [`MailHeaderError::InvalidHeader`] if the pair lacks a name or value.
fn optional_field<'p>(
    mh: &mut MailHeaders<'p>,
    item: Pair<'p, Rule>,
) -> Result<(), MailHeaderError> {
    let mut rules = item.into_inner();
    let name = rules
        .next()
        .ok_or(MailHeaderError::InvalidHeader)?
        .as_str()
        .trim();
    let value = rules
        .next()
        .ok_or(MailHeaderError::InvalidHeader)?
        .as_str()
        .trim();

    mh.optional_field.insert(name, value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TEST_MESSAGE;

    #[test]
    fn trace_headers() {
        let src = include_str!("../tests/fixtures/trace");
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::trace, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        let expected_tokens: Vec<&str> = vec![
            "from",
            "x.y.test",
            "by",
            "example.net",
            "via",
            "TCP",
            "with",
            "ESMTP",
            "id",
            "ABC12345",
            "for",
            "<mary@example.net>",
        ];

        trace(&mut mh, item).unwrap();
        assert_eq!(mh.trace.len(), 1);
        assert_eq!(mh.trace[0].return_path, Some("<foo@example.net>"));
        assert_eq!(mh.trace[0].received_tokens, expected_tokens);
    }

    #[test]
    fn resent_date_parser() {
        let src: &str = "Resent-Date: Mon, 24 Nov 1997 14:22:01 -0800\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::resent_date, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        resent_date(&mut mh, item).unwrap();
        assert_eq!(mh.resent_date.len(), 1);
        assert_eq!(
            mh.resent_date[0].to_string(),
            String::from("1997-11-24T14:22:01-08:00[-08:00]")
        );
    }

    #[test]
    fn resent_from_parser() {
        let src: &str = "Resent-From: Mary Smith <mary@example.net>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::resent_from, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        resent_from(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "Mary Smith",
            local_part: "mary",
            domain: "example.net",
        };

        assert_eq!(mh.resent_from.len(), 1);
        assert_eq!(mh.resent_from[0], expected);
    }

    #[test]
    fn resent_to_parser() {
        let src: &str = "Resent-To: Jane Brown <j-brown@other.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::resent_to, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        resent_to(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "Jane Brown",
            local_part: "j-brown",
            domain: "other.example",
        };

        assert_eq!(mh.resent_to.len(), 1);
        assert_eq!(mh.resent_to[0], expected);
    }

    #[test]
    fn resent_cc_parser() {
        let src: &str = "Resent-Cc: Jane Brown <j-brown@other.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::resent_cc, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        resent_cc(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "Jane Brown",
            local_part: "j-brown",
            domain: "other.example",
        };

        assert_eq!(mh.resent_cc.len(), 1);
        assert_eq!(mh.resent_cc[0], expected);
    }

    #[test]
    fn resent_bcc_parser() {
        let src: &str = "Resent-Bcc: Jane Brown <j-brown@other.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::resent_bcc, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        resent_bcc(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "Jane Brown",
            local_part: "j-brown",
            domain: "other.example",
        };

        assert_eq!(mh.resent_bcc.len(), 1);
        assert_eq!(mh.resent_bcc[0], expected);
    }

    #[test]
    fn resent_msg_id_parser() {
        let src: &str = "Resent-Message-ID: <950124.162336@example.com>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::resent_msg_id, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        resent_msg_id(&mut mh, item).unwrap();

        let expected = MsgId {
            id_left: "950124.162336",
            id_right: "example.com",
        };

        assert_eq!(mh.resent_msg_id.len(), 1);
        assert_eq!(mh.resent_msg_id[0], expected);
    }

    #[test]
    fn orig_date_parser() {
        let src: &str = "Date: Fri, 21 Nov 1997 11:00:00 -0600\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::orig_date, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        orig_date(&mut mh, item).unwrap();

        assert!(mh.orig_date.is_some());
        assert_eq!(
            mh.orig_date.unwrap().to_string(),
            String::from("1997-11-21T11:00:00-06:00[-06:00]")
        );
    }

    #[test]
    fn from_field_parser() {
        let src: &str = "From: John Doe <jdoe@machine.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::from, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        from(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "John Doe",
            local_part: "jdoe",
            domain: "machine.example",
        };

        assert!(mh.from.is_some_and(|x| x[0] == expected));
    }

    #[test]
    fn sender_field_parser() {
        let src: &str = "Sender: Michael Jones <mjones@machine.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::sender, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        sender(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "Michael Jones",
            local_part: "mjones",
            domain: "machine.example",
        };

        assert!(mh.sender.is_some_and(|x| x == expected));
    }

    #[test]
    fn in_reply_to_parser() {
        let src: &str = "In-Reply-To: <1234@local.machine.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::in_reply_to, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        in_reply_to(&mut mh, item).unwrap();

        let expected = MsgId {
            id_left: "1234",
            id_right: "local.machine.example",
        };

        assert!(mh.in_reply_to.is_some_and(|x| x[0] == expected));
    }

    #[test]
    fn to_parser() {
        let src: &str = "To: John Doe <jdoe@machine.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::to, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        to(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "John Doe",
            local_part: "jdoe",
            domain: "machine.example",
        };

        assert!(mh.to.is_some_and(|x| x[0] == expected));
    }

    #[test]
    fn cc_parser() {
        let src: &str = "Cc: John Doe <jdoe@machine.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::cc, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        cc(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "John Doe",
            local_part: "jdoe",
            domain: "machine.example",
        };

        assert!(mh.cc.is_some_and(|x| x[0] == expected));
    }

    #[test]
    fn bcc_parser() {
        let src: &str = "Bcc: John Doe <jdoe@machine.example>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::bcc, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        bcc(&mut mh, item).unwrap();

        let expected = Mailbox {
            display_name: "John Doe",
            local_part: "jdoe",
            domain: "machine.example",
        };

        assert!(mh.bcc.is_some_and(|x| x[0] == expected));
    }

    #[test]
    fn message_id_parser() {
        let src: &str = "Message-ID: <3456@example.net>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::message_id, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        message_id(&mut mh, item).unwrap();

        let expected = MsgId {
            id_left: "3456",
            id_right: "example.net",
        };

        assert!(mh.message_id.is_some_and(|x| x == expected));
    }

    #[test]
    fn references_parser() {
        let src: &str = "References: <3456@example.net>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::references, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        references(&mut mh, item).unwrap();

        let expected = MsgId {
            id_left: "3456",
            id_right: "example.net",
        };

        assert!(mh.references.is_some_and(|x| x[0] == expected));
    }

    #[test]
    fn subject_parser() {
        let src: &str = "Subject: Saying Hello\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::subject, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        subject(&mut mh, item).unwrap();
        assert!(mh.subject.is_some_and(|x| x == "Saying Hello"));
    }

    #[test]
    fn comments_parser() {
        let src: &str = "Comments: Saying Hello\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::comments, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        comments(&mut mh, item).unwrap();
        assert_eq!(mh.comments[0], "Saying Hello");
    }

    #[test]
    fn keywords_parser() {
        let src: &str = "Keywords: test, foo\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::keywords, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        keywords(&mut mh, item).unwrap();
        assert_eq!(mh.keywords[0], "test, foo");
    }

    #[test]
    fn mime_header_parser() {
        let src: &str = "Mime-Version: 1.0\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::mime_header, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        mime_header(&mut mh, item).unwrap();
        assert!(mh.mime_header.is_some());

        let h = mh.mime_header.unwrap();
        assert!(h.mime_version.is_some());

        let v = h.mime_version.unwrap();
        assert_eq!(v.major, "1");
        assert_eq!(v.minor, "0");
    }

    #[test]
    fn mime_content_type_parser() {
        let src: &str = "Content-Type: text/plain; charset=us-ascii (Plain Text)\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::mime_header, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        mime_header(&mut mh, item).unwrap();
        assert!(mh.mime_header.is_some());

        let h = mh.mime_header.unwrap();
        let ct = h.content_type.expect("content_type should be parsed");
        assert_eq!(ct.content_type, "text");
        assert_eq!(ct.content_subtype, "plain");
        assert_eq!(ct.attribute, "charset");
        assert_eq!(ct.value, "us-ascii");
        assert_eq!(ct.parameters.len(), 1);
        assert_eq!(ct.parameters[0], ("charset", "us-ascii"));
    }

    #[test]
    fn mime_content_encoding_parser() {
        let src: &str = "Content-Transfer-Encoding: base64\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::mime_header, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        mime_header(&mut mh, item).unwrap();
        assert!(mh.mime_header.is_some());

        let h = mh.mime_header.unwrap();
        assert!(h.content_encoding.is_some());
        assert_eq!(h.content_encoding.unwrap().mechanism, "base64");
    }

    #[test]
    fn mime_content_id_parser() {
        let src: &str = "Content-Id: <foo@example.net>\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::mime_header, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        mime_header(&mut mh, item).unwrap();
        assert!(mh.mime_header.is_some());

        let h = mh.mime_header.unwrap();
        assert!(h.content_id.is_some());

        let cid = h.content_id.unwrap();
        assert_eq!(cid.id_left, "foo");
        assert_eq!(cid.id_right, "example.net");
    }

    #[test]
    fn mime_content_description_parser() {
        let src: &str = "Content-Description: test description\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::mime_header, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        mime_header(&mut mh, item).unwrap();
        assert!(mh.mime_header.is_some());

        let h = mh.mime_header.unwrap();
        assert!(h.content_description.is_some());

        let des = h.content_description.unwrap().description;
        assert_eq!(des, "test description");
    }

    #[test]
    fn mime_content_disposition_parser() {
        let src: &str = "Content-Disposition: attachment; filename=genome.jpeg; modification-date=\"Wed, 12 Feb 1997 16:29:51 -0500\"\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::mime_header, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        // The header parses and is accepted; its disposition and
        // parameters are not extracted yet (see `ContentDisposition`).
        mime_header(&mut mh, item).unwrap();
    }

    #[test]
    fn optional_field_parser() {
        let src: &str = "Optional: test\n";
        let mut mh = MailHeaders::default();

        let pairs = MailParser::parse(Rule::optional_field, src).unwrap();
        let item = pairs.into_iter().next().unwrap();

        optional_field(&mut mh, item).unwrap();
        assert_eq!(mh.optional_field[&"Optional"], "test");
    }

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
