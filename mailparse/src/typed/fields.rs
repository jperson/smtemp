//! Building [`MailHeaders`] from the grammar's parse: one handler per
//! field, each recording its field in the view being built.

use super::*;

use jiff::fmt::rfc2822;
use pest::iterators::{Pair, Pairs};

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
    // Not parsed: the disposition type and parameters (see
    // `ContentDisposition`). The server doesn't use the typed view.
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
    #[test]
    fn trace_headers() {
        let src = include_str!("../../tests/fixtures/trace");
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
}
