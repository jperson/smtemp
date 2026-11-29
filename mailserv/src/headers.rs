//! The raw header checks run at end of data: finding the single `From:`
//! header, its authors and domain, and refusing header blocks that
//! contain a bare CR.

/// The outcome of scanning a raw message for its `From:` header. The
/// scan tolerates bytes and headers the strict `mailparse` grammar
/// rejects, so a message that fails to parse still gets a DMARC verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromHeader {
    /// Exactly one `From:` header, with its domain extracted.
    Parsed(String),
    /// No `From:` header at all.
    None,
    /// More than one `From:` header (RFC 7489 Section 6.6.1: reject).
    Multiple,
    /// A `From:` header exists but no domain could be extracted.
    Unparseable,
}

/// Extract the From-domain from the raw header bytes.
///
/// Works on bytes, not UTF-8 (real 8-bit mail exists), and never fails:
/// every outcome is one of the [`FromHeader`] variants. Only the header
/// block is scanned (up to the first empty line), the `From` header name
/// is matched case-insensitively (including the obsolete `From :` form
/// with whitespace before the colon, RFC 5322 Section 4.5.3), folded
/// continuation lines are unfolded into the value, and the value is read
/// as an RFC 5322 mailbox-list (see [`from_domain_of`]).
pub fn from_header_domain(raw: &[u8]) -> FromHeader {
    match single_from_value(raw) {
        Ok(value) => from_domain_of(&value),
        Err(problem) => problem,
    }
}

/// Find the message's one `From:` header in the raw message `raw`.
///
/// Returns its unfolded, trimmed value, or the problem as `Err`
/// ([`FromHeader::None`] / [`FromHeader::Multiple`]). The fields are those
/// of the shared raw scanner ([`mailparse::extract_raw_headers`] over the
/// header block, see [`header_block_end`]), the same one DKIM uses, so the
/// two can't disagree about where a header starts or ends.
pub fn single_from_value(raw: &[u8]) -> Result<Vec<u8>, FromHeader> {
    let mut from_values: Vec<Vec<u8>> =
        mailparse::extract_raw_headers(&raw[..header_block_end(raw)])
            .iter()
            .filter(|h| h.name_eq("from"))
            .map(|h| trim_header_fws(&unfold(h.raw_value)).to_vec())
            .collect();
    match from_values.len() {
        0 => Err(FromHeader::None),
        1 => Ok(from_values.swap_remove(0)),
        _ => Err(FromHeader::Multiple),
    }
}

/// The header fields other than `From:` that name who sent a message
/// (RFC 5322 §3.6.2, §3.6.6). `Reply-To:` is deliberately absent: it
/// redirects replies, it does not claim authorship.
const SENDER_FIELDS: [&str; 3] = ["sender", "resent-sender", "resent-from"];

/// Every `(local-part, domain)` named by a `Sender:`, `Resent-Sender:` or
/// `Resent-From:` field of `raw`, read with the same scanner and mailbox
/// parser as the `From:` authors ([`from_authors`]), deduplicated, in
/// first-seen order. An empty list means the message carries none of
/// these fields. Returns `None` when any such field cannot be read as a
/// mailbox list, so a caller checking grants can fail closed rather than
/// skip it.
///
/// The scan is linear in the message (DESIGN §5): the per-field
/// [`MAX_AUTHORS`] cap does not bound the total across fields (up to
/// [`MAX_HEADER_FIELDS`] fields), so the cross-field duplicate check
/// uses a set, not a scan of the list (AUDIT_20261126F H1).
pub fn sender_identities(raw: &[u8]) -> Option<Vec<(String, String)>> {
    let mut identities: Vec<(String, String)> = Vec::new();
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    for header in mailparse::extract_raw_headers(&raw[..header_block_end(raw)]) {
        if !SENDER_FIELDS.iter().any(|name| header.name_eq(name)) {
            continue;
        }
        let value = unfold(header.raw_value);
        for identity in from_authors(trim_header_fws(&value))? {
            if seen.insert(identity.clone()) {
                identities.push(identity);
            }
        }
    }
    Some(identities)
}

/// Unfold the raw header value `value` (RFC 5322 §2.2.3): remove the line
/// breaks of folded lines, keeping the whitespace after them.
fn unfold(value: &[u8]) -> Vec<u8> {
    value
        .iter()
        .copied()
        .filter(|&b| b != b'\r' && b != b'\n')
        .collect()
}

/// Whether the header block of `raw` (up to the first empty line)
/// contains a CR that is not part of a CRLF.
pub fn header_has_bare_cr(raw: &[u8]) -> bool {
    let block = &raw[..header_block_end(raw)];
    block
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && block.get(i + 1) != Some(&b'\n'))
}

/// The most header fields a message may have. Real mail has tens (a long
/// relay chain a few hundred lines, most of them continuations, which
/// don't count). The bound is for memory: every header scan
/// ([`mailparse::extract_raw_headers`]) holds an entry per field, and
/// at two bytes per field a 10 MiB message could otherwise be millions.
pub const MAX_HEADER_FIELDS: usize = 1000;

/// Whether the header block of `raw` has more than `max` fields, counting
/// every line that doesn't continue a field (malformed lines included).
/// Allocates nothing.
pub fn too_many_header_fields(raw: &[u8], max: usize) -> bool {
    let block = &raw[..header_block_end(raw)];
    let starts_field = |line_start: usize| {
        block
            .get(line_start)
            .is_some_and(|&b| b != b' ' && b != b'\t')
    };
    let fields = usize::from(starts_field(0))
        + block
            .iter()
            .enumerate()
            .filter(|&(i, &b)| b == b'\n' && starts_field(i + 1))
            .count();
    fields > max
}

/// Returns the length of the header block of the raw message `raw`: up to
/// the first empty line (the shared [`mailparse::find_separator`]), or all
/// of `raw` when there is none.
pub fn header_block_end(raw: &[u8]) -> usize {
    mailparse::find_separator(raw).map_or(raw.len(), |(header_len, _)| header_len)
}

/// Returns header `value` with folding whitespace (SP, HTAB, CR, LF)
/// trimmed from both ends.
pub fn trim_header_fws(value: &[u8]) -> &[u8] {
    let is_fws = |b: &u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let start = value.iter().position(|b| !is_fws(b)).unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|b| !is_fws(b))
        .map_or(start, |p| p + 1);
    &value[start..end]
}

/// Classify the author domain of From header `value`, read as an RFC 5322
/// mailbox-list (`mailbox *("," mailbox)`, each mailbox either
/// `addr-spec` or `[display-name] <addr-spec>`).
///
/// Comments (`(...)`, nestable) are removed and quoted strings are
/// opaque, so an `@` inside either can never pick the domain — the
/// domain is the one a mail client displays. Every mailbox in the list
/// must yield a plausible domain (`Unparseable` otherwise), and a list
/// whose mailboxes name more than one domain is `Multiple`: RFC 7489
/// Section 6.6.1 lets the receiver reject rather than pick one author.
pub fn from_domain_of(value: &[u8]) -> FromHeader {
    let Some(authors) = from_authors(value) else {
        return FromHeader::Unparseable;
    };
    let mut domain: Option<String> = None;
    for (_, found) in authors {
        match &domain {
            Some(d) if *d != found => return FromHeader::Multiple,
            _ => domain = Some(found),
        }
    }
    match domain {
        Some(d) => FromHeader::Parsed(d),
        None => FromHeader::Unparseable,
    }
}

/// Every author `(local-part, domain)` of a From header value, read as an
/// RFC 5322 mailbox-list with the rules of [`from_domain_of`]. `None` when
/// any mailbox is unparseable or there are none.
///
/// The local-part comes from the cleaned value: comments are removed and
/// quoted-string contents are blanked, so a quoted local-part never matches
/// a real address. For the authenticated-sender check that is fail-closed:
/// such an author is only accepted under a whole-domain grant.
pub fn from_authors(value: &[u8]) -> Option<Vec<(String, String)>> {
    // Pass 1: drop comments, blank out quoted-string contents.
    let mut clean: Vec<u8> = Vec::with_capacity(value.len());
    let (mut depth, mut in_quote, mut escaped) = (0usize, false, false);
    for &b in value {
        if escaped {
            escaped = false;
            if in_quote {
                clean.push(b'x');
            }
            continue;
        }
        match b {
            b'\\' if in_quote || depth > 0 => escaped = true,
            b'"' if depth == 0 => {
                in_quote = !in_quote;
                clean.push(b'"');
            }
            _ if in_quote => clean.push(b'x'),
            b'(' => depth += 1,
            b')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    clean.push(b' ');
                }
            }
            _ if depth > 0 => {}
            _ => clean.push(b),
        }
    }
    if depth > 0 || in_quote || escaped {
        return None;
    }

    // Pass 2: split into mailboxes at top-level commas (commas inside
    // `<...>` belong to an obsolete route), and read each one as it ends.
    let mut authors: Vec<(String, String)> = Vec::new();
    let mut add = |mailbox: &[u8]| -> Option<()> {
        let mailbox = trim_header_fws(mailbox);
        if mailbox.is_empty() {
            return Some(()); // obs-mbox-list permits empty elements
        }
        let author = mailbox_address(mailbox)?;
        // The same author twice is one author (the grant check and the
        // log need it once); more distinct ones than any real message
        // has is refused, not cut: every author must be checked.
        if !authors.contains(&author) {
            if authors.len() == MAX_AUTHORS {
                return None;
            }
            authors.push(author);
        }
        Some(())
    };
    let (mut angle, mut start) = (0usize, 0usize);
    for (i, &b) in clean.iter().enumerate() {
        match b {
            b'<' => angle += 1,
            b'>' => angle = angle.saturating_sub(1),
            b',' if angle == 0 => {
                add(&clean[start..i])?;
                start = i + 1;
            }
            // From is a mailbox-list: group syntax is not allowed.
            b':' | b';' if angle == 0 => return None,
            _ => {}
        }
    }
    add(&clean[start..])?;
    (!authors.is_empty()).then_some(authors)
}

/// The most distinct authors [`from_authors`] reads from one `From:`
/// field. A real one has a handful; without a bound, continuation lines
/// (which [`MAX_HEADER_FIELDS`] doesn't count) let one field hold
/// hundreds of thousands, each kept, checked and logged.
pub const MAX_AUTHORS: usize = 100;

/// The longest `From:` domain [`mailbox_address`] accepts: a DNS name's
/// 253 octets in text form (RFC 1035 §2.3.4), as `dmarc::psl` and DKIM
/// bound theirs.
const MAX_DOMAIN_LEN: usize = 253;

/// The longest label of a `From:` domain (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// The longest `From:` local-part [`mailbox_address`] accepts. RFC 5321
/// §4.5.3.1.1 sets 64 octets for the envelope; this is looser, since a
/// header address is only displayed, but bounded, since every author is
/// logged and checked against the sender grants.
const MAX_LOCAL_PART_LEN: usize = 256;

/// The `(local-part, domain)` of one cleaned mailbox (comments removed,
/// quoted strings blanked): the addr-spec inside `<...>` when present,
/// otherwise the whole mailbox. Returns `None` unless the local-part is
/// non-empty and at most `MAX_LOCAL_PART_LEN` octets, and the domain is
/// plausible and within a DNS name's length. The domain is lowercased.
pub fn mailbox_address(mailbox: &[u8]) -> Option<(String, String)> {
    let addr = match mailbox.iter().position(|&b| b == b'<') {
        Some(open) => {
            let rest = &mailbox[open + 1..];
            let close = rest.iter().position(|&b| b == b'>')?;
            if !trim_header_fws(&rest[close + 1..]).is_empty() {
                return None; // trailing junk after the angle-addr
            }
            let inner = &rest[..close];
            // Obsolete route (`@a,@b:addr`): the address follows the ':'.
            match inner.iter().rposition(|&b| b == b':') {
                Some(c) => &inner[c + 1..],
                None => inner,
            }
        }
        None => mailbox,
    };
    let addr = trim_header_fws(addr);
    let at = addr.iter().rposition(|&b| b == b'@')?;
    let local = trim_header_fws(&addr[..at]);
    if local.is_empty() {
        return None; // empty local-part
    }
    if local.len() > MAX_LOCAL_PART_LEN {
        return None;
    }
    let domain = trim_header_fws(&addr[at + 1..]);
    // Strip a trailing dot (fully-qualified form).
    let domain = domain.strip_suffix(b".").unwrap_or(domain);
    // A DNS name's length bounds (RFC 1035 §2.3.4): a longer name has no
    // wire form, so no DMARC lookup could ever be made for it (and it
    // would be carried whole into the log and the spool metadata).
    // An empty label (`a..b`, or a second trailing dot) is not a domain
    // either (RFC 1035 §2.3.1), and the DMARC walk would trim it while
    // the policy choice saw it (AUDIT_20261126 R4).
    if domain.is_empty()
        || domain.len() > MAX_DOMAIN_LEN
        || domain
            .split(|&b| b == b'.')
            .any(|l| l.is_empty() || l.len() > MAX_LABEL_LEN)
        || !domain
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some((
        String::from_utf8_lossy(local).into_owned(),
        String::from_utf8_lossy(domain).to_ascii_lowercase(),
    ))
}

use std::borrow::Cow;

/// Remove from the header block of `raw` the verdict headers a sender
/// could forge to look like ours: any `Authentication-Results:` whose
/// authserv-id is `authserv_id` (RFC 8601 §5: an MTA removes those before
/// adding its own), and any `X-Display-Name-Warning:` (only this server
/// adds that). Other headers, the body and line endings are kept
/// byte-for-byte.
///
/// Two kinds of line are removed as well, because the stored message is
/// this block placed directly under the verdict headers this server
/// writes, and folding would otherwise carry sender text into them or
/// past them:
///
/// * continuation lines (starting with SP or HTAB) before the first
///   field. RFC 5322 has no place for them, so they belong to no field
///   here, but once prepended to they would continue *our* last header
///   (AUDIT_20261126 R1);
/// * continuation lines that read, after their leading whitespace, as one
///   of `OUR_VERDICT_HEADERS` (`Name:`, case-insensitive). They are
///   part of the field above, so field stripping keeps them, but a reader
///   that splits header lines would see our verdict there (R7).
///
/// Returns the message without those fields and lines, borrowing `raw`
/// (no copy) when there were none, which is the usual case. Fields are
/// found by the shared raw scanner and cut out by their exact spans, so
/// other lines it doesn't count as a field (malformed ones) are kept as
/// they are.
pub fn strip_forged_verdicts<'r>(raw: &'r [u8], authserv_id: &str) -> Cow<'r, [u8]> {
    // Lines first: a removed line can change a field's authserv-id (it
    // may sit before it), so the fields are judged on what remains, and
    // stripping twice changes nothing.
    let lines = smuggling_lines(&raw[..header_block_end(raw)]);
    let raw: Cow<'r, [u8]> = if lines.is_empty() {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(without_spans(raw, &lines))
    };
    let forged: Vec<std::ops::Range<usize>> =
        mailparse::extract_raw_headers(&raw[..header_block_end(&raw)])
            .into_iter()
            .filter(|h| is_forged_verdict(h, authserv_id))
            .map(|h| h.span)
            .collect();
    if forged.is_empty() {
        return raw;
    }
    Cow::Owned(without_spans(&raw, &forged))
}

/// Returns `raw` without the bytes of `spans` (in order, non-overlapping).
fn without_spans(raw: &[u8], spans: &[std::ops::Range<usize>]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut cursor = 0;
    for span in spans {
        out.extend_from_slice(&raw[cursor..span.start]);
        cursor = span.end;
    }
    out.extend_from_slice(&raw[cursor..]);
    out
}

/// The header fields only this server may write (see
/// [`strip_forged_verdicts`]), lowercased.
const OUR_VERDICT_HEADERS: [&str; 2] = ["authentication-results", "x-display-name-warning"];

/// Returns the spans (with their line terminators) of the continuation
/// lines of header block `block` that [`strip_forged_verdicts`] removes:
/// those before the first non-continuation line, and those that read as
/// one of [`OUR_VERDICT_HEADERS`]. In order, non-overlapping.
fn smuggling_lines(block: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut lines = Vec::new();
    let mut leading = true;
    let mut start = 0;
    while start < block.len() {
        let end = block[start..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(block.len(), |p| start + p + 1);
        let line = &block[start..end];
        let continuation = matches!(line.first(), Some(b' ' | b'\t'));
        if !continuation {
            leading = false;
        } else if leading || names_our_verdict(line) {
            lines.push(start..end);
        }
        start = end;
    }
    lines
}

/// Whether the continuation line `line` reads, after its leading
/// whitespace, as a field of one of [`OUR_VERDICT_HEADERS`]: the name
/// (case-insensitive), optional whitespace (the obsolete `Name :` form),
/// then a colon.
fn names_our_verdict(line: &[u8]) -> bool {
    let is_wsp = |b: &u8| matches!(b, b' ' | b'\t');
    let text = &line[line.iter().take_while(|b| is_wsp(b)).count()..];
    OUR_VERDICT_HEADERS.iter().any(|name| {
        text.len() >= name.len()
            && text[..name.len()].eq_ignore_ascii_case(name.as_bytes())
            && text[name.len()..]
                .iter()
                .find(|b| !is_wsp(b))
                .is_some_and(|&b| b == b':')
    })
}

/// Whether the header field `header` is one of [`OUR_VERDICT_HEADERS`]
/// that [`strip_forged_verdicts`] removes: any `X-Display-Name-Warning:`,
/// and an `Authentication-Results:` whose authserv-id is `authserv_id`.
fn is_forged_verdict(header: &mailparse::RawHeader<'_>, authserv_id: &str) -> bool {
    if header.name_eq("x-display-name-warning") {
        return true;
    }
    header.name_eq("authentication-results")
        && auth_results_id(header.raw_value).is_some_and(|id| {
            id.trim_end_matches('.')
                .eq_ignore_ascii_case(authserv_id.trim_end_matches('.'))
        })
}

/// Returns the authserv-id of an `Authentication-Results:` value (RFC 8601
/// §2.2): its first token, after any comments, up to whitespace or `;`.
/// `None` for an empty value.
fn auth_results_id(value: &[u8]) -> Option<String> {
    let mut depth = 0usize;
    let mut token = Vec::new();
    for &b in value {
        match b {
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            b' ' | b'\t' | b'\r' | b'\n' if token.is_empty() => {}
            b' ' | b'\t' | b'\r' | b'\n' | b';' => break,
            _ => token.push(b),
        }
        if depth == 0 && b == b';' {
            break;
        }
    }
    (!token.is_empty()).then(|| String::from_utf8_lossy(&token).into_owned())
}

/// Returns the domains that the From value `from_value` names in display
/// names or comments but that belong to none of its `authors` (from
/// [`from_authors`]), compared by organizational domain: what a reader
/// could take for the sender when it isn't, as in `"ceo@victim.example"
/// <x@attacker.example>`. See [`display_name_claims_counted`], which also
/// says whether the list was cut; this is its list.
pub fn display_name_claims(from_value: &[u8], authors: &[(String, String)]) -> Vec<String> {
    display_name_claims_counted(from_value, authors).shown
}

/// The display-name claims of one From value (see
/// [`display_name_claims_counted`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Claims {
    /// The claimed domains reported: sorted, deduplicated, at most
    /// [`MAX_CLAIMS`], each cut to a DNS name's 253 octets (marked `...`).
    pub shown: Vec<String>,
    /// `Some(n)` when more claimed domains were found than `shown` holds:
    /// `n` is the number of addresses at another organization's domain
    /// in the whole value (repeats included). `None` when nothing was
    /// left out.
    pub truncated: Option<usize>,
}

/// The claims of [`display_name_claims`], and whether any were left out.
///
/// The claims are copied into a header, the spool metadata and the log,
/// so at most [`MAX_CLAIMS`] are kept. An over-long claim is kept, cut,
/// rather than dropped: no domain is that long, but a reader shown
/// `ceo@paypal.com.aaaa…` still sees `paypal.com`. Which ones are kept
/// when there are more is in `claimed_domains`; no choice of a fixed
/// number from a list the sender writes can be relied on to keep the one
/// that matters, so a cut list says so ([`Claims::truncated`]). Real mail
/// names one or two other domains at most; a cut list is a verdict of its
/// own, and a filter should act on it (and on the warning itself) rather
/// than on which domains it names.
///
/// RFC 2047 encoded-words (`=?utf-8?B?...?=`) are decoded first, since
/// mail clients display them decoded. An address in a different
/// organization is common in legitimate list mail too (`"alice@example.com
/// via Team" <team@lists.example>`), so this is a warning, not a refusal.
pub fn display_name_claims_counted(from_value: &[u8], authors: &[(String, String)]) -> Claims {
    let org = |d: &str| dmarc::psl::organizational_domain(d).unwrap_or_else(|| d.to_string());
    // A set: the authors can number up to `MAX_AUTHORS`, and the
    // candidates in the thousands.
    let author_orgs: std::collections::HashSet<String> =
        authors.iter().map(|(_, d)| org(d)).collect();
    claimed_domains(&decode_encoded_words(from_value), |d| {
        !author_orgs.contains(&org(d))
    })
}

/// The most display-name claims [`display_name_claims`] reports. One is
/// enough to warn; a few more help whoever reads the header.
pub const MAX_CLAIMS: usize = 10;

/// The longest claimed domain [`display_name_claims`] reports in full: a
/// DNS name's 253 octets.
const MAX_CLAIM_LEN: usize = 253;

/// Returns at most [`MAX_CLAIMS`] of the domains [`for_each_address_domain`]
/// finds in `text` that `keep` accepts, deduplicated and sorted, each cut
/// to [`MAX_CLAIM_LEN`] (marked with `...`), and whether any were left out.
///
/// Memory is bounded by the result, not by `text`: the candidates are
/// kept in a set of at most `MAX_CLAIMS + 1` while the text is scanned.
/// When there are more than `MAX_CLAIMS`, the domains under a suffix of
/// the public suffix list (`paypal.com`) are kept before those under an
/// unlisted one (`a0.example`, `x.invalid`), then alphabetically: no real
/// organization sits under an unlisted suffix, so filler addresses there
/// can't push a claim about a real one out of the warning. (Fillers under
/// a listed suffix can; then [`Claims::truncated`] says so.)
fn claimed_domains(text: &[u8], mut keep: impl FnMut(&str) -> bool) -> Claims {
    // Ordered by (unlisted, domain): the last entry is the first to drop.
    let mut best: std::collections::BTreeSet<(bool, String)> = Default::default();
    let (mut addresses, mut dropped) = (0usize, false);
    for_each_address_domain(text, |mut domain| {
        if !keep(&domain) {
            return;
        }
        addresses = addresses.saturating_add(1);
        // Domain characters are ASCII, so any byte is a boundary. A cut
        // name is longer than any DNS name, so it is never listed.
        if domain.len() > MAX_CLAIM_LEN {
            domain.truncate(MAX_CLAIM_LEN);
            domain.push_str("...");
        }
        // Repeats are free to send: a comparison against the few kept,
        // and no list lookup.
        if best.iter().any(|(_, kept)| *kept == domain) {
            return;
        }
        let unlisted = !dmarc::psl::has_listed_suffix(&domain);
        best.insert((unlisted, domain));
        if best.len() > MAX_CLAIMS {
            best.pop_last();
            dropped = true;
        }
    });
    let mut shown: Vec<String> = best.into_iter().map(|(_, d)| d).collect();
    shown.sort();
    Claims {
        shown,
        truncated: dropped.then_some(addresses),
    }
}

/// [`claimed_domains`] with nothing filtered out: the bounded selection
/// of every `local@domain` in `text`.
#[cfg(test)]
fn address_domains(text: &[u8]) -> Vec<String> {
    claimed_domains(text, |_| true).shown
}

/// Calls `found` with the domain of every `local@domain` in `text`
/// (lowercased, a trailing dot removed), in order: an `@` with a non-space
/// character before it and a domain of letters, digits, `-` and `.` (with
/// at least one dot) after.
fn for_each_address_domain(text: &[u8], mut found: impl FnMut(String)) {
    for (at, _) in text.iter().enumerate().filter(|&(_, &b)| b == b'@') {
        let before_ok = at > 0 && !text[at - 1].is_ascii_whitespace() && text[at - 1] != b'<';
        if !before_ok {
            continue;
        }
        let rest = &text[at + 1..];
        let len = rest
            .iter()
            .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')))
            .unwrap_or(rest.len());
        // Only ASCII bytes were taken, so this is valid UTF-8.
        let domain = String::from_utf8_lossy(&rest[..len])
            .trim_matches('.')
            .to_ascii_lowercase();
        if domain.contains('.') {
            found(domain);
        }
    }
}

/// Decode the RFC 2047 encoded-words in `value` (`=?charset?B|Q?text?=`)
/// to their raw bytes, whatever the charset (only ASCII is looked at
/// afterwards, and every common charset is an ASCII superset). Anything
/// that isn't a well-formed encoded-word is kept as it is.
///
/// Linear in `value`, which is attacker-chosen and can be megabytes (a
/// folded `From:`): a candidate that turns out not to be an encoded-word
/// never makes the scan go back over the rest of the value. The end of
/// each candidate's text (the next `?=`) comes from [`NextCloser`], which
/// only moves forward; a `B` text is checked for base64 characters
/// before it is decoded (that check stops at the next candidate's `?`);
/// a `Q` text stops decoding at the next candidate's `=?`, an invalid
/// escape.
fn decode_encoded_words(value: &[u8]) -> Vec<u8> {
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
mod tests;
