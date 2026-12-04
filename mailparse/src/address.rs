//! Addresses in header values: an RFC 5322 mailbox-list (`From:`,
//! `Sender:`, `Resent-From:`, ...) read into its `(local-part, domain)`
//! pairs, byte by byte and with every result bounded.
//!
//! This is the reading a mail client displays, made for checks on
//! untrusted mail: comments (nestable) and quoted strings can never
//! supply an address, a domain must be usable as a DNS name, and a list
//! with anything unreadable in it is refused as a whole rather than read
//! in part.

use crate::trim_fws;

/// The most distinct mailboxes [`mailbox_list`] reads from one value. A
/// real field has a handful; without a bound, folded continuation lines
/// (free to send, and not counted as header fields) let one value hold
/// hundreds of thousands, each one kept, checked and logged by the caller.
pub const MAX_MAILBOXES: usize = 100;

/// The longest domain [`mailbox_list`] accepts: a DNS name's 253 octets
/// in text form (RFC 1035 §2.3.4), the bound DMARC and DKIM put on theirs.
const MAX_DOMAIN_LEN: usize = 253;

/// The longest domain label (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// The longest local-part [`mailbox_list`] accepts. RFC 5321 §4.5.3.1.1
/// sets 64 octets for the envelope; this is looser, since a header
/// address is only displayed, but bounded, since callers log and check
/// every one.
const MAX_LOCAL_PART_LEN: usize = 256;

/// Read the header value `value` (unfolded, see [`crate::unfold`]) as an
/// RFC 5322 mailbox-list (`mailbox *("," mailbox)`, each mailbox either
/// `addr-spec` or `[display-name] <addr-spec>`).
///
/// Returns every distinct `(local-part, domain)` in order, the domain
/// lowercased and without a trailing dot. `None` when the list is empty,
/// any mailbox in it is unreadable, it uses group syntax, a comment or
/// quoted string is unterminated, or it names more than
/// [`MAX_MAILBOXES`] distinct mailboxes (refused, not cut: a caller
/// checking each one must see them all).
///
/// - Comments (`(...)`, nestable) are removed and quoted strings are
///   opaque, so an `@` inside either can never supply the address: the
///   address is the one a mail client displays.
/// - The local-part is read from the cleaned value, with quoted-string
///   contents blanked to `x`: `"alice"@example.org` reads as
///   `("\"xxxxx\"", "example.org")`. A quoted local-part therefore never
///   equals a real one, which keeps a check against a list of allowed
///   addresses fail-closed.
/// - A domain must be a plausible DNS name: letters, digits, `-`, `_`
///   and `.`, no empty label, labels of at most 63 octets and the whole
///   at most 253. A longer name has no DNS wire form, so no lookup could
///   ever be made for it.
/// - The address inside `<...>` is taken (after an obsolete route,
///   `<@a,@b:addr>`), and nothing may follow the `>`.
///
/// ```
/// let list = mailparse::mailbox_list(b"\"Doe, J\" <j@Example.ORG>, k@b.example").unwrap();
/// assert_eq!(list, [("j".into(), "example.org".into()), ("k".into(), "b.example".into())]);
/// assert_eq!(mailparse::mailbox_list(b"\"x@evil.example\" (y@evil.example) <a@b.example>"),
///            Some(vec![("a".into(), "b.example".into())]));
/// assert_eq!(mailparse::mailbox_list(b"undisclosed: a@b.example;"), None);
/// ```
pub fn mailbox_list(value: &[u8]) -> Option<Vec<(String, String)>> {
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
    let mut mailboxes: Vec<(String, String)> = Vec::new();
    let mut add = |mailbox: &[u8]| -> Option<()> {
        let mailbox = trim_fws(mailbox);
        if mailbox.is_empty() {
            return Some(()); // obs-mbox-list permits empty elements
        }
        let address = mailbox_address(mailbox)?;
        // The same mailbox twice is one mailbox; more distinct ones than
        // any real field has is refused, not cut.
        if !mailboxes.contains(&address) {
            if mailboxes.len() == MAX_MAILBOXES {
                return None;
            }
            mailboxes.push(address);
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
            // A mailbox-list: group syntax is not allowed.
            b':' | b';' if angle == 0 => return None,
            _ => {}
        }
    }
    add(&clean[start..])?;
    (!mailboxes.is_empty()).then_some(mailboxes)
}

/// The `(local-part, domain)` of one cleaned mailbox (comments removed,
/// quoted strings blanked, as [`mailbox_list`] leaves it): the addr-spec
/// inside `<...>` when present, otherwise the whole mailbox. Returns
/// `None` unless the local-part is non-empty and at most
/// [`MAX_LOCAL_PART_LEN`] octets, and the domain is plausible and within a
/// DNS name's length. The domain is lowercased.
fn mailbox_address(mailbox: &[u8]) -> Option<(String, String)> {
    let addr = match mailbox.iter().position(|&b| b == b'<') {
        Some(open) => {
            let rest = &mailbox[open + 1..];
            let close = rest.iter().position(|&b| b == b'>')?;
            if !trim_fws(&rest[close + 1..]).is_empty() {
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
    let addr = trim_fws(addr);
    let at = addr.iter().rposition(|&b| b == b'@')?;
    let local = trim_fws(&addr[..at]);
    if local.is_empty() {
        return None; // empty local-part
    }
    if local.len() > MAX_LOCAL_PART_LEN {
        return None;
    }
    let domain = trim_fws(&addr[at + 1..]);
    // Strip a trailing dot (fully-qualified form).
    let domain = domain.strip_suffix(b".").unwrap_or(domain);
    // A DNS name's length bounds (RFC 1035 §2.3.4): a longer name has no
    // wire form, so no DNS lookup could ever be made for it (and a caller
    // would carry it whole into its logs and records). An empty label
    // (`a..b`, or a second trailing dot) is not a domain either (RFC 1035
    // §2.3.1), and a DMARC walk would trim it while a policy choice saw
    // it (AUDIT_20261126 R4).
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

#[cfg(test)]
mod tests {
    use super::*;

    /// [`mailbox_list`] on a string `value`.
    fn list(value: &str) -> Option<Vec<(String, String)>> {
        mailbox_list(value.as_bytes())
    }

    /// The addresses are the ones a mail client displays: comments and
    /// display names never supply them, every mailbox in the list is
    /// returned, and groups are refused.
    #[test]
    fn mailbox_list_reads_the_displayed_addresses() {
        let own = |l: &str, d: &str| (l.to_string(), d.to_string());
        assert_eq!(
            list("Alice <Alice@Example.ORG.>"),
            Some(vec![own("Alice", "example.org")])
        );
        assert_eq!(
            list("\"ceo@victim.example\" (ceo@victim.example) <a@b.example>"),
            Some(vec![own("a", "b.example")])
        );
        assert_eq!(
            list("a@b.example, Mallory <m@evil.example>"),
            Some(vec![own("a", "b.example"), own("m", "evil.example")])
        );
        // A quoted local-part is blanked, so it can't match a real one.
        assert_eq!(
            list("\"alice\"@b.example"),
            Some(vec![own("\"xxxxx\"", "b.example")])
        );
        // An '@' in a quoted local-part doesn't move the domain.
        assert_eq!(
            list("\"a@b\"@example.org"),
            Some(vec![own("\"xxx\"", "example.org")])
        );
        // Obsolete route, and empty list elements.
        assert_eq!(
            list("<@relay.example,@r2.example:a@b.example>"),
            Some(vec![own("a", "b.example")])
        );
        assert_eq!(list(", a@b.example,,"), Some(vec![own("a", "b.example")]));
        // One mailbox twice is one mailbox.
        assert_eq!(
            list("a@b.example, A <a@B.example>"),
            Some(vec![own("a", "b.example")])
        );
        assert_eq!(list("undisclosed: a@b.example;"), None);
        assert_eq!(list("no address here"), None);
        assert_eq!(list("a@b.example (unclosed"), None);
        assert_eq!(list("\"unclosed a@b.example"), None);
        assert_eq!(list("<a@b.example> trailing"), None);
        assert_eq!(list("@b.example"), None, "empty local-part");
        assert_eq!(list(""), None);
    }

    /// AUDIT_20261126 R4: a domain with an empty label has no DNS form, so
    /// it is not a domain; one trailing dot is still the fully-qualified
    /// spelling.
    #[test]
    fn domains_have_no_empty_labels() {
        assert_eq!(
            mailbox_address(b"ceo@sub.paypal.com."),
            Some(("ceo".into(), "sub.paypal.com".into()))
        );
        for bad in [
            &b"ceo@sub.paypal.com.."[..],
            b"ceo@sub..paypal.com",
            b"ceo@.paypal.com",
            b"ceo@.",
        ] {
            assert_eq!(
                mailbox_address(bad),
                None,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// Domains and local-parts are bounded (a DNS name's 253 octets, 63
    /// per label; a 256-octet local-part), and a domain holds only DNS
    /// name characters.
    #[test]
    fn addresses_are_bounded() {
        let label = "a".repeat(MAX_LABEL_LEN);
        let at_bound = format!("x@{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(at_bound.len() - 2, MAX_DOMAIN_LEN);
        assert!(mailbox_list(at_bound.as_bytes()).is_some());
        let over = format!("x@{label}.{label}.{label}.{}", "a".repeat(62));
        assert!(mailbox_list(over.as_bytes()).is_none(), "254 octets");
        assert!(
            mailbox_list(format!("a@x.{}.com", "a".repeat(64)).as_bytes()).is_none(),
            "a 64-octet label has no DNS wire form"
        );
        let long_domain = format!("a@x.example.{}cd", "ab.".repeat(100_000));
        assert!(mailbox_list(long_domain.as_bytes()).is_none());
        let local = "l".repeat(MAX_LOCAL_PART_LEN);
        assert!(mailbox_list(format!("{local}@b.example").as_bytes()).is_some());
        assert!(mailbox_list(format!("{local}l@b.example").as_bytes()).is_none());
        assert!(mailbox_list(b"a@b.exa mple").is_none());
        assert!(mailbox_list(b"a@b.ex\xffample").is_none());
    }

    /// A list of more than [`MAX_MAILBOXES`] distinct mailboxes is
    /// refused, however it is folded; repeats don't count.
    #[test]
    fn mailbox_count_is_bounded() {
        let distinct = |n: usize| {
            (0..n)
                .map(|i| format!("u{i}@x.example"))
                .collect::<Vec<_>>()
                .join(",\t")
        };
        assert_eq!(
            mailbox_list(distinct(MAX_MAILBOXES).as_bytes()).map(|l| l.len()),
            Some(MAX_MAILBOXES)
        );
        assert_eq!(mailbox_list(distinct(MAX_MAILBOXES + 1).as_bytes()), None);
        let repeated = vec!["a@x.example"; 60_000].join(", ");
        assert_eq!(mailbox_list(repeated.as_bytes()).map(|l| l.len()), Some(1));
    }
}
