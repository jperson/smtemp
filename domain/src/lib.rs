//! Domain names: the one definition of what the mail checks accept as a
//! domain and how they compare two of them.
//!
//! Two questions, two functions:
//!
//! - [`check_name`]: can this name be sent as a DNS query? Only the wire
//!   limits (RFC 1035 §2.3.4): no empty label, labels of at most
//!   [`MAX_LABEL_OCTETS`], at most [`MAX_NAME_OCTETS`] in all. Any octet
//!   is allowed in a label, since DKIM selectors and SPF macro expansions
//!   can carry them.
//! - [`normalize_domain`]: is this a hostname, and what is its canonical
//!   form for comparison? The wire limits, plus hostname characters only,
//!   lowercased, with one trailing dot (the fully-qualified spelling)
//!   removed. DMARC alignment and policy discovery, the Public Suffix List,
//!   the `From:` address parser, sender grants and HELO all use it, so
//!   no two checks can disagree about whether two names are the same
//!   (AUDIT_20261126 R4 was such a disagreement).

/// The longest label: 63 octets (RFC 1035 §2.3.4). The two top bits of
/// the length octet are reserved for compression pointers (`0xC0`) and
/// extended label types (`0x40`).
pub const MAX_LABEL_OCTETS: usize = 63;

/// The longest name in text form, without a trailing dot: 253 octets,
/// which is 255 on the wire (a length octet per label plus the root
/// terminator; RFC 1035 §2.3.4).
pub const MAX_NAME_OCTETS: usize = 253;

/// A name that can't be sent as a DNS query: an empty label (`a..b`,
/// `.a`), a label over [`MAX_LABEL_OCTETS`], or a name over
/// [`MAX_NAME_OCTETS`]. RFC 7208 §4.3 treats such a name like one that
/// does not exist, which is how SPF handles this error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidName {
    /// The offending name.
    pub name: String,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl std::fmt::Display for InvalidName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded: the name may be attacker-supplied and arbitrarily long.
        let shown: String = self.name.chars().take(80).collect();
        let more = if self.name.chars().count() > 80 {
            "..."
        } else {
            ""
        };
        write!(f, "invalid DNS name {shown:?}{more}: {}", self.reason)
    }
}

impl std::error::Error for InvalidName {}

/// Check that `name` (text form, no trailing dot) has a valid wire
/// encoding. The empty string is the root name and is valid.
///
/// # Errors
///
/// [`InvalidName`] describing the first problem found.
pub fn check_name(name: &str) -> Result<(), InvalidName> {
    let invalid = |reason| InvalidName {
        name: name.to_string(),
        reason,
    };
    if name.is_empty() {
        return Ok(());
    }
    if name.len() > MAX_NAME_OCTETS {
        return Err(invalid("name longer than 253 octets"));
    }
    for label in name.split('.') {
        if label.is_empty() {
            return Err(invalid("empty label"));
        }
        if label.len() > MAX_LABEL_OCTETS {
            return Err(invalid("label longer than 63 octets"));
        }
    }
    Ok(())
}

/// Whether `b` may appear in a hostname label here: an ASCII letter,
/// digit, `-` or `_`. The underscore is not hostname syntax (RFC 952), but
/// real names carry it (`_dmarc`, misconfigured senders), and it has no
/// other meaning. Internationalized names arrive in their `xn--` form.
fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Returns `domain` in the canonical form every comparison uses, or
/// `None` when it isn't a hostname.
///
/// Surrounding whitespace (space, tab, CR, LF: never another control
/// character or Unicode space) is trimmed and **one** trailing dot removed
/// (`example.org.` is the fully-qualified spelling of `example.org`).
/// What is left must be non-empty, pass [`check_name`] (so a second
/// trailing dot, being an empty label, is refused), and contain only
/// letters, digits, `-`, `_` and the dots between labels. The result is
/// ASCII-lowercased (DNS names compare case-insensitively).
///
/// A name refused here has no organizational domain and can only be
/// compared with itself; callers decide what that means for them (the
/// `From:` parser refuses the address, DMARC alignment falls back to an
/// exact match, a sender grant never matches).
///
/// ```
/// assert_eq!(domain::normalize_domain(" Mail.Example.ORG. ").as_deref(), Some("mail.example.org"));
/// assert_eq!(domain::normalize_domain("example.org.."), None);
/// assert_eq!(domain::normalize_domain("exa mple.org"), None);
/// ```
pub fn normalize_domain(domain: &str) -> Option<String> {
    let name = domain.trim_matches([' ', '\t', '\r', '\n']);
    let name = name.strip_suffix('.').unwrap_or(name);
    let hostname = !name.is_empty()
        && check_name(name).is_ok()
        && name.bytes().all(|b| b == b'.' || is_label_byte(b));
    hostname.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name of `total` octets made of `a.` repeats, without a trailing
    /// dot.
    fn long(total: usize) -> String {
        let mut s = String::new();
        while s.len() + 2 <= total {
            s.push_str("a.");
        }
        s.push('a');
        s.truncate(total);
        s.trim_end_matches('.').to_string()
    }

    /// Names are checked against the RFC 1035 limits before they can be
    /// encoded or sent; the error message stays bounded.
    #[test]
    fn wire_limits() {
        let label = |n: usize| "a".repeat(n);
        assert!(check_name(&format!("{}.example.com", label(63))).is_ok());
        assert!(check_name(&format!("{}.example.com", label(64))).is_err());
        assert_eq!(long(253).len(), 253);
        assert!(check_name(&long(253)).is_ok());
        assert!(check_name(&format!("{}a.b", long(252))).is_err());
        for bad in ["a..b", ".a", "a.", ".."] {
            assert!(check_name(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(check_name("").is_ok(), "the root name");
        assert!(check_name("_dmarc.ex ample!.org").is_ok(), "any octet");
        let err = check_name(&label(10_000)).unwrap_err().to_string();
        assert!(err.len() < 200, "{err}");
    }

    /// The canonical form: trimmed, one trailing dot removed, lowercased;
    /// anything that isn't a hostname is refused.
    #[test]
    fn hostnames_normalize() {
        let n = |d: &str| normalize_domain(d);
        assert_eq!(n("Example.ORG").as_deref(), Some("example.org"));
        assert_eq!(n(" example.org. ").as_deref(), Some("example.org"));
        assert_eq!(n("\texample.org\r\n").as_deref(), Some("example.org"));
        assert_eq!(
            n("_dmarc.a-b.example").as_deref(),
            Some("_dmarc.a-b.example")
        );
        assert_eq!(n("localhost").as_deref(), Some("localhost"));
        assert_eq!(n("xn--55qx5d.cn").as_deref(), Some("xn--55qx5d.cn"));
        for bad in [
            "",
            ".",
            "..",
            "example.org..",
            "a..b",
            ".example.org",
            "exa mple.org",
            "example.org\u{c}",
            "\u{3000}example.org",
            "bücher.example",
            "a/b.example",
            "[127.0.0.1]",
        ] {
            assert_eq!(n(bad), None, "{bad:?}");
        }
    }

    /// The length limits apply to the name without its trailing dot.
    #[test]
    fn hostname_lengths() {
        assert_eq!(normalize_domain(&long(253)).map(|d| d.len()), Some(253));
        assert!(normalize_domain(&format!("{}.", long(253))).is_some());
        assert_eq!(normalize_domain(&format!("a{}", long(253))), None);
        let label = "a".repeat(MAX_LABEL_OCTETS);
        assert!(normalize_domain(&format!("{label}.example")).is_some());
        assert_eq!(normalize_domain(&format!("a{label}.example")), None);
    }
}
