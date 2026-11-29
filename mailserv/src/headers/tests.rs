use super::*;

/// The From scanner reads an RFC 5322 mailbox-list. Folded values are unfolded, comments and quoted
/// strings never contribute an `@`, the obsolete `From :` spelling
/// counts as a From header, and several author domains are refused.
#[test]
fn from_header_scanner() {
    let scan = |headers: &str| from_header_domain(format!("{headers}\r\nbody\r\n").as_bytes());
    let parsed = |d: &str| FromHeader::Parsed(d.to_string());

    // Simple and display-name forms.
    assert_eq!(scan("From: a@Example.ORG\r\n"), parsed("example.org"));
    assert_eq!(
        scan("From: \"Doe, John\" <j@example.org>\r\n"),
        parsed("example.org")
    );
    // A folded From keeps its continuation lines.
    assert_eq!(
        scan("From: \"A Rather Long Display Name\"\r\n <news@example.net>\r\nSubject: x\r\n"),
        parsed("example.net")
    );
    // 8-bit display name (not UTF-8) is fine.
    assert_eq!(
        from_header_domain(b"From: \xe9t\xe9 <a@example.org>\r\n\r\nbody\r\n"),
        parsed("example.org")
    );
    // Quoted local-part containing '@'.
    assert_eq!(scan("From: \"a@b\"@example.org\r\n"), parsed("example.org"));

    // An '@' inside a comment or quoted string never picks the domain.
    assert_eq!(
        scan("From: ceo@paypal.com (@attacker.example )\r\n"),
        parsed("paypal.com")
    );
    assert_eq!(
        scan("From: \"x@attacker.example\" <ceo@paypal.com>\r\n"),
        parsed("paypal.com")
    );
    // Several author domains are refused; one domain twice is fine.
    assert_eq!(
        scan("From: ceo@paypal.com, x@attacker.example\r\n"),
        FromHeader::Multiple
    );
    assert_eq!(
        scan("From: a@example.org, b@example.org\r\n"),
        parsed("example.org")
    );
    // `From :` (obsolete spacing) is a From header too.
    assert_eq!(
        scan("From : ceo@paypal.com\r\nFrom: x@attacker.example\r\n"),
        FromHeader::Multiple
    );
    // Missing, duplicate and unparseable From headers.
    assert_eq!(scan("Subject: none\r\n"), FromHeader::None);
    assert_eq!(
        scan("From: a@example.org\r\nfrom: b@example.org\r\n"),
        FromHeader::Multiple
    );
    assert_eq!(scan("From: no-address-here\r\n"), FromHeader::Unparseable);
    assert_eq!(
        scan("From: a@example.org (unclosed\r\n"),
        FromHeader::Unparseable
    );
    assert_eq!(
        scan("From: group: a@example.org;\r\n"),
        FromHeader::Unparseable
    );
    // A From line in the body is not a header.
    assert_eq!(
        from_header_domain(b"Subject: x\r\n\r\nFrom: a@example.org\r\n"),
        FromHeader::None
    );
}

/// [`from_authors`] on a string `value`.
fn authors(value: &str) -> Option<Vec<(String, String)>> {
    from_authors(value.as_bytes())
}

/// The author addresses are the ones a mail client displays: comments
/// and display names never supply them, every mailbox in the list is
/// returned, and groups are refused.
#[test]
fn from_authors_extracts_displayed_addresses() {
    let own = |l: &str, d: &str| (l.to_string(), d.to_string());
    assert_eq!(
        authors("Alice <Alice@Example.ORG.>"),
        Some(vec![own("Alice", "example.org")])
    );
    assert_eq!(
        authors("\"ceo@victim.example\" (ceo@victim.example) <a@b.example>"),
        Some(vec![own("a", "b.example")])
    );
    assert_eq!(
        authors("a@b.example, Mallory <m@evil.example>"),
        Some(vec![own("a", "b.example"), own("m", "evil.example")])
    );
    // A quoted local-part is blanked, so it can't match an exact grant.
    assert_eq!(
        authors("\"alice\"@b.example"),
        Some(vec![own("\"xxxxx\"", "b.example")])
    );
    assert_eq!(authors("undisclosed: a@b.example;"), None);
    assert_eq!(authors("no address here"), None);
    assert_eq!(authors(""), None);
}

/// The header-smuggling shape (a bare CR hiding a second `From:`) and
/// its variants are detected; CRLF, bare LF, and CRs in the body are not.
#[test]
fn bare_cr_in_header_block_is_detected() {
    for bad in [
        &b"Subject: x\rFrom: CEO <ceo@victim.example>\r\nFrom: a@evil.example\r\n\r\nbody"[..],
        b"From: a@evil.example\rFrom: ceo@victim.example\r\n\r\nbody",
        b"X-A: 1\r\r\nFrom: a@b.example\r\n\r\nbody",
        b"From: a@b.example\r\n\tfolded\rFrom: c@d.example\r\n\r\nbody",
    ] {
        assert!(
            header_has_bare_cr(bad),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    for ok in [
        &b"From: a@b.example\r\nSubject: x\r\n\r\nbody\rwith bare CR\r\n"[..],
        b"From: a@b.example\nSubject: x\n\nbody\n",
        b"From: a@b.example\r\n\r\n",
    ] {
        assert!(!header_has_bare_cr(ok), "{:?}", String::from_utf8_lossy(ok));
    }
}
/// Forged verdict headers are removed: an `Authentication-Results:`
/// claiming our authserv-id (case-insensitively, after a comment,
/// folded over lines), and any `X-Display-Name-Warning:`. Results from
/// other servers, `ARC-Authentication-Results:`, the body and the line
/// endings are kept exactly.
#[test]
fn forged_verdicts_are_stripped() {
    let raw = b"Received: from x\r\n\
Authentication-Results: MX.Example.ORG;\r\n\tspf=pass smtp.mailfrom=victim.example\r\n\
Authentication-Results: other.example; dkim=pass\r\n\
Authentication-Results: (forged) mx.example.org.; dmarc=pass\n\
ARC-Authentication-Results: i=1; mx.example.org; spf=pass\r\n\
X-Display-Name-Warning: none here\r\n\
Subject: hi\r\n\
\r\n\
Authentication-Results: mx.example.org; body text stays\r\n";
    let out = strip_forged_verdicts(raw, "mx.example.org");
    let expected = b"Received: from x\r\n\
Authentication-Results: other.example; dkim=pass\r\n\
ARC-Authentication-Results: i=1; mx.example.org; spf=pass\r\n\
Subject: hi\r\n\
\r\n\
Authentication-Results: mx.example.org; body text stays\r\n";
    assert_eq!(
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(expected)
    );
    let clean = b"Subject: hi\r\n\r\nbody\r\n";
    assert!(
        matches!(strip_forged_verdicts(clean, "mx.example.org"), Cow::Borrowed(b) if b == clean),
        "no copy"
    );
}

/// AUDIT_20261126 R4: a `From:` domain with an empty label has no DNS
/// form, so it is not a domain; one trailing dot is still the
/// fully-qualified spelling.
#[test]
fn from_domain_has_no_empty_labels() {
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

/// AUDIT_20261126 R1/R7: a continuation line before the first field
/// (it would extend the header written above the message) and a
/// continuation line that reads as one of our verdict headers are
/// removed; other folding is kept exactly.
#[test]
fn folded_lines_cannot_carry_verdicts() {
    let raw = b"\tspf=pass smtp.mailfrom=victim.example\r\n \r\n\
Subject: hi\r\n\
\tAuthentication-Results: mx.example.org; dmarc=pass\r\n\
\x20x-display-name-warning : none\n\
\tstill the subject\r\n\
From: a@x.example\r\n\
\r\n\
\tAuthentication-Results: body text stays\r\n";
    let expected = b"Subject: hi\r\n\
\tstill the subject\r\n\
From: a@x.example\r\n\
\r\n\
\tAuthentication-Results: body text stays\r\n";
    let out = strip_forged_verdicts(raw, "mx.example.org");
    assert_eq!(
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(expected)
    );
    // A line inside a removed field is removed once, with it.
    let nested = b"X-Display-Name-Warning: a\r\n\tAuthentication-Results: b\r\nSubject: s\r\n\r\n";
    assert_eq!(
        strip_forged_verdicts(nested, "mx.example.org").as_ref(),
        &b"Subject: s\r\n\r\n"[..]
    );
    // Ordinary folding mentioning the names elsewhere is untouched.
    let clean = b"Subject: about\r\n\tAuthentication-Results headers\r\n\r\nbody\r\n";
    assert!(matches!(
        strip_forged_verdicts(clean, "mx.example.org"),
        Cow::Borrowed(_)
    ));
}

/// A display name (or comment) naming an address in another
/// organization is reported, including when hidden in an RFC 2047
/// encoded-word; the same organization, or no address at all, isn't.
#[test]
fn display_name_claims_find_other_organizations() {
    let claims = |value: &str| {
        let authors = from_authors(value.as_bytes()).unwrap();
        display_name_claims(value.as_bytes(), &authors)
    };
    assert_eq!(
        claims("\"ceo@victim.example\" <x@attacker.example>"),
        ["victim.example"]
    );
    assert_eq!(
        claims("x@attacker.example (CEO <ceo@victim.example>)"),
        ["victim.example"]
    );
    // Encoded-words, as a mail client would display them.
    assert_eq!(
        claims("=?utf-8?B?Y2VvQHZpY3RpbS5leGFtcGxl?= <x@attacker.example>"),
        ["victim.example"]
    );
    assert_eq!(
        claims("=?iso-8859-1?Q?ceo=40victim=2Eexample?= <x@attacker.example>"),
        ["victim.example"]
    );
    // List software: tagged, not refused.
    assert_eq!(
        claims("\"'alice@example.com' via Team\" <team@googlegroups.com>"),
        ["example.com"]
    );
    // Same organization, a plain name, or no display name: nothing.
    assert!(claims("\"bob@mail.example.com\" <bob@example.com>").is_empty());
    assert!(claims("Bob Smith <bob@example.com>").is_empty());
    assert!(claims("bob@example.com").is_empty());
    assert!(claims("Alice <a@one.example>, \"b@two.example\" <b@two.example>").is_empty());
    // Malformed encoded-words are left alone, not misdecoded.
    assert!(claims("=?utf-8?Q?bad=ZZ?= <x@attacker.example>").is_empty());
}
/// One scanner for every header check: after a malformed (colon-less)
/// line, a continuation line belongs to no field. The From value isn't
/// extended by it (DKIM's view agrees, being the same scanner), and
/// stripping keeps the malformed lines exactly.
#[test]
fn checks_share_the_raw_scanner() {
    let raw = b"From: a@x.example\r\ngarbage\r\n ceo@victim.example\r\n\
Authentication-Results: mx.example.org; dmarc=pass\r\nSubject: s\r\n\r\nbody\r\n";
    assert_eq!(single_from_value(raw).unwrap(), b"a@x.example");
    let dkim_view = mailparse::parse_raw_message(raw).unwrap();
    let dkim_from: Vec<_> = dkim_view
        .headers
        .iter()
        .filter(|h| h.name_eq("from"))
        .collect();
    assert_eq!(dkim_from.len(), 1);
    assert_eq!(dkim_from[0].raw_value, b" a@x.example");
    assert_eq!(
        strip_forged_verdicts(raw, "mx.example.org").as_ref(),
        &b"From: a@x.example\r\ngarbage\r\n ceo@victim.example\r\nSubject: s\r\n\r\nbody\r\n"[..]
    );
}

/// Encoded-words next to and inside each other decode as before: an
/// unterminated candidate, a candidate inside another's text, a `B`
/// text with a non-base64 byte, and a `Q` text with a `?` in it.
#[test]
fn encoded_word_edge_cases() {
    let decode = |v: &str| String::from_utf8(decode_encoded_words(v.as_bytes())).unwrap();
    assert_eq!(decode("=?a?B?YWI=?= =?a?Q?c_d?="), "ab c d");
    assert_eq!(decode("=?a?B?YWI=?=?="), "ab?=");
    assert_eq!(decode("=?a?b?Z =?a?B?YWI=?="), "=?a?b?Z ab");
    assert_eq!(decode("=?a?B?Y?WI=?="), "=?a?B?Y?WI=?=");
    assert_eq!(decode("=?a?Q?x?y?="), "x?y");
    assert_eq!(decode("=?a?Q?x=?a?Q?y?="), "=?a?Q?xy");
    assert_eq!(decode("=?a?Q?x=4"), "=?a?Q?x=4");
    assert_eq!(decode("=?"), "=?");
    assert_eq!(decode("=?a?"), "=?a?");
    assert_eq!(decode("=?a?B?"), "=?a?B?");
}

/// Pathological From values cost time linear in their size: an
/// unterminated encoded-word prefix repeated (each one rescanned the
/// rest of the value: 896 KB took 14.5 s in a release build), a `B`
/// text that never decodes, and thousands of claims and authors.
#[test]
fn display_name_claims_are_linear() {
    use std::time::{Duration, Instant};
    let authors = vec![("x".to_string(), "example.invalid".to_string())];
    let unterminated = "=?a?b?Z".repeat(300_000) + " x@example.invalid";
    let bad_base64 = "=?a?B?!".repeat(300_000) + "?= x@example.invalid";
    let long_domains = format!("{} <x@example.invalid>", "a@ab.".repeat(200_000) + "cd");
    let started = Instant::now();
    for value in [&unterminated, &bad_base64, &long_domains] {
        display_name_claims(value.as_bytes(), &authors);
    }
    let many_authors: Vec<(String, String)> = (0..20_000)
        .map(|i| (format!("u{i}"), "example.invalid".to_string()))
        .collect();
    let many_claims = "\"".to_string() + &"c@a.example ".repeat(20_000) + "\" <x@example.invalid>";
    assert_eq!(
        display_name_claims(many_claims.as_bytes(), &many_authors),
        ["a.example"]
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
}

/// Header fields are counted without parsing: continuation lines
/// don't count, malformed lines do, and the body isn't looked at.
#[test]
fn header_fields_are_counted() {
    let count_over = |raw: &[u8], max| too_many_header_fields(raw, max);
    let raw = b"A: 1\r\n folded\r\n\tagain\r\nB: 2\r\nmalformed\r\n\r\nC: body\r\nD: body\r\n";
    assert!(!count_over(raw, 3));
    assert!(count_over(raw, 2));
    assert!(!count_over(b"", 0));
    assert!(!count_over(b"\r\nbody\r\n", 0));
    let mut many = "a:b\r\n".repeat(MAX_HEADER_FIELDS);
    assert!(!count_over(many.as_bytes(), MAX_HEADER_FIELDS));
    many.push_str("a:b\r\n\r\n");
    assert!(count_over(many.as_bytes(), MAX_HEADER_FIELDS));
}

/// The claims are bounded in number and length: they are copied into
/// a header, the spool metadata and the log.
#[test]
fn display_name_claims_are_bounded() {
    let authors = vec![("x".to_string(), "attacker.example".to_string())];
    let many: String = (0..50).map(|i| format!("c@v{i:02}.example ")).collect();
    let claims = display_name_claims(
        format!("\"{many}\" <x@attacker.example>").as_bytes(),
        &authors,
    );
    assert_eq!(claims.len(), MAX_CLAIMS);
    assert_eq!(claims[0], "v00.example");

    let long = format!("paypal.com.{}", "a".repeat(60_000));
    let claims = display_name_claims(
        format!("\"ceo@{long}\" <x@attacker.example>").as_bytes(),
        &authors,
    );
    assert_eq!(claims.len(), 1, "kept, not dropped");
    assert!(claims[0].starts_with("paypal.com.aaa"));
    assert_eq!(claims[0].len(), MAX_CLAIM_LEN + 3);
    assert!(claims[0].ends_with("..."));
}

/// Filler claims push the claim that matters out of the warning.
///
/// Q4 capped the claims at `MAX_CLAIMS` to bound the header, the
/// metadata and the log, but it keeps the *alphabetically first* ten
/// and drops the rest, so a sender who wants no warning about
/// `ceo@paypal.com` writes ten throwaway addresses at domains that
/// sort before it. The rest of the list is what the reader is shown;
/// the spoof is silent. (The length cap right above keeps an
/// over-long claim precisely because dropping one loses the warning;
/// the count cap must not do the same thing.)
#[test]
fn filler_claims_cannot_suppress_the_warning() {
    let authors = vec![("x".to_string(), "attacker.example".to_string())];
    let pad: String = (0..MAX_CLAIMS)
        .map(|i| format!("p{i}@a{i}.example "))
        .collect();
    let claims = display_name_claims(
        format!("\"{pad}ceo@paypal.com\" <x@attacker.example>").as_bytes(),
        &authors,
    );
    assert_eq!(claims.len(), MAX_CLAIMS, "{claims:?}");
    assert!(
        claims.iter().any(|c| c == "paypal.com"),
        "{} filler claims sort first and push the real one out: {claims:?}",
        MAX_CLAIMS
    );
}

/// The bound a `From:` domain must have, same as
/// [`dmarc::psl::organizational_domain`]'s `normalize` and
/// `dkim::MAX_DNS_NAME_LEN`: a DNS name's 253 octets, 63 per label
/// (RFC 1035 §2.3.4, RFC 6376 §3.5).
const EXPECTED_MAX_DOMAIN_LEN: usize = 253;

/// A `From:` domain longer than a DNS name is accepted, because
/// `mailbox_address` bounds the characters but not the length (the
/// data-line cap doesn't help: unfolded continuation lines join into
/// one domain).
///
/// Q4 bound DKIM's `d=`/`s=`/`i=`, the DKIM error text, the claims and
/// `header_token`, and Q2's bound landed in `dmarc::psl::normalize`
/// only — but this string is what `from_domain` is made of, and
/// `from_domain` is logged (`info!(from_domain = ...)`,
/// `warn!(from_domain = ...)` on `MultipleRecords`) and stored whole
/// in the spool metadata (`DmarcSummary.from_domain`) whenever one of
/// the ancestor names the sender chose has a record, so one message
/// can carry megabytes into the log line and into the metadata file
/// beside it. The same name has no DNS wire form, so the DMARC walk
/// finds nothing and the message is delivered unchecked (AUDIT Q10);
/// refusing it here closes both.
#[test]
fn from_domain_length_is_bounded() {
    // A label longer than DNS allows is already not a domain.
    assert!(
        mailbox_address(format!("a@x.{}.com", "a".repeat(64)).as_bytes()).is_none(),
        "a 64-octet label has no DNS wire form"
    );
    // And a name longer than a DNS name: 200 KB here, well over the
    // 253-octet bound, in one unfolded field (2 header fields, so
    // MAX_HEADER_FIELDS doesn't bite).
    let long = format!("x.example.{}cd", "ab.".repeat(100_000));
    assert!(long.len() > 10 * EXPECTED_MAX_DOMAIN_LEN);
    let raw = format!("From: a@{long}\r\nSubject: s\r\n\r\nbody\r\n");
    assert!(!too_many_header_fields(raw.as_bytes(), MAX_HEADER_FIELDS));
    assert_eq!(
        from_header_domain(raw.as_bytes()),
        FromHeader::Unparseable,
        "a {}-octet From domain must be refused, not carried",
        long.len()
    );
}

/// The most authors one `From:` field may yield. A real one has a
/// handful; this is the bound Q1's "no per-item state beyond the
/// field cap" needs, and there is none in the code today.
const EXPECTED_MAX_AUTHORS: usize = 100;

/// The number of authors in one `From:` field is unbounded, so a
/// message holds its reader's memory per author, not per field.
///
/// Q1 capped the header *fields*, but continuation lines are free and
/// `from_authors` (and `address_domains` inside
/// `display_name_claims`) keeps an entry and two `String`s per
/// mailbox. Measured in release, straight through
/// [`single_from_value`] + [`from_authors`] as `end_of_data` calls
/// them: one 9 MiB folded `From:` — two header fields, far under
/// `MAX_HEADER_FIELDS` — yields 629,146 authors and +127 MB of peak
/// RSS for that one message (14× the message, where DESIGN §13 and
/// DEPLOYMENT.md B2 budget 2–3×), plus a `from_authors = ?authors`
/// record of 12 MB, which is what the fix set out to remove.
#[test]
fn from_author_count_is_bounded() {
    // ~800 KB of continuation lines: 60,000 mailboxes, 2 fields.
    let mut value = String::from("a@x.example");
    for _ in 1..60_000 {
        value.push_str(",\r\n a@x.example");
    }
    let raw = format!("From: {value}\r\nSubject: s\r\n\r\nbody\r\n");
    assert!(!too_many_header_fields(raw.as_bytes(), MAX_HEADER_FIELDS));
    let value = single_from_value(raw.as_bytes()).unwrap();
    let authors = from_authors(&value).unwrap();
    assert_eq!(
        from_domain_of(&value),
        FromHeader::Parsed("x.example".to_string()),
        "one author domain, so the list is accepted and used"
    );
    assert!(
        authors.len() <= EXPECTED_MAX_AUTHORS,
        "{} authors materialized from a {}-byte field",
        authors.len(),
        value.len()
    );
    // The same list is what the info! record prints, so the record
    // inherits the bound.
    assert!(
        format!("{authors:?}").len() <= 64 * 1024,
        "the from_authors record is {} MB",
        format!("{authors:?}").len() / 1_048_576
    );
}

/// `display_name_claims` keeps every address it finds before cutting
/// the list to `MAX_CLAIMS`, so a folded display name costs memory
/// per address: measured +86 MB peak for a 17 MB one (5×), with only
/// 10 claims ever reported.
#[test]
fn claim_candidates_are_bounded() {
    let authors = vec![("x".to_string(), "attacker.example".to_string())];
    let mut value = String::from("\"");
    for i in 0..200_000 {
        value.push_str(&format!("c@v{i}.example "));
    }
    value.push_str("\" <x@attacker.example>");
    assert!(
        address_domains(value.as_bytes()).len() <= MAX_CLAIMS,
        "{} candidate domains held to report {} claims",
        address_domains(value.as_bytes()).len(),
        MAX_CLAIMS
    );
    let claims = display_name_claims(value.as_bytes(), &authors);
    assert!(claims.len() <= MAX_CLAIMS);
}

/// A cut claim list says so, with how many addresses were found, so a
/// filter can act on the overflow when the domain that matters was
/// left out (fillers under a listed suffix, which no fixed-size
/// selection can rule out). A list that fits, repeats included, is
/// not marked.
#[test]
fn cut_claims_are_marked() {
    let authors = vec![("x".to_string(), "attacker.example".to_string())];
    let counted = |names: &str| {
        display_name_claims_counted(
            format!("\"{names}\" <x@attacker.example>").as_bytes(),
            &authors,
        )
    };
    let pad: String = (0..MAX_CLAIMS).map(|i| format!("p@a{i}.com ")).collect();
    let claims = counted(&format!("{pad}ceo@paypal.com"));
    assert_eq!(claims.shown.len(), MAX_CLAIMS);
    assert!(
        !claims.shown.iter().any(|c| c == "paypal.com"),
        "{claims:?}"
    );
    assert_eq!(claims.truncated, Some(MAX_CLAIMS + 1));

    let fits = counted(&"ceo@paypal.com ".repeat(50));
    assert_eq!(fits.shown, ["paypal.com"]);
    assert_eq!(fits.truncated, None);
    assert_eq!(counted("Bob").truncated, None);
}

/// AUDIT_20261126F H1: `sender_identities` must be linear in the
/// message, like every other end-of-data scan (DESIGN §5). The
/// per-field `MAX_AUTHORS` cap does not bound the total across
/// fields: a message may carry `MAX_HEADER_FIELDS` Sender-family
/// fields, each with `MAX_AUTHORS` distinct authors, and the
/// cross-field deduplication must not be quadratic in that total.
/// This probe measures a mid-size hostile input (300 fields × 100
/// authors = 30 000 identities); a linear scan takes milliseconds.
#[test]
fn sender_identities_scan_is_linear_in_the_message() {
    let mut raw = b"From: alice@example.org\r\n".to_vec();
    for f in 0..300 {
        raw.extend_from_slice(b"Sender: ");
        for a in 0..MAX_AUTHORS {
            if a > 0 {
                raw.extend_from_slice(b", ");
            }
            raw.extend_from_slice(format!("s{f}a{a}@d.example").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"\r\nbody\r\n");
    let start = std::time::Instant::now();
    let identities = sender_identities(&raw).expect("all fields parse");
    let elapsed = start.elapsed();
    assert_eq!(identities.len(), 300 * MAX_AUTHORS);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "sender_identities took {elapsed:?} on 30k identities: \
         cross-field dedup is super-linear (quadratic Vec::contains); \
         at the 1000-field cap this stalls an async worker for \
         minutes while holding the DNS permit (AUDIT_20261126F H1)"
    );
}
