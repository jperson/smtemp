//! The trace headers added at acceptance. At end of data, before the
//! spool write, the message gets `Return-Path:` (RFC 5321 §4.5.2) and a
//! `Received:` trace header (RFC 5321 §4.4), plus the
//! `Authentication-Results:` summary. They are the same for every
//! recipient (no `for` clause), so the stored payload is the final message
//! for all of them and can be sealed as a whole. Each copy's envelope
//! address is delivery metadata, never part of the message.

use crate::address::split_address;
use crate::spool::SpoolMeta;

/// Format `ts` (in UTC) as an RFC 5322 date-time for the `Received:`
/// header.
///
/// Returns the RFC 2822/5322 form, or the RFC 3339 form if the strict
/// formatting fails (still machine-parseable).
fn rfc5322_date(ts: jiff::Timestamp) -> String {
    let zoned = ts.to_zoned(jiff::tz::TimeZone::UTC);
    jiff::fmt::rfc2822::to_string(&zoned).unwrap_or_else(|_| ts.to_string())
}

/// The software named in the `Received:` header's `by` clause. Written
/// out rather than taken from the package name, which is this crate's
/// (`mx`), not the server's.
const RECEIVED_SOFTWARE: &str = "mailserv";

/// Prepend the trace headers to the message `raw` as received, for the
/// accepted message described by `meta` (whose `queue_id` must already be
/// set). Called once, before the spool write.
///
/// Returns the final message, the same for every recipient:
/// `Return-Path:` (the envelope sender in `<>`, `<>` for the null
/// sender), then a `Received:` header (from the HELO and peer IP, by
/// `meta.server_domain`, with `ESMTP`, plus `S` for TLS and `A` for an
/// authenticated submission per RFC 3848, and the queue ID), then this
/// server's `Authentication-Results:` (see [`authentication_results`]),
/// then an `X-Display-Name-Warning:` when `meta.display_name_claims` isn't
/// empty, then `raw` verbatim (the caller has removed forged copies of
/// those two headers). There is no `for` clause (RFC 5321 §4.4 makes it optional):
/// one message shared by all recipients can't name one without disclosing
/// it to the others. An unparseable `meta.received_at` is dated at the
/// Unix epoch.
pub fn with_trace_headers(meta: &SpoolMeta, raw: &[u8]) -> Vec<u8> {
    let sender = match meta.mail_from.as_deref() {
        Some(addr) if !addr.is_empty() => format!("<{addr}>"),
        _ => "<>".to_string(),
    };
    // The peer is recorded as "ip:port"; the trace header convention is
    // the address in parentheses.
    let peer_ip = meta
        .peer
        .rsplit_once(':')
        .map(|(ip, _)| ip)
        .unwrap_or(&meta.peer);
    let protocol = match (meta.tls_active, meta.authenticated.is_some()) {
        (false, false) => "ESMTP",
        (true, false) => "ESMTPS",
        (false, true) => "ESMTPA",
        (true, true) => "ESMTPSA",
    };
    // HELO is validated at the SMTP layer; this is defense in depth
    // against whatever the spooled metadata holds. Anything but printable
    // ASCII becomes `?`, so no CR/LF can split the header.
    let helo: String = meta
        .helo
        .as_deref()
        .unwrap_or("unknown")
        .chars()
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect();
    let date = rfc5322_date(
        meta.received_at
            .parse()
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH),
    );

    let mut out = Vec::with_capacity(raw.len() + 512);
    out.extend_from_slice(format!("Return-Path: {sender}\r\n").as_bytes());
    out.extend_from_slice(
        format!(
            "Received: from {helo} ({peer_ip})\r\n\tby {} ({}) with {protocol} id {};\r\n\t{date}\r\n",
            meta.server_domain,
            RECEIVED_SOFTWARE,
            meta.queue_id,
        )
        .as_bytes(),
    );
    out.extend_from_slice(authentication_results(meta).as_bytes());
    if !meta.display_name_claims.is_empty() {
        let claims: Vec<String> = meta
            .display_name_claims
            .iter()
            .map(|d| header_token(d))
            .collect();
        // A cut list says so: the domains left out may include the one
        // that matters, and that many claims is itself the signal.
        let truncated = match meta.display_name_claims_truncated {
            Some(addresses) => format!(
                " (truncated: {} of the {addresses} addresses at other domains shown)",
                claims.len()
            ),
            None => String::new(),
        };
        out.extend_from_slice(
            format!(
                "X-Display-Name-Warning: the From display name names {}, which is not the sender{truncated}\r\n",
                claims.join(", ")
            )
            .as_bytes(),
        );
    }
    out.extend_from_slice(raw);
    out
}

/// Returns this server's `Authentication-Results:` header (RFC 8601) for
/// the message described by `meta`, with `meta.server_domain` as the
/// authserv-id and one result per method:
///
/// - `auth=pass smtp.auth=<login>` for an authenticated submission;
/// - `spf=<result>` with `smtp.mailfrom=<domain>`, or `smtp.helo=<name>`
///   for the null sender (whose SPF identity is the HELO name); omitted
///   when SPF wasn't evaluated (authenticated submissions);
/// - one `dkim=pass|fail header.d=<d> header.s=<s>` per evaluated
///   signature, or `dkim=none`;
/// - `dmarc=pass|fail header.from=<domain>`, or `dmarc=none` when the
///   From domain publishes no policy.
///
/// Every value is reduced to header-safe characters (`header_token`),
/// since signature tags and names come from the sender.
pub fn authentication_results(meta: &SpoolMeta) -> String {
    let mut results: Vec<String> = Vec::new();
    if let Some(user) = &meta.authenticated {
        results.push(format!("auth=pass smtp.auth={}", header_token(user)));
    }
    if let Some(spf) = &meta.spf_result {
        let result = spf.as_str();
        let identity = match meta.mail_from.as_deref() {
            Some(addr) if !addr.is_empty() => {
                split_address(addr).map(|(_, d)| format!("smtp.mailfrom={}", header_token(d)))
            }
            _ => meta
                .helo
                .as_deref()
                .map(|h| format!("smtp.helo={}", header_token(h))),
        };
        results.push(match identity {
            Some(identity) => format!("spf={} {identity}", header_token(result)),
            None => format!("spf={}", header_token(result)),
        });
    }
    if meta.dkim.is_empty() {
        results.push("dkim=none".to_string());
    }
    for dkim in &meta.dkim {
        results.push(format!(
            "dkim={} header.d={} header.s={}",
            if dkim.verified { "pass" } else { "fail" },
            header_token(&dkim.domain),
            header_token(&dkim.selector),
        ));
    }
    results.push(match &meta.dmarc {
        Some(dmarc) => format!(
            "dmarc={} header.from={}",
            if dmarc.pass { "pass" } else { "fail" },
            header_token(&dmarc.from_domain)
        ),
        None => "dmarc=none".to_string(),
    });
    format!(
        "Authentication-Results: {};\r\n\t{}\r\n",
        header_token(&meta.server_domain),
        results.join(";\r\n\t")
    )
}

/// The longest value [`header_token`] writes: a full DNS name, or an
/// address with its local-part.
const MAX_HEADER_TOKEN_LEN: usize = 320;

/// Returns `value` with every character outside letters, digits and
/// `.-_+@` replaced by `_`, so a sender-chosen value (a DKIM selector, a
/// HELO name) can't break or extend a header, cut to
/// [`MAX_HEADER_TOKEN_LEN`] bytes (plus a `...` marking the cut).
fn header_token(value: &str) -> String {
    // Bounded too: an over-long value (a `From:` domain has no length
    // limit of its own) is cut and marked with `...`.
    crate::verdict::truncated(value, MAX_HEADER_TOKEN_LEN)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '@') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::sample_meta;

    /// with_trace_headers prepends Return-Path and Received, keeps the raw
    /// bytes verbatim, names no recipient (the message is shared by all of
    /// them), and marks TLS and authentication in the protocol token.
    #[test]
    fn trace_headers_are_message_level() {
        let raw = b"Subject: hi\r\n\r\nbody\r\n".to_vec();
        let meta = sample_meta();
        let text = String::from_utf8(with_trace_headers(&meta, &raw)).unwrap();

        assert!(text.starts_with("Return-Path: <sender@example.test>\r\n"));
        assert!(text.contains("Received: from client.test (127.0.0.1)\r\n"));
        assert!(text.contains(&format!(
            "\tby mail.test (mailserv) with ESMTP id {};\r\n\t",
            meta.queue_id
        )));
        assert!(!text.contains("for <"), "no recipient is named: {text}");
        assert!(!text.contains("user@example.org"));
        // Raw message follows verbatim after the trace headers.
        assert!(text.ends_with("\r\nSubject: hi\r\n\r\nbody\r\n"));

        // Null sender renders as the empty path.
        let mut null = sample_meta();
        null.mail_from = Some(String::new());
        assert!(with_trace_headers(&null, &raw).starts_with(b"Return-Path: <>\r\n"));

        // RFC 3848 protocol tokens.
        for (tls, user, token) in [
            (true, None, " with ESMTPS id "),
            (false, Some("alice"), " with ESMTPA id "),
            (true, Some("alice"), " with ESMTPSA id "),
        ] {
            let mut m = sample_meta();
            m.tls_active = tls;
            m.authenticated = user.map(String::from);
            let text = String::from_utf8(with_trace_headers(&m, &raw)).unwrap();
            assert!(text.contains(token), "{token}: {text}");
        }
    }

    /// Sender-chosen values in our headers are bounded in length, and the
    /// cut is marked.
    #[test]
    fn header_tokens_are_bounded() {
        assert_eq!(header_token("a.example"), "a.example");
        let long = header_token(&"d.".repeat(50_000));
        assert_eq!(long.len(), MAX_HEADER_TOKEN_LEN + 3);
        assert!(long.ends_with("..."));
        // The trace headers stay small whatever the From domain.
        let mut meta = sample_meta();
        meta.dmarc = Some(crate::verdict::DmarcSummary {
            from_domain: "x".repeat(100_000),
            policy: dmarc::DmarcPolicy::None,
            spf_aligned: false,
            dkim_aligned: false,
            pass: false,
            action: dmarc::Action::Pass,
        });
        assert!(authentication_results(&meta).len() < 1024);
    }

    /// Authentication-Results names our authserv-id and each method's
    /// result: SPF with the MAIL FROM domain (the HELO name for a bounce),
    /// every DKIM signature, DMARC with the From domain, AUTH for a
    /// submission; sender-chosen values are reduced to safe characters.
    #[test]
    fn authentication_results_reports_each_method() {
        use crate::verdict::{DkimSummary, DmarcSummary};
        let mut meta = sample_meta();
        meta.dkim = vec![
            DkimSummary {
                domain: "example.test".into(),
                selector: "s1".into(),
                body_hash_ok: true,
                signature_ok: true,
                verified: true,
                error: None,
                temporary: false,
            },
            DkimSummary {
                domain: "evil.example".into(),
                selector: "x;dmarc=pass\r\nX-Injected: 1".into(),
                body_hash_ok: false,
                signature_ok: false,
                verified: false,
                error: Some("bad".into()),
                temporary: false,
            },
        ];
        meta.dmarc = Some(DmarcSummary {
            from_domain: "example.test".into(),
            policy: dmarc::DmarcPolicy::Reject,
            spf_aligned: true,
            dkim_aligned: true,
            pass: true,
            action: dmarc::Action::Pass,
        });
        assert_eq!(
            authentication_results(&meta),
            "Authentication-Results: mail.test;\r\n\
             \tspf=pass smtp.mailfrom=example.test;\r\n\
             \tdkim=pass header.d=example.test header.s=s1;\r\n\
             \tdkim=fail header.d=evil.example header.s=x_dmarc_pass__X-Injected__1;\r\n\
             \tdmarc=pass header.from=example.test\r\n"
        );

        // A bounce: SPF's identity is the HELO name; no signatures, no policy.
        let mut bounce = sample_meta();
        bounce.mail_from = Some(String::new());
        bounce.spf_result = Some(spf::SpfResult::SoftFail);
        assert_eq!(
            authentication_results(&bounce),
            "Authentication-Results: mail.test;\r\n\
             \tspf=softfail smtp.helo=client.test;\r\n\tdkim=none;\r\n\tdmarc=none\r\n"
        );

        // A submission: AUTH, no SPF.
        let mut submitted = sample_meta();
        submitted.authenticated = Some("alice".into());
        submitted.spf_result = None;
        assert!(authentication_results(&submitted).starts_with(
            "Authentication-Results: mail.test;\r\n\tauth=pass smtp.auth=alice;\r\n\tdkim=none"
        ));
    }

    /// The message gets our Authentication-Results after the Received
    /// header, and a display-name warning only when there are claims.
    #[test]
    fn trace_headers_carry_the_verdicts() {
        let mut meta = sample_meta();
        let text =
            String::from_utf8(with_trace_headers(&meta, b"Subject: x\r\n\r\nbody\r\n")).unwrap();
        assert!(
            text.contains("\r\nAuthentication-Results: mail.test;\r\n\tspf=pass"),
            "{text}"
        );
        assert!(!text.contains("X-Display-Name-Warning"));

        meta.display_name_claims = vec!["victim.example".into()];
        let text =
            String::from_utf8(with_trace_headers(&meta, b"Subject: x\r\n\r\nbody\r\n")).unwrap();
        assert!(text.contains(
            "X-Display-Name-Warning: the From display name names victim.example, which is not the sender\r\nSubject: x"
        ), "{text}");
    }

    /// A cut claim list is marked in the warning, with how many of the
    /// addresses found at other domains are shown.
    #[test]
    fn trace_headers_mark_a_cut_claim_list() {
        let meta = SpoolMeta {
            display_name_claims: vec!["a0.com".into(), "a1.com".into()],
            display_name_claims_truncated: Some(2400),
            ..sample_meta()
        };
        let text =
            String::from_utf8(with_trace_headers(&meta, b"Subject: x\r\n\r\nbody\r\n")).unwrap();
        assert!(text.contains(
            "X-Display-Name-Warning: the From display name names a0.com, a1.com, which is not the sender (truncated: 2 of the 2400 addresses at other domains shown)\r\nSubject: x"
        ), "{text}");
    }

    /// Defence in depth: a stored HELO containing a bare CR can't inject a
    /// header into the message.
    #[test]
    fn trace_headers_neutralise_control_characters_in_helo() {
        let mut meta = sample_meta();
        meta.helo = Some("evil.example\rX-Injected: yes".into());
        let text = String::from_utf8(with_trace_headers(&meta, b"\r\nbody\r\n")).unwrap();
        assert!(text.contains("Received: from evil.example?X-Injected:?yes (127.0.0.1)\r\n"));
        assert_eq!(text.matches('\r').count(), text.matches("\r\n").count());
    }
}
