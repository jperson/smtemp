use super::*;
use crate::tests::TEST_MESSAGE;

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
