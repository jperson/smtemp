use super::*;
use crate::spool::{DiskSpool, SpoolMeta, SpoolRcpt, SpoolWriter as _};

/// An envelope recipient `address` routed to `mailbox`.
fn rcpt(address: &str, mailbox: &str) -> SpoolRcpt {
    SpoolRcpt {
        address: address.into(),
        mailbox: mailbox.into(),
        user: None,
        public_key: None,
        key_generation: None,
    }
}

/// A metadata record with plausible values; tests override the
/// fields they care about via struct update syntax.
fn sample_meta() -> SpoolMeta {
    SpoolMeta {
        queue_id: "0000000064f1.0123456789abcdef".into(),
        session_id: "session-1".into(),
        server_domain: "mail.test".into(),
        received_at: jiff::Timestamp::now().to_string(),
        peer: "127.0.0.1:40000".into(),
        helo: Some("client.test".into()),
        mail_from: Some("sender@example.test".into()),
        rcpt_to: vec![SpoolRcpt {
            address: "user@example.org".into(),
            mailbox: "user@example.org".into(),
            user: Some("alice".into()),
            public_key: None,
            key_generation: None,
        }],
        spf_result: Some(spf::SpfResult::Pass),
        spf_helo: None,
        dkim: Vec::new(),
        dmarc: None,
        authenticated: None,
        tls_active: false,
        message_size: 0,
        encryption: None,
        display_name_claims: Vec::new(),
        display_name_claims_truncated: None,
    }
}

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
    let text = String::from_utf8(with_trace_headers(&meta, b"Subject: x\r\n\r\nbody\r\n")).unwrap();
    assert!(
        text.contains("\r\nAuthentication-Results: mail.test;\r\n\tspf=pass"),
        "{text}"
    );
    assert!(!text.contains("X-Display-Name-Warning"));

    meta.display_name_claims = vec!["victim.example".into()];
    let text = String::from_utf8(with_trace_headers(&meta, b"Subject: x\r\n\r\nbody\r\n")).unwrap();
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
    let text = String::from_utf8(with_trace_headers(&meta, b"Subject: x\r\n\r\nbody\r\n")).unwrap();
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

/// The maildir sink writes one copy per envelope address into the
/// routing mailbox's {root}/{domain}/{local}/new, named after the
/// address; redelivery of the same (address, queue_id) is idempotent,
/// case-insensitively, and the bytes are stored verbatim.
#[tokio::test]
async fn maildir_delivery_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();

    let message = b"Return-Path: <s@x.test>\r\nReceived: ...\r\nSubject: hi\r\n".to_vec();
    let user = rcpt("User@Example.ORG", "User@Example.ORG");
    sink.deliver(&user, "q-1", &message).unwrap();

    let delivered = dir
        .path()
        .join("example.org/user/new/q-1.user_example.org.eml");
    assert_eq!(std::fs::read(&delivered).unwrap(), message);

    // Redelivery (crash recovery, drain race) does not duplicate.
    let lower = rcpt("user@example.org", "user@example.org");
    sink.deliver(&lower, "q-1", &message).unwrap();
    let mut names = Vec::new();
    let mut rd = tokio::fs::read_dir(delivered.parent().unwrap())
        .await
        .unwrap();
    while let Some(e) = rd.next_entry().await.unwrap() {
        names.push(e.file_name().to_string_lossy().into_owned());
    }
    assert_eq!(names, vec!["q-1.user_example.org.eml"]);
}

/// Two catch-all addresses routed to one inbox get one copy each,
/// told apart by the envelope address in the file name.
#[tokio::test]
async fn catch_all_addresses_get_separate_copies() {
    catch_all_copies().await;
}

/// `usage` measures a mailbox's `new/` and `cur/` files (0 before the
/// first delivery), serves the cached value while fresh, counts
/// deliveries through the sink right away, and refuses a malformed
/// mailbox name.
#[test]
fn maildir_usage_is_measured_and_tracked() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();
    let mailbox = "user@example.org";
    assert_eq!(sink.usage(mailbox).unwrap(), 0);

    sink.deliver(&rcpt(mailbox, mailbox), "q-1", &[b'x'; 100])
        .unwrap();
    assert_eq!(
        sink.usage(mailbox).unwrap(),
        100,
        "counted through the cache"
    );

    // A file added behind the sink's back (another tool, cur/) is
    // seen once the cached value expires, not before.
    let cur = dir.path().join("example.org/user/cur");
    std::fs::create_dir_all(&cur).unwrap();
    std::fs::write(cur.join("read.eml"), [b'y'; 50]).unwrap();
    assert_eq!(sink.usage(mailbox).unwrap(), 100, "cached");
    let fresh = MaildirSink::open(dir.path()).unwrap();
    assert_eq!(
        fresh.usage(mailbox).unwrap(),
        150,
        "a scan sees new/ and cur/"
    );

    assert!(sink.usage("../etc@example.org").is_err());
}

/// The maildir sweep removes `tmp/` files old enough to be crash
/// leftovers, and nothing else: not a fresh `tmp/` file (a delivery in
/// progress), not delivered mail in `new/`.
#[test]
fn maildir_sweep_removes_only_old_tmp_files() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();
    sink.deliver(
        &rcpt("user@example.org", "user@example.org"),
        "q-1",
        b"mail",
    )
    .unwrap();
    let tmp = dir.path().join("example.org/user/tmp");
    std::fs::write(tmp.join("q-2.partial.eml"), b"half").unwrap();
    let now = crate::clock::unix_now();

    assert!(
        sink.sweep_debris(now, DEBRIS_MIN_AGE).unwrap().is_empty(),
        "too fresh"
    );
    let removed = sink.sweep_debris(now + 2 * 3600, DEBRIS_MIN_AGE).unwrap();
    assert_eq!(removed.len(), 1, "{removed:?}");
    assert!(removed[0].ends_with("q-2.partial.eml"));
    assert!(
        dir.path()
            .join("example.org/user/new/q-1.user_example.org.eml")
            .exists()
    );

    let empty = MaildirSink::open(dir.path().join("nothing-yet")).unwrap();
    assert!(empty.sweep_debris(now, DEBRIS_MIN_AGE).unwrap().is_empty());
}

/// Envelope addresses that differ only in punctuation get their own
/// copies in one catch-all inbox (a lossy tag mapped `a+b`, `a_b`,
/// `a*b`, `a=b` and `a~b` to one file, and four copies were lost).
#[test]
fn punctuation_variants_get_separate_copies() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();
    let addresses = [
        "a+b@catch.example",
        "a_b@catch.example",
        "a*b@catch.example",
        "a=b@catch.example",
        "a~b@catch.example",
        "a%5fb@catch.example",
        "a%b@catch.example",
    ];
    for address in addresses {
        sink.deliver(
            &rcpt(address, "inbox@catch.example"),
            "q-1",
            address.as_bytes(),
        )
        .unwrap();
    }
    let new = dir.path().join("catch.example/inbox/new");
    let names: Vec<_> = std::fs::read_dir(&new).unwrap().collect();
    assert_eq!(names.len(), addresses.len());
    for address in addresses {
        let file = new.join(format!("q-1.{}.eml", address_tag(address)));
        assert_eq!(std::fs::read(file).unwrap(), address.as_bytes());
    }
}

/// The tag keeps plain addresses as they always were, escapes the
/// rest injectively, and stays short for the longest addresses.
#[test]
fn address_tags() {
    assert_eq!(address_tag("user@example.org"), "user_example.org");
    assert_eq!(address_tag("a+b@x"), "a%2bb_x");
    assert_eq!(address_tag("a_b@x"), "a%5fb_x");
    assert_eq!(address_tag("a%5fb@x"), "a%255fb_x");
    assert_eq!(address_tag("a~b@x"), "a%7eb_x");
    let long_a = format!("{}@{}.example", "a".repeat(64), "d".repeat(200));
    let long_b = format!("{}@{}.example", "a".repeat(64), "d".repeat(201));
    let (ta, tb) = (address_tag(&long_a), address_tag(&long_b));
    assert!(ta.len() <= MAX_TAG_LEN && tb.len() <= MAX_TAG_LEN);
    assert_ne!(ta, tb);
    assert!(ta.contains('~'));
    // The escaped form is at its longest for a 64-octet local-part of
    // escaped bytes; it still fits a file name with the queue ID.
    let escaped = format!("{}@x.example", "+".repeat(64));
    assert!(address_tag(&escaped).len() <= MAX_TAG_LEN);
}

/// The fast path and the drain delivering the same copy at once both
/// succeed and leave exactly one file, with nothing left in `tmp/`.
#[test]
fn racing_deliveries_of_one_copy() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();
    let message = vec![b'm'; 256 * 1024];
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    sink.deliver(&rcpt("u@example.org", "u@example.org"), "q-1", &message)
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
    });
    let mailbox = dir.path().join("example.org/u");
    assert_eq!(std::fs::read_dir(mailbox.join("new")).unwrap().count(), 1);
    assert_eq!(std::fs::read_dir(mailbox.join("tmp")).unwrap().count(), 0);
    assert_eq!(
        std::fs::read(mailbox.join("new/q-1.u_example.org.eml")).unwrap(),
        message
    );
}

/// Racing attempts of one copy both succeed (see above), but the cached
/// mailbox size must count the copy once: every attempt that renamed its
/// staging file adds `message.len()` to the cache, so a burst inflates
/// the reading and the next quota check can defer a message that fits.
#[test]
fn racing_deliveries_count_the_copy_once() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();
    let mailbox = "u@example.org";
    let message = vec![b'm'; 256 * 1024];
    // A quota check populates the cache; deliveries keep it current.
    let before = sink.usage(mailbox).unwrap();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    sink.deliver(&rcpt("u@example.org", mailbox), "q-1", &message)
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap().unwrap();
        }
    });
    let new = dir.path().join("example.org/u/new");
    let on_disk: u64 = std::fs::read_dir(&new)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum();
    assert_eq!(on_disk, message.len() as u64);
    assert_eq!(
        sink.usage(mailbox).unwrap(),
        before + on_disk,
        "the cached size counts the copy once, not once per attempt"
    );
}

async fn catch_all_copies() {
    let dir = tempfile::tempdir().unwrap();
    let sink = MaildirSink::open(dir.path()).unwrap();
    for address in ["a@catch.example", "b@catch.example"] {
        sink.deliver(&rcpt(address, "inbox@catch.example"), "q-1", b"msg")
            .unwrap();
    }
    let mut names: Vec<String> = std::fs::read_dir(dir.path().join("catch.example/inbox/new"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["q-1.a_catch.example.eml", "q-1.b_catch.example.eml"]
    );
}

/// drain_once delivers every recipient copy of a queued message and
/// removes it from the spool; a second pass finds nothing.
#[tokio::test]
async fn drain_delivers_and_dequeues() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path().join("spool"), None).unwrap();
    let sink = MaildirSink::open(dir.path().join("maildir")).unwrap();

    let raw = b"Subject: hi\r\n\r\nbody\r\n".to_vec();
    spool
        .write(
            SpoolMeta {
                rcpt_to: vec![
                    SpoolRcpt {
                        address: "a@example.org".into(),
                        mailbox: "a@example.org".into(),
                        user: Some("alice".into()),
                        public_key: None,
                        key_generation: None,
                    },
                    SpoolRcpt {
                        address: "b@example.org".into(),
                        mailbox: "b@example.org".into(),
                        user: Some("bob".into()),
                        public_key: None,
                        key_generation: None,
                    },
                ],
                ..sample_meta()
            },
            raw.clone(),
        )
        .unwrap();

    let stats = drain_once(&spool, &sink).unwrap();
    assert_eq!(
        stats,
        DrainStats {
            delivered: 1,
            ..DrainStats::default()
        }
    );

    // Both copies exist, each exactly the stored payload (the drain
    // adds nothing); the queue is empty.
    for rcpt in ["a", "b"] {
        let path = dir.path().join(format!("maildir/example.org/{rcpt}/new"));
        let mut rd = tokio::fs::read_dir(&path).await.unwrap();
        let mut names = Vec::new();
        while let Some(e) = rd.next_entry().await.unwrap() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        assert_eq!(names.len(), 1, "{path:?}: {names:?}");
        let bytes = std::fs::read(path.join(&names[0])).unwrap();
        assert_eq!(bytes, raw, "delivered verbatim");
    }
    assert!(spool.list().unwrap().is_empty());

    // Second pass is a no-op.
    let stats = drain_once(&spool, &sink).unwrap();
    assert_eq!(stats, DrainStats::default());
}

/// A sink that fails while `failing` is set, then delivers.
struct FlakySink {
    /// Whether `deliver` currently fails.
    failing: std::sync::atomic::AtomicBool,
    /// Number of `deliver` calls so far.
    calls: std::sync::atomic::AtomicUsize,
}

impl FlakySink {
    /// A sink that starts out failing.
    fn failing() -> Self {
        FlakySink {
            failing: true.into(),
            calls: 0.into(),
        }
    }

    /// Returns the number of `deliver` calls so far.
    fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl DeliverySink for FlakySink {
    fn name(&self) -> &str {
        "flaky"
    }

    fn deliver(&self, _r: &SpoolRcpt, _q: &str, _m: &[u8]) -> Result<()> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            Err(anyhow::anyhow!("disk on fire"))
        } else {
            Ok(())
        }
    }

    fn usage(&self, _mailbox: &str) -> Result<u64> {
        Ok(0)
    }

    fn sweep_debris(&self, _now: u64, _min_age: Duration) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
}

/// The retry interval doubles per failure and stops at `RETRY_MAX`.
#[test]
fn retry_schedule_backs_off_to_the_cap() {
    let mins = |a| retry_delay(a).as_secs() / 60;
    assert_eq!([1, 2, 3, 4, 5, 6, 7].map(mins), [1, 2, 4, 8, 16, 32, 60]);
    assert_eq!(retry_delay(10_000), RETRY_MAX, "no overflow");
}

/// A day-long delivery outage loses nothing. Retries back off (a
/// message isn't touched before it is due), and the message is
/// delivered once the sink recovers, a day later.
#[tokio::test]
async fn long_outage_is_retried_with_backoff_then_delivered() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path().join("spool"), None).unwrap();
    let sink = FlakySink::failing();
    spool.write(sample_meta(), b"payload".to_vec()).unwrap();
    let t0: u64 = 1_700_000_000;

    // First failure, then nothing is attempted until the backoff ends.
    let stats = drain_at(&spool, &sink, t0).unwrap();
    assert_eq!((stats.retrying, stats.deferred), (1, 0));
    let calls = sink.calls();
    let stats = drain_at(&spool, &sink, t0 + 59).unwrap();
    assert_eq!((stats.retrying, stats.deferred), (0, 1));
    assert_eq!(sink.calls(), calls, "not due: no delivery attempt");

    // Keep failing for a day, one pass per minute: far fewer attempts
    // than passes (backoff), and never dead-lettered.
    let day = 24 * 60 * 60;
    let mut now = t0;
    while now < t0 + day {
        now += 60;
        let stats = drain_at(&spool, &sink, now).unwrap();
        assert_eq!(stats.dead_lettered, 0);
    }
    let queued = &spool.list().unwrap()[0];
    assert!(
        queued.attempts < 40,
        "backoff: {} attempts in a day",
        queued.attempts
    );
    assert_eq!(queued.first_failure, Some(t0));

    // The backend recovers: the next due pass delivers and dequeues.
    sink.failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let due = queued.last_failure.unwrap() + retry_delay(queued.attempts).as_secs();
    let stats = drain_at(&spool, &sink, due).unwrap();
    assert_eq!(stats.delivered, 1);
    assert!(spool.list().unwrap().is_empty());
}

/// A message still failing after MAX_QUEUE_LIFETIME is dead-lettered
/// with all three files preserved, so it can be inspected and requeued.
#[tokio::test]
async fn dead_letters_only_after_the_queue_lifetime() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path().join("spool"), None).unwrap();
    let sink = FlakySink::failing();
    let queue_id = spool
        .write(sample_meta(), b"payload".to_vec())
        .unwrap()
        .queue_id;
    let t0: u64 = 1_700_000_000;
    let lifetime = MAX_QUEUE_LIFETIME.as_secs();

    drain_at(&spool, &sink, t0).unwrap();
    // Due, still failing, just inside the lifetime: kept.
    let stats = drain_at(&spool, &sink, t0 + lifetime - 1).unwrap();
    assert_eq!((stats.retrying, stats.dead_lettered), (1, 0));
    // Due again past the lifetime: dead-lettered.
    let stats = drain_at(&spool, &sink, t0 + lifetime + RETRY_MAX.as_secs()).unwrap();
    assert_eq!(
        stats,
        DrainStats {
            dead_lettered: 1,
            ..DrainStats::default()
        }
    );
    assert!(spool.list().unwrap().is_empty());

    let dead = dir.path().join("spool/dead-letter");
    let mut names = Vec::new();
    let mut rd = tokio::fs::read_dir(&dead).await.unwrap();
    while let Some(e) = rd.next_entry().await.unwrap() {
        names.push(e.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    assert_eq!(
        names,
        vec![
            format!("{queue_id}.attempts"),
            format!("{queue_id}.eml"),
            format!("{queue_id}.json"),
        ]
    );

    // The requeue procedure: move .eml then .json back to new/ and
    // delete .attempts. The message is due at once, with a fresh
    // lifetime.
    let new = dir.path().join("spool/new");
    for ext in ["eml", "json"] {
        std::fs::rename(
            dead.join(format!("{queue_id}.{ext}")),
            new.join(format!("{queue_id}.{ext}")),
        )
        .unwrap();
    }
    std::fs::remove_file(dead.join(format!("{queue_id}.attempts"))).unwrap();
    sink.failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let stats = drain_at(&spool, &sink, t0 + 2 * lifetime).unwrap();
    assert_eq!(stats.delivered, 1);
}

/// Sidecars round-trip, and a count-only sidecar still loads (the
/// message is due now and its lifetime clock starts at the next failure).
#[test]
fn attempt_record_formats() {
    use crate::spool::AttemptRecord;
    let r = AttemptRecord {
        attempts: 3,
        first_failure: Some(10),
        last_failure: Some(20),
    };
    assert_eq!(r.to_string(), "3 10 20");
    assert_eq!(AttemptRecord::parse("3 10 20\n"), r);
    assert_eq!(
        AttemptRecord::parse("5"),
        AttemptRecord {
            attempts: 5,
            ..AttemptRecord::default()
        }
    );
    assert_eq!(AttemptRecord::parse("garbage"), AttemptRecord::default());
}
