use super::*;

/// The timestamp `seconds_from_epoch`; its `Display` is the RFC 3339
/// form the fixtures need.
fn ts(seconds_from_epoch: i64) -> Timestamp {
    Timestamp::from_second(seconds_from_epoch).unwrap()
}

/// A complete, valid document with one domain per mode.
const DOC: &str = r#"{
    "version": 1,
    "domains": {
        "example.org": { "mode": "reject" },
        "catch.example.org": { "mode": "catch-all", "catch-all-mailbox": "admin@example.org" },
        "legacy.example.net": { "mode": "grace", "grace-days": 7 }
    },
    "mailboxes": {
        "alice@example.org": { "user": "alice", "expires": null, "public-key": "pk-alice", "key-generation": 2 },
        "bob@example.org": { "user": "bob", "expires": null },
        "temp@legacy.example.net": { "user": "bob", "expires": "2020-01-01T00:00:00Z" }
    }
}"#;

/// Unknown domains are NotHosted; hosted domains resolve their
/// mailboxes with user and key attached.
#[test]
fn resolve_routes_by_domain_and_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    std::fs::write(&path, DOC).unwrap();
    let authority = FileAuthority::open(&path).unwrap();

    // Unknown domain.
    assert_eq!(
        authority.resolve("x@foreign.example").unwrap(),
        Resolution::NotHosted
    );

    // Known mailbox: user, key, and generation ride the result.
    assert_eq!(
        authority.resolve("alice@example.org").unwrap(),
        Resolution::Accept(Recipient {
            user: Some("alice".into()),
            mailbox: "alice@example.org".into(),
            public_key: Some("pk-alice".into()),
            key_generation: Some(2),
            max_message_bytes: None,
            quota_bytes: None,
        })
    );

    // Unknown mailbox on a reject domain.
    assert_eq!(
        authority.resolve("nobody@example.org").unwrap(),
        Resolution::Refuse {
            mode: PolicyMode::Reject,
            reason: RefusalReason::NoSuchMailbox,
        }
    );

    // Addresses are matched case-insensitively.
    assert!(matches!(
        authority.resolve("ALICE@Example.ORG").unwrap(),
        Resolution::Accept(_)
    ));
}

/// Catch-all routes unknown addresses to the designated inbox (adopting
/// its owner and key when it is a known mailbox; otherwise its address
/// doubles as the user), routes known live addresses to themselves,
/// and refuses known-but-expired addresses: an admin who expired an
/// address gets the refusal signal, not silent catch-all routing.
#[test]
fn catch_all_routes_unknown_and_refuses_expired() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    std::fs::write(&path, DOC).unwrap();
    let authority = FileAuthority::open(&path).unwrap();

    // Unknown local-part → the designated inbox (admin@example.org is
    // not itself a mailbox here, so the user falls back to the
    // address).
    assert_eq!(
        authority.resolve("anything@catch.example.org").unwrap(),
        Resolution::Accept(Recipient {
            user: Some("admin@example.org".into()),
            mailbox: "admin@example.org".into(),
            public_key: None,
            key_generation: None,
            max_message_bytes: None,
            quota_bytes: None,
        })
    );

    // A catch-all domain with known mailboxes: one live, one expired,
    // and the designated inbox itself.
    std::fs::write(
        &path,
        r#"{
            "version": 1,
            "domains": {
                "catch.example.org": { "mode": "catch-all", "catch-all-mailbox": "inbox@catch.example.org" }
            },
            "mailboxes": {
                "inbox@catch.example.org": { "user": "owner", "public-key": "pk-owner", "key-generation": 4 },
                "live@catch.example.org": { "user": "carol", "expires": null },
                "gone@catch.example.org": { "user": "dave", "expires": "2020-01-01T00:00:00Z" }
            }
        }"#,
    )
    .unwrap();
    let authority = FileAuthority::open(&path).unwrap();

    // Known-but-expired: refused, never silently caught.
    assert_eq!(
        authority.resolve("gone@catch.example.org").unwrap(),
        Resolution::Refuse {
            mode: PolicyMode::CatchAll,
            reason: RefusalReason::Expired,
        }
    );
    // Known and live: routes to itself, not to the inbox.
    assert_eq!(
        authority.resolve("live@catch.example.org").unwrap(),
        Resolution::Accept(Recipient {
            user: Some("carol".into()),
            mailbox: "live@catch.example.org".into(),
            public_key: None,
            key_generation: None,
            max_message_bytes: None,
            quota_bytes: None,
        })
    );
    // Unknown: the inbox, adopting its owner and key.
    assert_eq!(
        authority.resolve("whoever@catch.example.org").unwrap(),
        Resolution::Accept(Recipient {
            user: Some("owner".into()),
            mailbox: "inbox@catch.example.org".into(),
            public_key: Some("pk-owner".into()),
            key_generation: Some(4),
            max_message_bytes: None,
            quota_bytes: None,
        })
    );
}

/// Grace mode: an expired address keeps accepting for grace-days
/// past expiry, then refuses; unknown addresses never accept.
#[test]
fn grace_accepts_within_window_then_refuses() {
    let now = Timestamp::now().as_second();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    std::fs::write(
        &path,
        format!(
            r#"{{
                "version": 1,
                "domains": {{ "example.org": {{ "mode": "grace", "grace-days": 7 }} }},
                "mailboxes": {{
                    "recent@example.org": {{ "user": "u", "expires": "{}" }},
                    "stale@example.org": {{ "user": "u", "expires": "{}" }},
                    "permanent@example.org": {{ "user": "u", "expires": null }},
                    "future@example.org": {{ "user": "u", "expires": "{}" }}
                }}
            }}"#,
            ts(now - 86_400),      // expired 1 day ago
            ts(now - 30 * 86_400), // expired 30 days ago
            ts(now + 30 * 86_400), // expires 30 days from now
        ),
    )
    .unwrap();
    let authority = FileAuthority::open(&path).unwrap();

    assert!(matches!(
        authority.resolve("recent@example.org").unwrap(),
        Resolution::Accept(_)
    ));
    assert_eq!(
        authority.resolve("stale@example.org").unwrap(),
        Resolution::Refuse {
            mode: PolicyMode::Grace,
            reason: RefusalReason::Expired,
        }
    );
    assert_eq!(
        authority.resolve("never@example.org").unwrap(),
        Resolution::Refuse {
            mode: PolicyMode::Grace,
            reason: RefusalReason::NoSuchMailbox,
        }
    );

    // Permanent mailboxes (`expires: null`) and not-yet-expired ones
    // always accept on a grace domain.
    assert!(matches!(
        authority.resolve("permanent@example.org").unwrap(),
        Resolution::Accept(_)
    ));
    assert!(matches!(
        authority.resolve("future@example.org").unwrap(),
        Resolution::Accept(_)
    ));
}

/// Editing the file changes answers without a restart (hot reload);
/// a malformed rewrite keeps serving the last good policy until the
/// next good publish.
#[test]
fn hot_reload_picks_up_edits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    std::fs::write(&path, DOC).unwrap();
    let authority = FileAuthority::open(&path).unwrap();
    assert!(matches!(
        authority.resolve("alice@example.org").unwrap(),
        Resolution::Accept(_)
    ));

    // Give the mtime room to differ.
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::write(
        &path,
        r#"{ "version": 1, "domains": { "example.org": { "mode": "reject" } }, "mailboxes": {} }"#,
    )
    .unwrap();
    assert_eq!(
        authority.resolve("alice@example.org").unwrap(),
        Resolution::Refuse {
            mode: PolicyMode::Reject,
            reason: RefusalReason::NoSuchMailbox,
        }
    );

    // A malformed rewrite (a non-atomic publish) must NOT turn every
    // RCPT into a `451`: the last good snapshot keeps serving.
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::write(&path, "not json at all").unwrap();
    assert_eq!(
        authority.resolve("alice@example.org").unwrap(),
        Resolution::Refuse {
            mode: PolicyMode::Reject,
            reason: RefusalReason::NoSuchMailbox,
        }
    );

    // The next good publish applies.
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::write(&path, DOC).unwrap();
    assert!(matches!(
        authority.resolve("alice@example.org").unwrap(),
        Resolution::Accept(_)
    ));
}

/// `max-message-bytes`: carried on every accepted recipient of the
/// domain (including catch-all routing), absent elsewhere, and a value
/// under 1 KiB (almost certainly a unit mistake) is a load error.
#[test]
fn domain_size_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    std::fs::write(
        &path,
        r#"{
            "version": 1,
            "domains": {
                "small.example": { "mode": "reject", "max-message-bytes": 5000000 },
                "catch.example": { "mode": "catch-all", "catch-all-mailbox": "inbox@catch.example", "max-message-bytes": 2048 },
                "plain.example": { "mode": "reject" }
            },
            "mailboxes": {
                "a@small.example": { "user": "a", "expires": null },
                "b@plain.example": { "user": "b", "expires": null }
            }
        }"#,
    )
    .unwrap();
    let authority = FileAuthority::open(&path).unwrap();
    let limit = |addr: &str| match authority.resolve(addr).unwrap() {
        Resolution::Accept(r) => r.max_message_bytes,
        other => panic!("{addr}: {other:?}"),
    };
    assert_eq!(limit("A@Small.Example"), Some(5_000_000));
    assert_eq!(limit("anyone@catch.example"), Some(2048));
    assert_eq!(limit("b@plain.example"), None);

    std::fs::write(
        &path,
        r#"{ "version": 1, "domains": { "x.example": { "mode": "reject", "max-message-bytes": 10 } }, "mailboxes": {} }"#,
    )
    .unwrap();
    let err = FileAuthority::open(&path).unwrap_err().to_string();
    assert!(
        err.contains("max-message-bytes must be at least 1024"),
        "{err}"
    );
}

/// `quota-bytes`: a mailbox's own value beats its domain's default,
/// which beats nothing (`None`: the server default applies); 0 is
/// carried as "no quota"; under catch-all the inbox's quota applies to
/// every routed address; a non-zero value under 1 KiB is a load error.
#[test]
fn mailbox_quotas() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    std::fs::write(
        &path,
        r#"{
            "version": 1,
            "domains": {
                "tenant.example": { "mode": "reject", "quota-bytes": 2000000 },
                "catch.example": { "mode": "catch-all", "catch-all-mailbox": "inbox@catch.example" },
                "plain.example": { "mode": "reject" }
            },
            "mailboxes": {
                "big@tenant.example": { "user": "big", "expires": null, "quota-bytes": 9000000 },
                "open@tenant.example": { "user": "open", "expires": null, "quota-bytes": 0 },
                "std@tenant.example": { "user": "std", "expires": null },
                "inbox@catch.example": { "user": "ops", "expires": null, "quota-bytes": 50000 },
                "b@plain.example": { "user": "b", "expires": null }
            }
        }"#,
    )
    .unwrap();
    let authority = FileAuthority::open(&path).unwrap();
    let quota = |addr: &str| match authority.resolve(addr).unwrap() {
        Resolution::Accept(r) => r.quota_bytes,
        other => panic!("{addr}: {other:?}"),
    };
    assert_eq!(quota("Big@Tenant.Example"), Some(9_000_000), "mailbox wins");
    assert_eq!(
        quota("std@tenant.example"),
        Some(2_000_000),
        "domain default"
    );
    assert_eq!(quota("open@tenant.example"), Some(0), "explicitly none");
    assert_eq!(quota("whoever@catch.example"), Some(50_000), "the inbox's");
    assert_eq!(quota("b@plain.example"), None, "server default");

    for bad in [
        r#"{ "version": 1, "domains": { "x.example": { "mode": "reject", "quota-bytes": 10 } }, "mailboxes": {} }"#,
        r#"{ "version": 1, "domains": { "x.example": { "mode": "reject" } }, "mailboxes": { "a@x.example": { "user": "a", "quota-bytes": 512 } } }"#,
    ] {
        std::fs::write(&path, bad).unwrap();
        let err = FileAuthority::open(&path).unwrap_err().to_string();
        assert!(
            err.contains("quota-bytes must be 0 (no quota) or at least 1024"),
            "{err}"
        );
    }
}

/// The strict file contract: malformed documents are startup
/// errors, not silent misbehavior.
#[test]
fn invalid_documents_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("authority.json");
    let open = |json: &str| {
        std::fs::write(&path, json).unwrap();
        FileAuthority::open(&path)
    };

    // Unknown version.
    assert!(open(r#"{ "version": 2, "domains": {}, "mailboxes": {} }"#).is_err());
    // catch-all without a designated mailbox.
    assert!(open(
        r#"{ "version": 1, "domains": { "example.org": { "mode": "catch-all" } }, "mailboxes": {} }"#
    ).is_err());
    // grace without a window.
    assert!(open(
        r#"{ "version": 1, "domains": { "example.org": { "mode": "grace" } }, "mailboxes": {} }"#
    ).is_err());
    // Unknown field (typo protection for the console contract).
    assert!(open(
        r#"{ "version": 1, "domains": { "example.org": { "mode": "reject", "mod": "reject" } }, "mailboxes": {} }"#
    ).is_err());
    // Invalid expires timestamp.
    assert!(open(
        r#"{ "version": 1, "domains": {}, "mailboxes": { "a@b.c": { "user": "u", "expires": "yesterday" } } }"#
    ).is_err());
}

/// The static fallback: every local-part at a hosted domain accepts,
/// case-insensitively; other domains are not hosted.
#[test]
fn static_authority_accepts_any_local_part() {
    let authority = StaticAuthority::new(vec!["Example.ORG".into(), "example.net".into()]);
    assert!(matches!(
        authority.resolve("Anything@EXAMPLE.org").unwrap(),
        Resolution::Accept(_)
    ));
    assert_eq!(
        authority.resolve("x@foreign.example").unwrap(),
        Resolution::NotHosted
    );
}
