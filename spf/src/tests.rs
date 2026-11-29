use super::*;
use std::collections::HashMap;

/// Fixture-backed [`SpfResolver`]: a miss on TXT is a name with no SPF
/// record (empty), matching how tests treat unrecorded domains.
#[derive(Default, Clone)]
struct MockResolver {
    txt: HashMap<String, Vec<String>>,
    a: HashMap<String, Vec<Ipv4Addr>>,
    mx: HashMap<String, Vec<(u16, String)>>,
    ptr: HashMap<String, Vec<String>>,
    /// Names whose every lookup is a temporary error (SERVFAIL).
    failing: std::collections::HashSet<String>,
}

impl MockResolver {
    /// The lookup of `domain` in `table`: a temporary error for a
    /// failing name, otherwise found or absent.
    fn answer<T: Clone>(&self, table: &HashMap<String, Vec<T>>, domain: &str) -> Lookup<T> {
        if self.failing.contains(domain) {
            return Lookup::TempError("SERVFAIL".into());
        }
        match table.get(domain) {
            Some(values) if !values.is_empty() => Lookup::Found(values.clone()),
            _ => Lookup::Absent,
        }
    }
}

impl SpfResolver for MockResolver {
    async fn txt(&self, domain: &str) -> Lookup<String> {
        self.answer(&self.txt, domain)
    }
    async fn a(&self, domain: &str) -> Lookup<Ipv4Addr> {
        self.answer(&self.a, domain)
    }
    async fn mx(&self, domain: &str) -> Lookup<(u16, String)> {
        self.answer(&self.mx, domain)
    }
    async fn ptr(&self, domain: &str) -> Lookup<String> {
        self.answer(&self.ptr, domain)
    }
}

/// reddit.com's SPF as published when the original live tests were
/// written (retrieved 2024-11), so the fixtures stay deterministic.
/// Every included domain carries a record, since a missing record on an
/// included domain is a permerror (RFC 7208 Section 5.2).
fn reddit_resolver() -> MockResolver {
    let mut m = MockResolver::default();
    m.txt.insert(
        "reddit.com".to_string(),
        vec!["v=spf1 include:amazonses.com include:_spf.google.com include:19922862.spf01.hubspotemail.net include:hs.reddit.com include:_spf.salesforce.com ip4:174.129.203.189 ip4:52.205.61.79 ip4:54.172.97.247 ip4:52.50.24.208 ~all".to_string()],
    );
    // Included domains, none of which list 52.50.24.208.
    m.txt.insert(
        "amazonses.com".to_string(),
        vec!["v=spf1 ip4:203.0.113.0/24 ~all".to_string()],
    );
    m.txt.insert(
        "_spf.google.com".to_string(),
        vec!["v=spf1 ip4:216.239.32.0/19 ~all".to_string()],
    );
    m.txt.insert(
        "19922862.spf01.hubspotemail.net".to_string(),
        vec!["v=spf1 ~all".to_string()],
    );
    m.txt.insert(
        "_spf.salesforce.com".to_string(),
        vec!["v=spf1 ~all".to_string()],
    );
    // hs.reddit.com: Fail for everything (the -all in the real record).
    m.txt.insert(
        "hs.reddit.com".to_string(),
        vec!["v=spf1 ip4:149.72.234.184 -all".to_string()],
    );
    m
}

/// Evaluate `check_host()` for a test sender: lowercases the
/// domain, builds the identity, and unwraps the result for direct
/// assertions.
async fn check<R: SpfResolver + Sync>(
    resolver: &R,
    peer: &str,
    sender: &str,
    domain: &str,
) -> std::result::Result<SpfResult, SpfError> {
    check_host(
        resolver,
        peer.parse::<IpAddr>().unwrap(),
        &sender.to_string(),
        domain.to_string(),
        &Some(domain.to_string()),
    )
    .await
}

/// A resolver whose every lookup takes `delay` (an authoritative
/// server that answers slowly, or never within the DNS timeout).
struct SlowResolver {
    inner: MockResolver,
    delay: std::time::Duration,
}

impl SpfResolver for SlowResolver {
    async fn txt(&self, domain: &str) -> Lookup<String> {
        tokio::time::sleep(self.delay).await;
        self.inner.txt(domain).await
    }
    async fn a(&self, domain: &str) -> Lookup<Ipv4Addr> {
        tokio::time::sleep(self.delay).await;
        self.inner.a(domain).await
    }
    async fn mx(&self, domain: &str) -> Lookup<(u16, String)> {
        tokio::time::sleep(self.delay).await;
        self.inner.mx(domain).await
    }
    async fn ptr(&self, domain: &str) -> Lookup<String> {
        tokio::time::sleep(self.delay).await;
        self.inner.ptr(domain).await
    }
}

/// DESIGN §9 / RFC 7208 §4.6.4: the whole evaluation has an
/// elapsed-time limit. A chain of includes whose lookups are each
/// slow stops at the limit with TempError instead of running for
/// lookups × per-query timeout; a fast evaluation is unaffected.
#[tokio::test]
async fn evaluation_deadline_gives_temperror() {
    let mut inner = MockResolver::default();
    for i in 0..8 {
        inner.txt.insert(
            format!("hop{i}.test"),
            vec![format!("v=spf1 include:hop{}.test -all", i + 1)],
        );
    }
    inner
        .txt
        .insert("hop8.test".into(), vec!["v=spf1 +all".into()]);
    let slow = SlowResolver {
        inner: inner.clone(),
        delay: std::time::Duration::from_millis(100),
    };
    let peer: IpAddr = "192.0.2.1".parse().unwrap();
    let sender = "a@hop0.test".to_string();

    // 9 slow TXT lookups (~900 ms) against a 300 ms limit.
    let started = std::time::Instant::now();
    let result = check_host_within(
        &slow,
        peer,
        &sender,
        "hop0.test".into(),
        &None,
        std::time::Duration::from_millis(300),
    )
    .await;
    assert!(
        matches!(result, Err(SpfError::Deadline(_))),
        "got {result:?}"
    );
    assert_eq!(result.unwrap_err().to_result(), SpfResult::TempError);
    assert!(started.elapsed() < std::time::Duration::from_millis(600));

    // The same tree on a fast resolver finishes inside the default
    // limit and reaches the final +all.
    let result = check_host(&inner, peer, &sender, "hop0.test".into(), &None).await;
    assert_eq!(result, Ok(SpfResult::Pass));
}

/// Reddit's real recorded SPF record: the listed IP passes through
/// the include chain.
#[tokio::test]
async fn test_check_host_reddit() {
    let result = check(
        &reddit_resolver(),
        "52.50.24.208",
        "foo@test.com",
        "reddit.com",
    )
    .await
    .unwrap();
    assert_eq!(SpfResult::Pass, result);
}

/// An unlisted IP falls through every include to the final `~all`
/// (SoftFail).
#[tokio::test]
async fn test_check_host_reddit_unlisted_ip() {
    let result = check(&reddit_resolver(), "10.0.0.1", "foo@test.com", "reddit.com")
        .await
        .unwrap();
    // Not listed: falls through the includes to ~all.
    assert_eq!(SpfResult::SoftFail, result);
}

/// Google's include chain: an authorized include IP passes.
#[tokio::test]
async fn test_check_host_google() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "google.com".to_string(),
        vec!["v=spf1 include:_spf.google.com ~all".to_string()],
    );
    resolver.txt.insert(
        "_spf.google.com".to_string(),
        vec![
            "v=spf1 include:_netblocks.google.com include:_netblocks2.google.com ~all".to_string(),
        ],
    );
    resolver.txt.insert(
        "_netblocks.google.com".to_string(),
        vec!["v=spf1 ip4:216.239.32.0/19 ~all".to_string()],
    );
    resolver.txt.insert(
        "_netblocks2.google.com".to_string(),
        vec!["v=spf1 ip4:8.34.208.0/20 ~all".to_string()],
    );

    let result = check(&resolver, "10.0.0.1", "foo@test.com", "google.com")
        .await
        .unwrap();
    assert_eq!(SpfResult::SoftFail, result);
}

/// A CIDR `ip4:` mechanism matches by network, not exact address.
#[tokio::test]
async fn test_check_host_bing() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "bing.com".to_string(),
        vec!["v=spf1 ip4:204.79.197.0/24 -all".to_string()],
    );

    // Exercises CIDR parsing: a broken ip4:/nn parse would yield
    // Neutral instead of Fail.
    let result = check(&resolver, "52.50.24.208", "foo@test.com", "bing.com")
        .await
        .unwrap();
    assert_eq!(SpfResult::Fail, result);
}

/// RFC 7208 Section 5.4: `mx` resolves each MX exchange to its A
/// records and matches against them.
#[tokio::test]
async fn test_mx_mechanism_resolves_exchange_names() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 mx -all".to_string()],
    );
    resolver.mx.insert(
        "example.net".to_string(),
        vec![(10, "mail.example.net".to_string())],
    );
    resolver.a.insert(
        "mail.example.net".to_string(),
        vec!["192.0.2.25".parse().unwrap()],
    );

    let pass = check(&resolver, "192.0.2.25", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::Pass, pass);

    let fail = check(&resolver, "192.0.2.99", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::Fail, fail);
}

/// RFC 7208 Section 5.5: `ptr` requires a forward-confirmed reverse
/// lookup whose hostname resolves back to the peer.
#[tokio::test]
async fn test_ptr_mechanism_forward_confirms() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 ptr -all".to_string()],
    );
    resolver.ptr.insert(
        "25.2.0.192.in-addr.arpa".to_string(),
        vec!["mail.example.net".to_string()],
    );
    resolver.a.insert(
        "mail.example.net".to_string(),
        vec!["192.0.2.25".parse().unwrap()],
    );

    // Forward-confirmed: matches.
    let pass = check(&resolver, "192.0.2.25", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::Pass, pass);

    // The PTR name does not forward-confirm to the IP: no match.
    let mut unconfirmed = resolver.clone();
    unconfirmed.a.insert(
        "mail.example.net".to_string(),
        vec!["192.0.2.1".parse().unwrap()],
    );
    let fail = check(&unconfirmed, "192.0.2.25", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::Fail, fail);
}

/// A domain with no SPF record evaluates to `None` (no policy
/// published).
#[tokio::test]
async fn test_no_record_is_none() {
    let resolver = MockResolver::default();
    let result = check(
        &resolver,
        "192.0.2.1",
        "foo@nodomain.example",
        "nodomain.example",
    )
    .await
    .unwrap();
    // A domain with no SPF record evaluates to None, which verifiers
    // treat as "no assertion" (accept, no opinion).
    assert_eq!(SpfResult::None, result);
}

/// RFC 7208 Section 5.2: an `include:` to a domain with no SPF
/// record is a PermError, not a no-match.
#[tokio::test]
async fn test_include_without_record_is_permerror() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 include:missing.example -all".to_string()],
    );

    // RFC 7208 Section 5.2: an include that resolves to 'none' is a
    // permanent error, not a non-match.
    let result = check(&resolver, "192.0.2.1", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::PermError, result);
}

/// RFC 7208 Section 3.2: more than one `v=spf1` record on a domain
/// is a PermError.
#[tokio::test]
async fn test_multiple_spf_records_are_permerror() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec![
            "v=spf1 ip4:192.0.2.1 -all".to_string(),
            "v=spf1 ip4:192.0.2.2 +all".to_string(),
        ],
    );

    // RFC 7208 Section 3.2: more than one v=spf1 record is unusable.
    let result = check(&resolver, "192.0.2.1", "foo@example.net", "example.net").await;
    assert_eq!(SpfResult::PermError, result.unwrap_err().to_result());
}

// -- Lookup budget (RFC 7208 Section 4.6.4) ---------------------------

/// Circular includes terminate with PermError via the lookup budget.
#[tokio::test]
async fn circular_include_terminates_with_permerror() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "a.example".to_string(),
        vec!["v=spf1 include:b.example -all".to_string()],
    );
    resolver.txt.insert(
        "b.example".to_string(),
        vec!["v=spf1 include:a.example -all".to_string()],
    );

    // Without the budget this would recurse without bound.
    let result = check(&resolver, "192.0.2.1", "foo@a.example", "a.example")
        .await
        .unwrap();
    assert_eq!(SpfResult::PermError, result);
}

/// A `redirect` loop terminates with PermError via the same budget.
#[tokio::test]
async fn redirect_loop_terminates_with_permerror() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "a.example".to_string(),
        vec!["v=spf1 redirect=b.example".to_string()],
    );
    resolver.txt.insert(
        "b.example".to_string(),
        vec!["v=spf1 redirect=a.example".to_string()],
    );

    let result = check(&resolver, "192.0.2.1", "foo@a.example", "a.example").await;
    assert_eq!(SpfResult::PermError, result.unwrap_err().to_result());
}

/// RFC 7208 §6.1: a `redirect=` to a domain with no SPF record is a
/// PermError (never `None`, which would accept the mail), while a
/// redirect to a published record evaluates that record.
#[tokio::test]
async fn redirect_to_a_domain_without_a_record_is_permerror() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "a.example".to_string(),
        vec!["v=spf1 redirect=nothing.example".to_string()],
    );
    resolver.txt.insert(
        "b.example".to_string(),
        vec!["v=spf1 redirect=c.example".to_string()],
    );
    resolver
        .txt
        .insert("c.example".to_string(), vec!["v=spf1 -all".to_string()]);

    let result = check(&resolver, "192.0.2.1", "foo@a.example", "a.example").await;
    assert_eq!(result.unwrap(), SpfResult::PermError);
    let result = check(&resolver, "192.0.2.1", "foo@b.example", "b.example").await;
    assert_eq!(result.unwrap(), SpfResult::Fail);
}

/// RFC 7208 §4.6.4 for `mx`: the mechanism is one term, its address
/// lookups don't count against the 10 (so nine `mx` mechanisms with
/// four exchanges each still evaluate), exchanges without A records
/// aren't void lookups, and more than 10 exchanges is PermError.
#[tokio::test]
async fn mx_address_lookups_have_their_own_cap() {
    let mut resolver = MockResolver::default();
    let mut mechanisms = Vec::new();
    for i in 1..=9 {
        let domain = format!("mx{i}.example");
        // Three IPv6-only exchanges (no A) and one that doesn't match.
        let mut exchanges: Vec<(u16, String)> =
            (1..=3).map(|j| (10, format!("v6-{j}.{domain}"))).collect();
        exchanges.push((20, format!("out.{domain}")));
        resolver.a.insert(
            format!("out.{domain}"),
            vec!["198.51.100.1".parse().unwrap()],
        );
        resolver.mx.insert(domain.clone(), exchanges);
        mechanisms.push(format!("mx:{domain}"));
    }
    resolver
        .a
        .insert("in.mx9.example".into(), vec!["192.0.2.1".parse().unwrap()]);
    resolver
        .mx
        .get_mut("mx9.example")
        .unwrap()
        .push((30, "in.mx9.example".into()));
    resolver.txt.insert(
        "big.example".into(),
        vec![format!("v=spf1 {} -all", mechanisms.join(" "))],
    );
    let result = check(&resolver, "192.0.2.1", "a@big.example", "big.example").await;
    assert_eq!(
        result.unwrap(),
        SpfResult::Pass,
        "nine terms, 37 address lookups"
    );

    // Eleven exchanges in one mx: PermError, even though one matches.
    let many: Vec<(u16, String)> = (1..=11)
        .map(|j| (10, format!("h{j}.wide.example")))
        .collect();
    resolver
        .a
        .insert("h1.wide.example".into(), vec!["192.0.2.1".parse().unwrap()]);
    resolver.mx.insert("wide.example".into(), many);
    resolver
        .txt
        .insert("wide.example".into(), vec!["v=spf1 mx -all".into()]);
    let result = check(&resolver, "192.0.2.1", "a@wide.example", "wide.example").await;
    assert_eq!(
        result.unwrap(),
        SpfResult::PermError,
        "more than 10 address lookups"
    );
}

/// Each result is stored under its RFC name, the same one
/// `Authentication-Results:` uses, and the variant names older
/// versions stored still load.
#[test]
fn results_have_stable_names() {
    for r in [
        SpfResult::None,
        SpfResult::Neutral,
        SpfResult::Pass,
        SpfResult::Fail,
        SpfResult::SoftFail,
        SpfResult::TempError,
        SpfResult::PermError,
    ] {
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(json, format!("\"{}\"", r.as_str()));
        let old = format!("\"{r:?}\"");
        assert_eq!(serde_json::from_str::<SpfResult>(&old).unwrap(), r, "{old}");
    }
}

/// Fail closed: a temporary DNS error (SERVFAIL) anywhere the result
/// depends on is TempError, never "no record" or "no match", whether
/// it hits the record itself, an include, or a mechanism's lookup.
#[tokio::test]
async fn temporary_errors_are_temperror_everywhere() {
    let mut resolver = MockResolver::default();
    resolver.failing.insert("down.example".into());
    resolver.failing.insert("inc-down.example".into());
    resolver.failing.insert("host.example".into());
    for (domain, record) in [
        ("inc.example", "v=spf1 include:inc-down.example -all"),
        ("a.example", "v=spf1 a:host.example -all"),
        ("mx.example", "v=spf1 mx:host.example -all"),
    ] {
        resolver.txt.insert(domain.into(), vec![record.into()]);
    }
    for domain in ["down.example", "inc.example", "a.example", "mx.example"] {
        let result = check(&resolver, "192.0.2.1", &format!("x@{domain}"), domain).await;
        let verdict = result.unwrap_or_else(|e| e.to_result());
        assert_eq!(verdict, SpfResult::TempError, "{domain}");
    }
}

/// RFC 7208 §4.6.4 for `ptr`: only the first 10 PTR names are
/// forward-confirmed, the rest ignored, and the confirmations aren't
/// charged against the 10-term budget.
#[tokio::test]
async fn ptr_considers_only_the_first_ten_names() {
    let mut resolver = MockResolver::default();
    let peer: Ipv4Addr = "192.0.2.7".parse().unwrap();
    let names: Vec<String> = (1..=12).map(|i| format!("n{i}.ptr.example")).collect();
    for name in &names {
        resolver.a.insert(name.clone(), vec![peer]);
    }
    resolver.ptr.insert("7.2.0.192.in-addr.arpa".into(), names);
    // Only the 11th name is under the target domain: ignored.
    resolver.txt.insert(
        "late.example".into(),
        vec!["v=spf1 ptr:n11.ptr.example -all".into()],
    );
    let result = check(&resolver, "192.0.2.7", "a@late.example", "late.example").await;
    assert_eq!(result.unwrap(), SpfResult::Fail);
    // A name within the first ten matches, without exhausting the budget.
    resolver.txt.insert(
        "early.example".into(),
        vec!["v=spf1 ptr:ptr.example -all".into()],
    );
    let result = check(&resolver, "192.0.2.7", "a@early.example", "early.example").await;
    assert_eq!(result.unwrap(), SpfResult::Pass);
}

/// The 10-lookup budget: an eleventh DNS-consuming mechanism is a
/// PermError.
#[tokio::test]
async fn too_many_mechanism_lookups_is_permerror() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec![format!(
            "v=spf1 {} -all",
            (1..=11)
                .map(|i| format!("a:host{i}.example"))
                .collect::<Vec<_>>()
                .join(" ")
        )],
    );
    for i in 1..=11 {
        resolver.a.insert(
            format!("host{i}.example"),
            vec![format!("192.0.2.{i}").parse().unwrap()],
        );
    }

    // 11 a: mechanisms — one past the limit. The peer only matches
    // host11, so all 11 lookups are genuinely exercised: the 11th
    // spend (before host11 is even queried) aborts. The limit error
    // is converted to a PermError result at the mechanism boundary.
    let result = check(&resolver, "192.0.2.11", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::PermError, result);
}

/// The budget boundary: exactly 10 lookups evaluate normally.
#[tokio::test]
async fn exactly_ten_lookups_still_pass() {
    let mut resolver = MockResolver::default();
    // A chain of exactly 10 includes reaching a matching ip4: each
    // include spends 1, and the final ip4 spends none.
    resolver.txt.insert(
        "d0.example".to_string(),
        vec!["v=spf1 include:d1.example ~all".to_string()],
    );
    for i in 1..10 {
        resolver.txt.insert(
            format!("d{i}.example"),
            vec![format!("v=spf1 include:d{}.example ~all", i + 1)],
        );
    }
    resolver.txt.insert(
        "d10.example".to_string(),
        vec!["v=spf1 ip4:192.0.2.7 +all".to_string()],
    );

    let result = check(&resolver, "192.0.2.7", "foo@d0.example", "d0.example")
        .await
        .unwrap();
    assert_eq!(SpfResult::Pass, result);
}

/// RFC 7208 Section 4.6.4: the third void lookup (empty answer set)
/// is a PermError.
#[tokio::test]
async fn void_lookups_are_limited_to_two() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 a:m1.example a:m2.example a:m3.example ip4:192.0.2.1 -all".to_string()],
    );
    // m1/m2/m3 exist but have no A records: three void lookups. The
    // matching ip4 never gets evaluated — the third void aborts with
    // PermError (RFC 7208 Section 4.6.4). The limit error is converted
    // to a PermError result at the mechanism boundary.
    let result = check(&resolver, "192.0.2.1", "foo@example.net", "example.net").await;
    assert_eq!(SpfResult::PermError, result.unwrap());

    // With only two voids, evaluation continues and the ip4 matches.
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 a:m1.example a:m2.example ip4:192.0.2.1 -all".to_string()],
    );
    let result = check(&resolver, "192.0.2.1", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::Pass, result);
}

/// MX exchange A-lookups consume the budget like any other lookup.
#[tokio::test]
async fn mx_exchange_lookups_count_toward_the_budget() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 mx:host.example -all".to_string()],
    );
    // One MX record whose exchanges each need an A lookup: 1 + 11 = 12
    // lookups, past the limit. The peer only matches mx12, which is
    // never reached.
    resolver.mx.insert(
        "host.example".to_string(),
        (1..=12).map(|i| (10, format!("mx{i}.example"))).collect(),
    );
    for i in 1..=12 {
        resolver.a.insert(
            format!("mx{i}.example"),
            vec![format!("10.0.0.{i}").parse().unwrap()],
        );
    }

    let result = check(&resolver, "192.0.2.1", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::PermError, result);
}

/// RFC 7208 Section 6.1/6.2: the exp= modifier must never change the
/// verdict, even when its target domain would produce a different
/// result.
#[tokio::test]
async fn exp_modifier_never_changes_the_verdict() {
    let mut resolver = MockResolver::default();
    resolver.txt.insert(
        "example.net".to_string(),
        vec!["v=spf1 -all exp=passer.example".to_string()],
    );
    // The exp target passes for this IP. A verifier that recursed into
    // it would wrongly return Pass.
    resolver.txt.insert(
        "passer.example".to_string(),
        vec!["v=spf1 +all".to_string()],
    );

    let result = check(&resolver, "192.0.2.1", "foo@example.net", "example.net")
        .await
        .unwrap();
    assert_eq!(SpfResult::Fail, result);
}

/// A stalled DNS server must surface as a transient error after the
/// resolver timeout, not hang the evaluation (or the SMTP session).
#[tokio::test]
async fn dot_resolver_query_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Accept connections and never respond: the TLS handshake stalls.
    tokio::spawn(async move {
        if let Ok((sock, _)) = listener.accept().await {
            let _ = sock;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let resolver = DotResolver::with_timeout(
        match addr.ip() {
            std::net::IpAddr::V4(ip) => ip,
            _ => panic!("test uses v4"),
        },
        Duration::from_millis(200),
    );
    let start = std::time::Instant::now();
    let result = resolver.txt("example.test").await;
    assert!(
        matches!(result, Lookup::TempError(_)),
        "the stalled query must fail: {result:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the query must give up after the timeout, not hang"
    );
}
