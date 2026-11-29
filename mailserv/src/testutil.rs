//! Test helpers shared by the session and server tests: mock
//! DNS-over-TLS resolvers, a size-limited session configuration, and
//! reading SMTP replies.

use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt as _, BufReader};

use crate::session::{END_OF_DATA_DNS_DEADLINE, SessionConfig};
use crate::{authority, delivery, limit, spool};

/// A shutdown receiver that never signals: its sender is already
/// gone, so `shutdown_signal` stays pending (tests that aren't about
/// shutdown).
pub(crate) fn no_shutdown() -> tokio::sync::watch::Receiver<bool> {
    tokio::sync::watch::channel(false).1
}

/// Read one (possibly multiline) SMTP reply: lines until the
/// `NNN ` final line (a dash after the code continues it).
pub(crate) async fn read_reply<R>(reader: &mut BufReader<R>) -> Vec<String>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let done = line.len() < 4 || line.as_bytes()[3] == b' ';
        lines.push(line);
        if done {
            return lines;
        }
    }
}

pub(crate) use dns::testing::MockAnswer;

/// Start a local DNS-over-TLS resolver ([`dns::testing::MockDot`]) that
/// answers each query with `answer(name, qtype)`, so tests never depend on
/// the network.
///
/// Returns a client wired to it with the per-query timeout `timeout`.
pub(crate) async fn spawn_mock_resolver(
    answer: impl Fn(&str, u16) -> MockAnswer + Send + Sync + 'static,
    timeout: Duration,
) -> Arc<dns::DnsClient> {
    let mock =
        dns::testing::MockDot::spawn(move |q| answer(&String::from(&q.name), q.record_type)).await;
    Arc::new(mock.client(timeout))
}

/// A mock resolver for which every name is NXDOMAIN, as the `.test`
/// and `.example` domains the tests use are on the real DNS: SPF is
/// None, there are no DKIM keys and no DMARC policy.
pub(crate) async fn spawn_nxdomain_resolver() -> Arc<dns::DnsClient> {
    spawn_mock_resolver(|_, _| MockAnswer::Rcode(3), Duration::from_secs(5)).await
}

/// A mock resolver for hermetic DMARC tests: every `_dmarc.*` TXT
/// query is answered `v=DMARC1; p=reject`, everything else with an
/// empty NOERROR answer.
pub(crate) async fn spawn_mock_dmarc_resolver() -> Arc<dns::DnsClient> {
    spawn_mock_dmarc_resolver_with(0).await
}

/// Like [`spawn_mock_dmarc_resolver`], but `_dmarc.*` TXT queries get
/// `dmarc_rcode` (e.g. 2, SERVFAIL) with no answer when it is non-zero.
pub(crate) async fn spawn_mock_dmarc_resolver_with(dmarc_rcode: u8) -> Arc<dns::DnsClient> {
    spawn_mock_resolver(
        move |name, qtype| match (name.starts_with("_dmarc.") && qtype == 16, dmarc_rcode) {
            (true, 0) => MockAnswer::txt("v=DMARC1; p=reject"),
            (true, rcode) => MockAnswer::Rcode(rcode),
            (false, _) => MockAnswer::Rcode(0),
        },
        Duration::from_secs(5),
    )
    .await
}

/// A mock resolver that reads queries but never answers (an
/// authoritative server that never responds, as seen through the
/// resolver). The client's own per-query timeout is 30 s, so only the
/// end-of-data deadline can end a check against it.
pub(crate) async fn spawn_silent_resolver() -> Arc<dns::DnsClient> {
    spawn_mock_resolver(|_, _| MockAnswer::Silent, Duration::from_secs(30)).await
}

/// A session over a file authority with one size-limited domain
/// (`small.example`, 2 KiB) and one without a limit (`big.example`),
/// under a 1 MiB server limit. No DNS is used: SPF is skipped because
/// the tests set the envelope sender directly.
pub(crate) fn size_limit_session(dir: &std::path::Path) -> SessionConfig {
    let path = dir.join("authority.json");
    std::fs::write(
        &path,
        r#"{
            "version": 1,
            "domains": {
                "small.example": { "mode": "reject", "max-message-bytes": 2048 },
                "big.example": { "mode": "reject" }
            },
            "mailboxes": {
                "a@small.example": { "user": "a", "expires": null },
                "b@small.example": { "user": "b", "expires": null },
                "c@big.example": { "user": "c", "expires": null }
            }
        }"#,
    )
    .unwrap();
    SessionConfig {
        authority: Arc::new(authority::FileAuthority::open(&path).unwrap()),
        // A closed local port: these tests must never reach DNS.
        dns: Arc::new(dns::DnsClient::with_timeout(
            "127.0.0.1".parse().unwrap(),
            Duration::from_millis(200),
        )),
        ..test_session(Arc::new(dns::DnsClient::new("127.0.0.1".parse().unwrap())))
    }
}

/// The baseline session configuration for tests: server domain
/// `mail.test`, every local-part of `mail.test` accepted, a 1 MiB size
/// limit, DNS through `dns`, default limits, no deadline, and test doubles
/// sink: an in-memory spool and a sink that holds all mail. Tests override fields with struct-update syntax:
/// `SessionConfig { eod_dns_deadline: .., ..test_session(dns) }`.
pub(crate) fn test_session(dns: Arc<dns::DnsClient>) -> SessionConfig {
    SessionConfig {
        domain: "mail.test".to_string(),
        max_data: 1024 * 1024,
        auth: None,
        authority: Arc::new(authority::StaticAuthority::new(vec![
            "mail.test".to_string(),
        ])),
        dns,
        dns_limit: Arc::new(limit::DnsLimiter::new(
            limit::DEFAULT_DNS_PER_IP,
            limit::DNS_LIMIT_WAIT,
        )),
        eod_dns_deadline: END_OF_DATA_DNS_DEADLINE,
        shutdown: no_shutdown(),
        spool: Arc::new(MemorySpool::default()),
        sink: Arc::new(HoldingSink),
        deadline: None,
        fast_path: Arc::new(tokio::sync::Semaphore::new(16)),
        storage: Arc::new(crate::quota::StorageLimits::unlimited()),
        probing: Arc::new(limit::ProbeLimits::default()),
    }
}

/// A spool that keeps every written message in memory, for tests that
/// don't need durability (see [`spool::DiskSpool`] for that).
#[derive(Debug, Default)]
pub(crate) struct MemorySpool {
    messages: std::sync::Mutex<Vec<(spool::SpoolMeta, Vec<u8>)>>,
}

impl MemorySpool {
    /// The messages written and not removed, oldest first.
    pub(crate) fn messages(&self) -> Vec<(spool::SpoolMeta, Vec<u8>)> {
        crate::locks::lock(&self.messages).clone()
    }
}

impl spool::SpoolWriter for MemorySpool {
    fn name(&self) -> &str {
        "memory"
    }

    fn write(
        &self,
        mut meta: spool::SpoolMeta,
        payload: Vec<u8>,
    ) -> anyhow::Result<spool::StoredMessage> {
        if meta.queue_id.is_empty() {
            meta.queue_id = spool::new_queue_id();
        }
        let queue_id = meta.queue_id.clone();
        crate::locks::lock(&self.messages).push((meta, payload.clone()));
        Ok(spool::StoredMessage { queue_id, payload })
    }

    fn remove(&self, queue_id: &str) -> anyhow::Result<()> {
        crate::locks::lock(&self.messages).retain(|(m, _)| m.queue_id != queue_id);
        Ok(())
    }
}

/// A delivery sink that never delivers: every copy fails, so accepted
/// mail stays in the spool (as if the drain hadn't run yet). Every
/// mailbox is empty.
#[derive(Debug, Default)]
pub(crate) struct HoldingSink;

impl delivery::DeliverySink for HoldingSink {
    fn name(&self) -> &str {
        "null"
    }

    fn deliver(
        &self,
        _rcpt: &spool::SpoolRcpt,
        _queue_id: &str,
        _message: &[u8],
    ) -> anyhow::Result<()> {
        anyhow::bail!("held for the drain")
    }

    fn usage(&self, _mailbox: &str) -> anyhow::Result<u64> {
        Ok(0)
    }

    fn sweep_debris(&self, _now: u64, _min_age: Duration) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
}
