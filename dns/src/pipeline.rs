//! One pipelined DNS-over-TLS connection: queries matched to replies by
//! transaction ID, with separate read and write tasks.

use super::*;

/// Default number of pipelined DoT connections per [`DnsClient`].
pub const DEFAULT_CONNECTIONS: usize = 2;

/// Upper bound on [`DnsClient::with_connections`].
pub const MAX_CONNECTIONS: usize = 16;

/// Default limit on queries in flight on one connection
/// ([`DnsClient::with_max_in_flight`]); below the per-connection limits
/// common public resolvers enforce.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 64;

/// What a waiting query receives from its connection.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// The validated response to this query.
    Response(DnsMessage),
    /// The connection failed before answering; the query may retry on a
    /// new connection.
    Failed(String),
}

/// One query waiting for its response on a pipelined connection.
#[derive(Debug)]
pub(crate) struct PendingQuery {
    /// Unique per submission, so a cancelled query's cleanup can never
    /// remove a later query that reused the same transaction ID.
    token: u64,
    /// The query as sent, for validating the response (question echo).
    query: DnsMessage,
    /// Where the response (or the connection failure) is delivered.
    reply: oneshot::Sender<Outcome>,
}

/// The in-flight table of one connection.
#[derive(Debug, Default)]
pub(crate) struct PendingTable {
    /// Waiting queries by transaction ID (unique among those in flight).
    pub(crate) queries: HashMap<u16, PendingQuery>,
    /// Set once the connection has failed or closed: no new submissions.
    closed: bool,
}

/// State shared between one connection's handle, its reader task, and
/// its writer task.
#[derive(Debug)]
pub(crate) struct Shared {
    /// The connection's in-flight queries.
    pub(crate) table: Mutex<PendingTable>,
    /// The owning client's metrics.
    stats: Arc<DnsStats>,
}

impl Shared {
    /// Mark the connection closed and fail every waiting query with
    /// `reason` (they retry once on a new connection). Idempotent.
    fn fail_all(&self, reason: &str) {
        let drained: Vec<PendingQuery> = {
            let mut table = lock(&self.table);
            table.closed = true;
            table.queries.drain().map(|(_, p)| p).collect()
        };
        for pending in drained {
            let _ = pending.reply.send(Outcome::Failed(reason.to_string()));
        }
    }

    /// Deliver `resp` to the query waiting on its transaction ID.
    ///
    /// A response whose ID matches nothing in flight is a late reply to a
    /// query that already timed out or was cancelled: it is counted and
    /// discarded, and the connection stays usable.
    ///
    /// # Errors
    ///
    /// The response matches an ID but fails validation (question echo,
    /// QR, EDNS0 conformance): the waiter is failed, and since the
    /// resolver's view of this connection can no longer be trusted, the
    /// caller tears the connection down.
    fn complete(&self, resp: DnsMessage) -> Result<()> {
        let pending = lock(&self.table)
            .queries
            .remove(&resp.header.transaction_id);
        let Some(pending) = pending else {
            self.stats.late_replies.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        if let Err(e) =
            validate_response(&pending.query, &resp).and_then(|()| resp.edns0().map(drop))
        {
            let _ = pending.reply.send(Outcome::Failed(e.to_string()));
            return Err(e);
        }
        let _ = pending.reply.send(Outcome::Response(resp));
        Ok(())
    }
}

/// Removes its query from the in-flight table when dropped — whether the
/// query got its answer, timed out, or its future was cancelled — so
/// abandoned queries never leak table entries.
pub(crate) struct PendingGuard {
    /// The connection's shared state.
    shared: Arc<Shared>,
    /// The query's transaction ID.
    id: u16,
    /// The query's submission token; only an entry with this token is
    /// removed.
    token: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        let mut table = lock(&self.shared.table);
        if table
            .queries
            .get(&self.id)
            .is_some_and(|p| p.token == self.token)
        {
            table.queries.remove(&self.id);
        }
    }
}

/// One pipelined DNS-over-TLS connection (RFC 7766 §6.2.1.1, RFC 7858
/// §3.4): many queries in flight at once, replies matched by
/// transaction ID and question echo, in whatever order the resolver
/// sends them.
///
/// A reader task owns the read half and a writer task owns the write
/// half. Queries hand whole frames to the writer over a channel, so a
/// query cancelled mid-send can never leave a partial frame on the wire.
/// Dropping the handle (when it is replaced in its slot and the last
/// query using it finishes) aborts both tasks and closes the connection.
#[derive(Debug)]
pub(crate) struct Pipeline {
    /// State shared with the reader and writer tasks.
    pub(crate) shared: Arc<Shared>,
    /// Length-prefixed query frames for the writer task.
    outbound: mpsc::UnboundedSender<Vec<u8>>,
    /// The reader task ([`read_loop`]).
    reader: JoinHandle<()>,
    /// The writer task ([`write_loop`]).
    writer: JoinHandle<()>,
}

impl Pipeline {
    /// Start the reader and writer tasks on the established connection
    /// `stream`, counting into `stats`.
    pub(crate) fn start(stream: DotStream, stats: Arc<DnsStats>) -> Self {
        let (read_half, write_half) = tokio::io::split(stream);
        let shared = Arc::new(Shared {
            table: Mutex::new(PendingTable::default()),
            stats,
        });
        let (outbound, frames) = mpsc::unbounded_channel();
        let reader = tokio::spawn(read_loop(read_half, Arc::clone(&shared)));
        let writer = tokio::spawn(write_loop(write_half, frames, Arc::clone(&shared)));
        Pipeline {
            shared,
            outbound,
            reader,
            writer,
        }
    }

    /// Whether the connection has failed or been closed by the resolver.
    pub(crate) fn is_closed(&self) -> bool {
        lock(&self.shared.table).closed
    }

    /// Queue one query for `domain`/`qtype` (class IN) on this connection,
    /// registered under the submission `token`.
    ///
    /// Returns `Ok(Some((reply, guard)))` once the query is registered and
    /// handed to the writer (keep `guard` alive while waiting), `Ok(None)`
    /// if the connection is already closed (retry on a new one), and
    /// `Err` only if the query cannot be encoded.
    pub(crate) fn submit(
        &self,
        domain: &str,
        qtype: u16,
        token: u64,
    ) -> Result<Option<(oneshot::Receiver<Outcome>, PendingGuard)>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let frame;
        let id;
        {
            let mut table = lock(&self.shared.table);
            if table.closed {
                return Ok(None);
            }
            id = free_transaction_id(&table.queries);
            let query = DnsMessage::new(
                id,
                vec![DnsQuestion {
                    name: Label::new(domain.to_string()),
                    record_type: qtype,
                    record_class: 0x01,
                }],
            );
            let bytes = query.to_vec()?;
            let len = u16::try_from(bytes.len()).context("DNS query too large")?;
            let mut buf = Vec::with_capacity(bytes.len() + 2);
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(&bytes);
            frame = buf;
            table.queries.insert(
                id,
                PendingQuery {
                    token,
                    query,
                    reply: reply_tx,
                },
            );
        }
        let guard = PendingGuard {
            shared: Arc::clone(&self.shared),
            id,
            token,
        };
        if self.outbound.send(frame).is_err() {
            // The writer is gone: the connection is dead. Dropping the
            // guard unregisters the query.
            self.shared.fail_all("DNS connection writer stopped");
            return Ok(None);
        }
        Ok(Some((reply_rx, guard)))
    }
}

impl Drop for Pipeline {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

/// Returns a random transaction ID not among `in_flight` on this
/// connection.
/// IDs stay unpredictable (RFC 5452 hygiene, though TLS already
/// authenticates the channel); the table holds at most the in-flight
/// limit, so a free ID is found almost immediately.
fn free_transaction_id(in_flight: &HashMap<u16, PendingQuery>) -> u16 {
    loop {
        let id: u16 = rand::random();
        if !in_flight.contains_key(&id) {
            return id;
        }
    }
}

/// The reader task: deliver each response to its waiter until the
/// connection ends. A resolver-side close is seen here as EOF straight
/// away, so the next query reconnects instead of first failing on a dead
/// stream. Any end — EOF, I/O error, malformed frame, or a response that
/// fails validation — closes the connection and fails every waiter.
async fn read_loop(mut read_half: ReadHalf<DotStream>, shared: Arc<Shared>) {
    let reason = loop {
        let len = match read_half.read_u16().await {
            Ok(len) => len,
            Err(_) => break "DNS connection closed by resolver".to_string(),
        };
        let mut buf = vec![0; usize::from(len)];
        if read_half.read_exact(&mut buf).await.is_err() {
            break "DNS connection closed mid-response".to_string();
        }
        let resp = match DnsMessage::from_bytes(&buf) {
            Ok((_, resp)) => resp,
            Err(e) => break format!("malformed DNS response: {e}"),
        };
        if let Err(e) = shared.complete(resp) {
            break format!("invalid DNS response: {e}");
        }
    };
    shared.fail_all(&reason);
}

/// The writer task: write queued query frames, batching whatever is
/// already queued before each flush. A write failure closes the
/// connection and fails every waiter.
async fn write_loop(
    mut write_half: WriteHalf<DotStream>,
    mut frames: mpsc::UnboundedReceiver<Vec<u8>>,
    shared: Arc<Shared>,
) {
    while let Some(frame) = frames.recv().await {
        let mut result = write_half.write_all(&frame).await;
        while result.is_ok() {
            match frames.try_recv() {
                Ok(next) => result = write_half.write_all(&next).await,
                Err(_) => break,
            }
        }
        if result.is_ok() {
            result = write_half.flush().await;
        }
        if result.is_err() {
            shared.fail_all("write to DNS resolver failed");
            return;
        }
    }
}
#[cfg(test)]
mod tests {
    use crate::*;

    /// A pipelining-capable mock DoT resolver.
    struct Mock {
        addr: std::net::SocketAddr,
        cert: rustls_pki_types::CertificateDer<'static>,
        conns: Arc<std::sync::atomic::AtomicU32>,
        queries: Arc<std::sync::atomic::AtomicU32>,
    }

    /// How the mock answers.
    #[derive(Clone, Copy)]
    enum MockMode {
        /// Every query is answered concurrently after `delay_for(name)`,
        /// so replies come back in completion order, not query order.
        Concurrent(fn(&str) -> Duration),
        /// Like `Concurrent` (no delay), except the first connection
        /// reads this many queries and then closes without answering.
        CloseFirstAfter(u32),
        /// Read this many queries, then answer them all in reverse order
        /// in a single write (several replies arrive in one read).
        ReverseBatch(usize),
    }

    /// A response to `query`: one A record (192.0.2.1) with TTL 0, so
    /// nothing is cached and repeated names reach the mock.
    fn mock_answer(query: &DnsMessage) -> Vec<u8> {
        let mut resp = DnsMessage::new(query.header.transaction_id, query.questions.clone());
        resp.header.qr = 1;
        resp.answers.push(DnsResourceRecord {
            name: Label::new(String::new()),
            record_type: 1,
            record_class: 1,
            ttl: 0,
            rdlength: 4,
            rdata: QType::A("192.0.2.1".parse().unwrap()),
        });
        let bytes = resp.to_vec().unwrap();
        let mut frame = (bytes.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&bytes);
        frame
    }

    async fn spawn_mock(mode: MockMode) -> Mock {
        use std::sync::atomic::{AtomicU32, Ordering};

        let (acceptor, cert_der) = testing::self_signed_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicU32::new(0));
        let queries = Arc::new(AtomicU32::new(0));

        let (conns_task, queries_task) = (Arc::clone(&conns), Arc::clone(&queries));
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let conn_number = conns_task.fetch_add(1, Ordering::SeqCst) + 1;
                let acceptor = acceptor.clone();
                let queries = Arc::clone(&queries_task);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    let (mut rd, mut wr) = tokio::io::split(tls);
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let writer = tokio::spawn(async move {
                        while let Some(frame) = rx.recv().await {
                            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                                return;
                            }
                        }
                    });
                    let mut batch: Vec<DnsMessage> = Vec::new();
                    let mut read_on_conn = 0u32;
                    while let Ok(len) = rd.read_u16().await {
                        let mut buf = vec![0; usize::from(len)];
                        if rd.read_exact(&mut buf).await.is_err() {
                            break;
                        }
                        let Ok((_, query)) = DnsMessage::from_bytes(&buf) else {
                            break;
                        };
                        queries.fetch_add(1, Ordering::SeqCst);
                        read_on_conn += 1;
                        match mode {
                            MockMode::Concurrent(delay_for) => {
                                let name = String::from(&query.questions[0].name);
                                let tx = tx.clone();
                                tokio::spawn(async move {
                                    tokio::time::sleep(delay_for(&name)).await;
                                    let _ = tx.send(mock_answer(&query));
                                });
                            }
                            MockMode::CloseFirstAfter(n) => {
                                if conn_number == 1 {
                                    if read_on_conn >= n {
                                        // Close with every query unanswered.
                                        writer.abort();
                                        return;
                                    }
                                } else {
                                    let _ = tx.send(mock_answer(&query));
                                }
                            }
                            MockMode::ReverseBatch(n) => {
                                batch.push(query);
                                if batch.len() == n {
                                    let mut all = Vec::new();
                                    for q in batch.drain(..).rev() {
                                        all.extend(mock_answer(&q));
                                    }
                                    let _ = tx.send(all);
                                }
                            }
                        }
                    }
                });
            }
        });
        Mock {
            addr,
            cert: cert_der,
            conns,
            queries,
        }
    }

    /// A client trusting `mock`'s certificate and dialing its port.
    fn mock_client(mock: &Mock, timeout: Duration) -> DnsClient {
        let mut roots = tokio_rustls::rustls::RootCertStore::empty();
        roots.add(mock.cert.clone()).unwrap();
        let config = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        DnsClient::with_config(
            "127.0.0.1".parse().unwrap(),
            config,
            timeout,
            Some(format!("127.0.0.1:{}", mock.addr.port())),
        )
    }

    /// Names starting with "slow" answer after 1.5 s; "late" after 800 ms.
    fn slow_names(name: &str) -> Duration {
        if name.starts_with("slow") {
            Duration::from_millis(1500)
        } else if name.starts_with("late") {
            Duration::from_millis(800)
        } else {
            Duration::ZERO
        }
    }

    /// Several queries on ONE connection; the resolver answers them in
    /// reverse order, all in a single write. Every query gets its own
    /// answer (matched by ID and question), on one connection.
    #[tokio::test]
    async fn out_of_order_replies_in_one_read_are_matched() {
        let mock = spawn_mock(MockMode::ReverseBatch(3)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let mut tasks = Vec::new();
        for name in ["one.test", "two.test", "three.test"] {
            let client = Arc::clone(&client);
            tasks.push(tokio::spawn(async move {
                let resp = client.query(name, 1).await.unwrap();
                String::from(&resp.questions[0].name)
            }));
        }
        for (task, name) in tasks
            .into_iter()
            .zip(["one.test", "two.test", "three.test"])
        {
            assert_eq!(task.await.unwrap(), name, "each query gets its own answer");
        }
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(
            mock.conns.load(SeqCst),
            1,
            "all three shared one connection"
        );
        assert_eq!(client.stats().exchanges_ok, 3);
    }

    /// With a single connection, a fast query sent while a slow one is
    /// pending completes first (it is not queued behind it).
    #[tokio::test]
    async fn fast_query_overtakes_slow_one_on_the_same_connection() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let slow = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.query("slow.test", 1).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fast query waited {:?}",
            started.elapsed()
        );
        slow.await.unwrap().unwrap();
        use std::sync::atomic::Ordering::SeqCst;
        assert_eq!(mock.conns.load(SeqCst), 1);
        assert_eq!(client.stats().peak_in_flight, 2);
    }

    /// A query that times out abandons its ID; the connection stays up,
    /// the next query uses it, and the late reply is discarded.
    #[tokio::test]
    async fn timeout_keeps_the_connection_and_discards_the_late_reply() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = mock_client(&mock, Duration::from_millis(300)).with_connections(1);

        let err = client.query("late.test", 1).await.unwrap_err();
        assert_eq!(err, QueryError::TimedOut);
        client.query("fast.test", 1).await.unwrap();

        // The late reply arrives ~800 ms after it was sent.
        tokio::time::sleep(Duration::from_millis(700)).await;
        client.query("fast2.test", 1).await.unwrap();

        use std::sync::atomic::Ordering::SeqCst;
        let stats = client.stats();
        assert_eq!(
            mock.conns.load(SeqCst),
            1,
            "the timeout did not cost a reconnect"
        );
        assert_eq!(stats.connects, 1);
        assert_eq!(stats.timeouts, 1);
        assert_eq!(stats.late_replies, 1);
        assert_eq!(stats.exchange_errors, 0);
        assert_eq!(stats.exchanges_ok, 2);
    }

    /// The resolver closes a connection with several queries pending:
    /// every waiter fails and retries once on a new connection, and all
    /// of them succeed.
    #[tokio::test]
    async fn connection_close_retries_every_pending_query() {
        let mock = spawn_mock(MockMode::CloseFirstAfter(3)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let mut tasks = Vec::new();
        for name in ["a.test", "b.test", "c.test"] {
            let client = Arc::clone(&client);
            tasks.push(tokio::spawn(async move { client.query(name, 1).await }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        use std::sync::atomic::Ordering::SeqCst;
        let stats = client.stats();
        assert_eq!(mock.conns.load(SeqCst), 2);
        assert_eq!(mock.queries.load(SeqCst), 6, "3 unanswered + 3 retried");
        assert_eq!(stats.exchange_errors, 3);
        assert_eq!(stats.exchanges_ok, 3);
    }

    /// Back-pressure: with every connection at its in-flight limit, a
    /// further query waits for capacity (and is counted as a wait)
    /// instead of exceeding the limit.
    #[tokio::test]
    async fn in_flight_limit_applies_back_pressure() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(
            mock_client(&mock, Duration::from_secs(5))
                .with_connections(1)
                .with_max_in_flight(2),
        );
        let mut slow = Vec::new();
        for i in 0..2 {
            let client = Arc::clone(&client);
            slow.push(tokio::spawn(async move {
                client.query(&format!("slow{i}.test"), 1).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.stats().in_flight, 2);

        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(1000),
            "the third query should wait for capacity, waited {waited:?}"
        );
        for task in slow {
            task.await.unwrap().unwrap();
        }
        let stats = client.stats();
        assert_eq!(stats.waits, 1);
        assert_eq!(stats.peak_in_flight, 2, "the limit was never exceeded");
        assert_eq!(stats.waiting, 0);
    }

    /// A cancelled query frees its capacity, its slot load, and its
    /// in-flight table entry; its eventual reply is discarded as late.
    #[tokio::test]
    async fn cancelled_query_frees_its_in_flight_entry() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)).with_connections(1));
        let cancelled = tokio::spawn({
            let client = Arc::clone(&client);
            async move { client.query("slow.test", 1).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(client.stats().in_flight, 1);
        cancelled.abort();
        let _ = cancelled.await;

        let stats = client.stats();
        assert_eq!(stats.in_flight, 0);
        assert_eq!(client.slots[0].load.load(Ordering::Relaxed), 0);
        let pipeline = client.slots[0].conn.lock().await.clone().unwrap();
        assert!(lock(&pipeline.shared.table).queries.is_empty());
        assert_eq!(
            client.capacity.available_permits(),
            client.max_in_flight(),
            "capacity returned"
        );

        // The slow reply still arrives and is discarded; the connection
        // stays usable.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        client.query("fast.test", 1).await.unwrap();
        assert_eq!(client.stats().late_replies, 1);
        assert!(!pipeline.is_closed());
    }

    /// 20 slow lookups in flight leave a fast lookup unaffected at the
    /// default configuration. (A connection pool without pipelining fails
    /// this: a handful of slow lookups would stall every other one.)
    #[tokio::test]
    async fn many_slow_lookups_do_not_stall_others() {
        let mock = spawn_mock(MockMode::Concurrent(slow_names)).await;
        let client = Arc::new(mock_client(&mock, Duration::from_secs(5)));
        let mut slow = Vec::new();
        for i in 0..20 {
            let client = Arc::clone(&client);
            slow.push(tokio::spawn(async move {
                client.query(&format!("slow{i}.test"), 1).await
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(client.stats().in_flight, 20);

        let started = Instant::now();
        client.query("fast.test", 1).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fast lookup waited {:?} behind 20 slow ones",
            started.elapsed()
        );
        for task in slow {
            task.await.unwrap().unwrap();
        }
        use std::sync::atomic::Ordering::SeqCst;
        assert!(mock.conns.load(SeqCst) <= DEFAULT_CONNECTIONS as u32);
        assert_eq!(client.stats().waits, 0);
    }
}
