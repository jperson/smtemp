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
