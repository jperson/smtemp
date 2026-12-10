//! Connection admission: the limits the accept loop applies before any
//! session work, so a refused connection costs almost nothing.
//!
//! A receive-only public MX is probed constantly: connection floods and
//! dictionary attacks all arrive as TCP connections. Besides the
//! server-wide connection cap, the [`ConnectionLimiter`] bounds each
//! source IP by
//!
//! - **concurrent connections** (a slowloris cannot hold unlimited
//!   sockets), and
//! - **new connections per fixed window** (connection churn is capped
//!   even if each connection is instant).
//!
//! A denied connection is answered with `421` (RFC 5321 §4.2.1: the
//! client SHOULD retry later) and closed, in a task of its own from a
//! small pool ([`spawn_refusal`], [`refuse`]), never in the accept loop.
//! Denied connections do not consume capacity.
//!
//! The fixed-window counter trades precision for simplicity and O(1)
//! state per IP. Past `CONNECTION_SWEEP_AT` tracked IPs, a new IP
//! first sweeps IPs with no active connections whose window has rolled
//! over (at most once per window, capped at `CONNECTION_SWEEP_EVERY`,
//! so churn cannot make every admission a full scan). Memory is
//! hard-capped at `CONNECTION_MAX_TRACKED` IPs: with the table full of
//! live entries a new IP is admitted untracked — subject only to the
//! server-wide connection cap — rather than growing the table with
//! attacker-chosen addresses.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

use crate::config::ServerConfig;

/// The accept loop's connection limits, applied before any session work.
pub(crate) struct Admission {
    /// Per-IP concurrency and connection-rate budgets.
    pub(crate) limiter: Arc<ConnectionLimiter>,
    /// The server-wide connection cap (one permit per session).
    pub(crate) global_capacity: Arc<tokio::sync::Semaphore>,
    /// The pool of refusal tasks.
    pub(crate) refuse_capacity: Arc<tokio::sync::Semaphore>,
}

impl Admission {
    /// The limits `config` sets.
    pub(crate) fn new(config: &ServerConfig) -> Self {
        Admission {
            limiter: Arc::new(ConnectionLimiter::new(
                config.max_conn_per_ip,
                config.max_conn_rate_per_ip,
                Duration::from_secs(60),
            )),
            global_capacity: Arc::new(tokio::sync::Semaphore::new(config.max_connections as usize)),
            // Refusals must never run inline in the accept loop: each can
            // take up to ~2.5 s (the courtesy write + drain), so an
            // attacker holding the connection budgets could stall every
            // subsequent accept and starve legitimate senders almost for
            // free. Refusals run in spawned tasks, capped by this small
            // permit pool; when it is exhausted the socket is simply
            // closed.
            refuse_capacity: Arc::new(tokio::sync::Semaphore::new(32)),
        }
    }
}

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitReason {
    /// The IP already holds the maximum number of concurrent
    /// connections.
    TooManyConcurrent,
    /// The IP exceeded the new-connection budget for the current
    /// window.
    RateLimited,
}

impl LimitReason {
    /// Returns the SMTP reply for the refusal: a `421`, inviting the
    /// client to retry later.
    pub fn reply(&self) -> smtp::Reply {
        match self {
            LimitReason::TooManyConcurrent => smtp::Reply::new(
                421,
                "4.7.0 Too many concurrent connections from your address; try again later",
            ),
            LimitReason::RateLimited => smtp::Reply::new(
                421,
                "4.7.0 Too many connections from your address; try again later",
            ),
        }
    }
}

/// The `421` for a connection refused because the server is at capacity.
pub(crate) const SERVER_BUSY: smtp::Reply =
    smtp::Reply::new(421, "4.7.0 Service not available, try again later");

/// Per-IP bookkeeping: active connection count plus the fixed-window
/// admission counter.
#[derive(Debug)]
struct Entry {
    /// Connections from this IP currently admitted and not released.
    active: u32,
    /// When the current fixed window began.
    window_start: Instant,
    /// Connections admitted since `window_start`.
    window_count: u32,
}

/// Past this many tracked IPs, admitting a new one first drops the IPs
/// with no connections whose window has expired.
const CONNECTION_SWEEP_AT: usize = 4096;

/// The most IPs a [`ConnectionLimiter`] tracks at once. If the table is
/// still this full after a sweep, a new IP is admitted without per-IP
/// tracking (the server-wide cap still bounds it), so the map stays
/// bounded however many addresses connect.
const CONNECTION_MAX_TRACKED: usize = 4096;

/// Longest interval between sweeps of a table past its sweep threshold
/// (the interval is the rate window when that is shorter). A sweep is
/// O(tracked IPs); without a floor, churn from distinct addresses
/// against a table full of live entries would rescan it on every admit.
const CONNECTION_SWEEP_EVERY: Duration = Duration::from_secs(1);

/// Per-source-IP concurrency and rate limits, shared across the accept
/// loop. All state sits behind one mutex, never held across an await; the
/// critical path per admission is a map lookup and a few integer updates.
#[derive(Debug)]
pub struct ConnectionLimiter {
    /// Concurrent connections allowed per IP.
    max_per_ip: u32,
    /// New connections allowed per IP per `window`.
    max_per_window: u32,
    /// Length of the fixed rate window.
    window: Duration,
    /// Tracked IPs at which a new one triggers a sweep
    /// ([`CONNECTION_SWEEP_AT`]).
    sweep_at: usize,
    /// Hard cap on tracked IPs ([`CONNECTION_MAX_TRACKED`]).
    max_tracked: usize,
    /// Per-IP state.
    entries: std::sync::Mutex<Tracked>,
}

/// The [`ConnectionLimiter`]'s mutex-protected state.
#[derive(Debug)]
struct Tracked {
    /// Per-IP state, at most `max_tracked` entries.
    map: HashMap<IpAddr, Entry>,
    /// Earliest time a full table may be swept again.
    next_sweep: Instant,
}

impl std::ops::Deref for Tracked {
    type Target = HashMap<IpAddr, Entry>;
    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl std::ops::DerefMut for Tracked {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.map
    }
}

/// An admitted connection's place in its IP's concurrent count, released
/// when dropped: however the connection ends (normally, by an error, a
/// timeout or a panic), the count is given back exactly once.
#[derive(Debug)]
#[must_use = "dropping the slot releases the connection at once"]
pub struct ConnectionSlot {
    /// The limiter the slot belongs to.
    limiter: Arc<ConnectionLimiter>,
    /// The connection's source IP.
    ip: IpAddr,
    /// Whether the connection was counted in `ip`'s entry. False when
    /// the table was full at admission; such a slot releases nothing.
    tracked: bool,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        if self.tracked {
            self.limiter.release(self.ip);
        }
    }
}

impl ConnectionLimiter {
    /// A limiter admitting at most `max_per_ip` concurrent connections
    /// and `max_per_window` new connections per `window` per source IP.
    pub fn new(max_per_ip: u32, max_per_window: u32, window: Duration) -> Self {
        ConnectionLimiter {
            max_per_ip,
            max_per_window,
            window,
            sweep_at: CONNECTION_SWEEP_AT,
            max_tracked: CONNECTION_MAX_TRACKED,
            entries: std::sync::Mutex::new(Tracked {
                map: HashMap::new(),
                next_sweep: Instant::now(),
            }),
        }
    }

    /// Lock the map, recovering it if a holder panicked (every update is a
    /// few field changes or one insert/remove, so it is always valid).
    fn lock(&self) -> std::sync::MutexGuard<'_, Tracked> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Try to admit a connection from `ip`.
    ///
    /// Returns the connection's [`ConnectionSlot`], which releases it when
    /// dropped, when the connection is within both budgets (the IP's
    /// active and window counts are then incremented). Returns
    /// `Err(reason)`, counting nothing, when the IP is over its concurrent
    /// cap or its window budget.
    ///
    /// When the table is full of live entries, a new IP is admitted
    /// untracked: its per-IP limits are not enforced (the server-wide cap
    /// still is), which keeps memory and per-admit cost bounded under
    /// churn from many addresses without refusing every newcomer.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<ConnectionSlot, LimitReason> {
        let mut entries = self.lock();
        let now = Instant::now();
        if !entries.contains_key(&ip) {
            if entries.len() >= self.sweep_at && now >= entries.next_sweep {
                let window = self.window;
                entries.retain(|_, e| e.active > 0 || now.duration_since(e.window_start) < window);
                entries.next_sweep = now + window.min(CONNECTION_SWEEP_EVERY);
            }
            if entries.len() >= self.max_tracked {
                return Ok(ConnectionSlot {
                    limiter: Arc::clone(self),
                    ip,
                    tracked: false,
                });
            }
        }
        let entry = entries.entry(ip).or_insert_with(|| Entry {
            active: 0,
            window_start: now,
            window_count: 0,
        });

        // Roll the fixed window forward if it has expired.
        if now.duration_since(entry.window_start) >= self.window {
            entry.window_start = now;
            entry.window_count = 0;
        }

        if entry.active >= self.max_per_ip {
            return Err(LimitReason::TooManyConcurrent);
        }
        if entry.window_count >= self.max_per_window {
            return Err(LimitReason::RateLimited);
        }

        entry.active += 1;
        entry.window_count += 1;
        Ok(ConnectionSlot {
            limiter: Arc::clone(self),
            ip,
            tracked: true,
        })
    }

    /// Release one admitted connection from `ip` (only through
    /// [`ConnectionSlot`]'s drop, so it pairs with `admit` exactly): its
    /// active count goes down, and its entry is dropped once it has no
    /// connections and its window has expired.
    fn release(&self, ip: IpAddr) {
        let mut entries = self.lock();
        let idle_and_expired = entries.get_mut(&ip).is_some_and(|entry| {
            entry.active = entry.active.saturating_sub(1);
            entry.active == 0 && entry.window_start.elapsed() >= self.window
        });
        if idle_and_expired {
            entries.remove(&ip);
        }
    }

    /// Returns `ip`'s active connection count (tests).
    #[cfg(test)]
    fn active(&self, ip: IpAddr) -> u32 {
        self.lock().get(&ip).map_or(0, |e| e.active)
    }
}

/// Hand the refused connection `stream` to a spawned task that sends
/// `reply` and closes it (see [`refuse`]). Returns immediately, so a
/// burst of refusals never stalls the accept loop. Bounded by the
/// `capacity` permit pool; when it is saturated the socket is closed
/// without the courtesy reply.
pub(crate) fn spawn_refusal(
    stream: TcpStream,
    reply: smtp::Reply,
    capacity: &Arc<tokio::sync::Semaphore>,
) {
    match Arc::clone(capacity).try_acquire_owned() {
        Ok(permit) => {
            tokio::spawn(async move {
                refuse(stream, &reply).await;
                drop(permit);
            });
        }
        // Refusal capacity is saturated (an active flood): the fastest
        // possible close is the only remaining courtesy.
        Err(_) => drop(stream),
    }
}

/// Size of the throwaway buffer [`refuse`] drains a refused peer into.
const REFUSE_DRAIN_BUF: usize = 8 * 1024;

/// Answer the refused connection `stream` with the SMTP error `reply`
/// and close it. The whole exchange is capped at 2 s: the write is capped so a client that never reads cannot stall; afterwards
/// the socket is drained briefly so the client can read the reply before
/// close — dropping a socket with unread inbound data makes Linux send
/// RST, which discards the client's pending receive buffer (it would
/// never see the 421). Failures are ignored — the connection is being
/// dropped anyway. Runs only in spawned tasks (see [`spawn_refusal`]).
/// The drain discards into a fixed [`REFUSE_DRAIN_BUF`] buffer, so a
/// refusal's memory is O(1) however much the peer sends.
pub(crate) async fn refuse(stream: TcpStream, reply: &smtp::Reply) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        let mut stream = stream;
        if tokio::io::AsyncWriteExt::write_all(&mut stream, &reply.to_bytes())
            .await
            .is_err()
        {
            return;
        }
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        // Read until EOF (or the cap) so no inbound data triggers RST.
        // The bytes are discarded into one fixed buffer: this path runs
        // when the server is at capacity, so buffering what a flooding
        // peer sends would turn a refusal into an unbounded allocation.
        let mut sink = [0u8; REFUSE_DRAIN_BUF];
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            use tokio::io::AsyncReadExt as _;
            while let Ok(n) = stream.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream as TestTcpStream};

    fn limiter(max_per_ip: u32, max_per_window: u32, window: Duration) -> Arc<ConnectionLimiter> {
        Arc::new(ConnectionLimiter::new(max_per_ip, max_per_window, window))
    }

    /// Concurrent cap: the (N+1)th simultaneous connection from one IP
    /// is refused with `TooManyConcurrent`; releasing a slot admits the
    /// next; other IPs are unaffected.
    #[tokio::test]
    async fn concurrent_cap_per_ip() {
        let limiter = limiter(2, 100, Duration::from_secs(60));
        let a = "10.0.0.1".parse().unwrap();
        let b = "10.0.0.2".parse().unwrap();

        let first = limiter.admit(a).unwrap();
        let _second = limiter.admit(a).unwrap();
        assert_eq!(
            limiter.admit(a).unwrap_err(),
            LimitReason::TooManyConcurrent,
            "third concurrent connection from one IP must be denied"
        );

        // A different IP has its own budget.
        let _other = limiter.admit(b).unwrap();

        // Releasing a slot admits the next connection from the same IP.
        drop(first);
        let _third = limiter.admit(a).unwrap();
        assert_eq!(
            limiter.admit(a).unwrap_err(),
            LimitReason::TooManyConcurrent
        );
    }

    /// Window rate cap: connections beyond the per-window budget are
    /// refused with `RateLimited` even though the concurrent budget is
    /// not exhausted, and the budget resets once the window rolls over.
    #[tokio::test]
    async fn rate_window_per_ip() {
        let limiter = limiter(10, 3, Duration::from_millis(80));
        let a = "10.1.0.1".parse().unwrap();

        for _ in 0..3 {
            drop(limiter.admit(a).unwrap());
        }
        assert_eq!(
            limiter.admit(a).unwrap_err(),
            LimitReason::RateLimited,
            "fourth connection inside the window must be rate-limited"
        );

        tokio::time::sleep(Duration::from_millis(100)).await;
        let _slot = limiter.admit(a).unwrap();
    }

    /// The map stays bounded: once it holds `sweep_at` IPs, admitting a
    /// new one drops those with no connections and an expired window, and
    /// keeps the rest (a live connection, or a window still counting).
    #[tokio::test]
    async fn sweep_drops_idle_expired_entries() {
        let mut limiter = ConnectionLimiter::new(5, 5, Duration::from_millis(50));
        limiter.sweep_at = 50;
        let limiter = Arc::new(limiter);
        let held: IpAddr = "10.9.1.1".parse().unwrap();
        let _live = limiter.admit(held).unwrap();
        for i in 0..100u8 {
            let ip: IpAddr = format!("10.9.0.{i}").parse().unwrap();
            drop(limiter.admit(ip).unwrap());
        }
        // Fresh windows are kept even past `sweep_at`: they are still
        // counting each IP's rate.
        assert_eq!(limiter.lock().len(), 101);
        tokio::time::sleep(Duration::from_millis(80)).await;

        drop(limiter.admit("10.9.0.200".parse().unwrap()).unwrap());
        let entries = limiter.lock();
        assert!(
            entries.len() <= 2,
            "idle expired entries swept, got {}",
            entries.len()
        );
        assert_eq!(
            entries.get(&held).map(|e| e.active),
            Some(1),
            "a live connection stays"
        );
    }

    /// A slot is released however the connection ends, including a
    /// panic in the task that holds it.
    #[tokio::test]
    async fn slot_is_released_when_its_task_panics() {
        let limiter = limiter(1, 100, Duration::from_secs(60));
        let ip: IpAddr = "10.7.0.1".parse().unwrap();
        let slot = limiter.admit(ip).unwrap();
        assert_eq!(limiter.active(ip), 1);
        let task = tokio::spawn(async move {
            let _slot = slot;
            panic!("session bug");
        });
        assert!(task.await.unwrap_err().is_panic());
        assert_eq!(limiter.active(ip), 0, "the panic released the slot");
        let _next = limiter.admit(ip).unwrap();
    }

    /// AUDIT_20261126B F2 (Medium). The tracked-IP map has no hard cap:
    /// the sweep at `sweep_at` entries drops only IPs whose window has
    /// *expired*, so under churn from many distinct addresses — one
    /// short-lived connection per IP, the shape of a distributed probe
    /// — the map grows with the number of addresses seen in the window,
    /// and every new IP rescans the whole map (the sweep is O(entries)
    /// per admit: the same churn costs quadratic CPU on top of linear
    /// memory). `mx::limit::FailureLimiter` bounds its own table and
    /// refuses to track new IPs past it;
    /// `ConnectionLimiter` must bound its state the same way (or stop
    /// counting under pressure), so connection flood from unique
    /// addresses cannot grow the accept path's footprint without
    /// limit. Admitting 5000 one-connection IPs with a 60 s window
    /// here leaves all 5000 entries live.
    #[tokio::test]
    async fn tracked_ips_are_bounded_under_churn() {
        let mut lim = ConnectionLimiter::new(5, 5, Duration::from_secs(60));
        lim.sweep_at = 64;
        let limiter = Arc::new(lim);
        for i in 0..5000u32 {
            let ip: IpAddr = format!("10.0.{}.{}", i / 256, i % 256).parse().unwrap();
            // One connection per IP, released at once: nothing keeps
            // the entry alive except the rate window itself.
            drop(limiter.admit(ip).unwrap());
        }
        let tracked = limiter.lock().len();
        assert!(
            tracked <= 4096,
            "{tracked} IPs are tracked after 5000 distinct one-connection \
             addresses: the per-IP state must be bounded under churn (a hard \
             cap of {CONNECTION_MAX_TRACKED}), not grow with the addresses \
             the attacker chooses",
        );
    }

    /// The 421 reply texts are retryable temporary failures.
    #[test]
    fn refusal_replies_are_421() {
        for reason in [LimitReason::TooManyConcurrent, LimitReason::RateLimited] {
            let reply = reason.reply();
            assert_eq!(reply.code(), 421, "{reason:?}");
            assert_eq!(reply.enhanced(), Some("4.7.0"), "{reason:?}");
        }
    }

    /// AUDIT_20261126B F1 (High). A refused connection is answered by
    /// [`refuse`], whose courtesy drain does `read_to_end` — it buffers
    /// every byte the peer sends until its 500 ms window ends. That path
    /// runs exactly when the server is at capacity, from a pool of 32
    /// concurrent tasks: one probe measured a single refused connection
    /// pushing ~1 GB of loopback flood into the process's heap before the
    /// timeout fires, and 32 of them can run at once. An attacker with a
    /// modest bandwidth budget therefore turns a *refusal* (the cheapest
    /// possible server action) into an unbounded memory allocation — an
    /// OOM kill of the whole MX under load, losing every in-progress
    /// session and (under systemd `Restart=always`) cycling the service.
    /// The drain exists only so the client can read the 421 before close;
    /// it must discard what it reads, never accumulate it. Property pinned
    /// here: answering one flooded refused connection grows the process's
    /// resident memory by at most a few MiB.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn refused_connections_do_not_buffer_the_peer_flood() {
        use tokio::io::AsyncWriteExt as _;

        /// This process's resident set, in bytes (/proc/self/statm field 2,
        /// which counts pages).
        fn resident_bytes() -> u64 {
            // SAFETY: sysconf has no preconditions; _SC_PAGESIZE is always valid.
            let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
            let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
            statm
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u64>()
                .unwrap()
                * page
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refused = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.unwrap();
            refuse(stream, &SERVER_BUSY).await;
        });

        let mut client = TestTcpStream::connect(addr).await.unwrap();

        // Sample RSS while the refusal runs; peak minus the starting value
        // is what the drain retained.
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let sampler = std::thread::spawn(move || {
            let base = resident_bytes();
            let mut peak = base;
            while stop_rx.try_recv().is_err() {
                peak = peak.max(resident_bytes());
                std::thread::sleep(Duration::from_millis(2));
            }
            peak - base
        });

        // Flood for longer than the 500 ms the refusal spends reading.
        let chunk = vec![b'x'; 1 << 20];
        let mut sent = 0u64;
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(900) {
            if client.write_all(&chunk).await.is_err() {
                break; // the refusal closed early: the drain was bounded
            }
            sent += chunk.len() as u64;
        }
        // Hold the connection open past the drain window, then leave.
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(client);
        let _ = refused.await;
        let _ = stop_tx.send(());
        let growth = sampler.join().unwrap();

        // With the flood unbounded (today), even a fraction of a second on
        // loopback is hundreds of MB. The bound must be small no matter how
        // much the peer managed to push.
        assert!(
            growth < 16 << 20,
            "answering one refused connection grew this process by {} MB while \
             the peer pushed {} MB: the refusal must discard the flood, not \
             buffer it",
            growth >> 20,
            sent >> 20,
        );
    }
}
