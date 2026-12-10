//! The accept loop: every listener in one loop, the connection limits
//! applied to each accepted connection, and one task per connection.

use super::*;
use crate::admission::{SERVER_BUSY, spawn_refusal};

/// How long past its `max-conn-duration-ms` deadline a connection task
/// may run before it is dropped. The session ends itself at the deadline
/// (at its next read); this only catches a task stuck in a write or a
/// handshake. It must exceed the longest end-of-data processing (the DNS
/// deadline plus storage), or the drop could fall between a spool commit
/// and its reply.
const CONNECTION_BACKSTOP_GRACE: Duration = Duration::from_secs(120);

/// Accept connections on every listener until a shutdown signal, applying
/// the connection limits and spawning one task per connection, whose
/// session `new_session` returns. SIGHUP runs the reload hooks.
///
/// Returns the name of the signal that stopped it.
pub(super) async fn accept_loop<F, S>(
    server: &Server,
    admission: &Admission,
    new_session: Arc<F>,
    shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    signals: &mut ShutdownSignals,
    hup: &mut tokio::signal::unix::Signal,
) -> &'static str
where
    F: Fn(smtp::Connection) -> S + Send + Sync + 'static,
    S: SmtpSession + Send + 'static,
{
    let config = &server.config;
    let listeners = &server.listeners;
    loop {
        // A transient accept error (e.g. EMFILE under load) must not
        // terminate the server; back off briefly and keep going.
        // All listeners share one loop, so they share the connection
        // limits below and stop together on shutdown.
        let (accepted, mode) = tokio::select! {
            biased;
            signal = signals.recv() => break signal,
            Some(()) = hup.recv() => {
                if server.reload_hooks.is_empty() {
                    info!("SIGHUP: nothing to reload");
                }
                for hook in &server.reload_hooks {
                    hook();
                }
                continue;
            }
            accepted = listeners.mx.accept() => (accepted, ListenerMode::Mx),
            accepted = accept_on(listeners.submission.as_ref()) => (accepted, ListenerMode::Submission),
            accepted = accept_on(listeners.submissions.as_ref()) => (accepted, ListenerMode::Submissions),
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                error!(error = %e, "accept failed; backing off");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer = canonical_peer(peer);

        let ip = peer.ip();

        // Server-wide concurrency cap: over-capacity connections get a
        // 421 and are closed without entering a session.
        let permit = match Arc::clone(&admission.global_capacity).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                warn!(peer = %peer, "connection refused: server at capacity");
                spawn_refusal(stream, SERVER_BUSY, &admission.refuse_capacity);
                continue;
            }
        };

        // Per-IP concurrency and connection-rate budgets. The slot gives
        // the IP's count back when it is dropped, however the connection
        // task ends (a panic included).
        let slot = match admission.limiter.admit(ip) {
            Ok(slot) => slot,
            Err(reason) => {
                warn!(peer = %peer, "connection refused: per-IP limit reached");
                spawn_refusal(stream, reason.reply(), &admission.refuse_capacity);
                drop(permit);
                continue;
            }
        };

        let acceptor = server.acceptor.clone();
        let limits = smtp::Limits {
            max_read: Duration::from_millis(config.max_read_duration_ms),
            ..smtp::Limits::default()
        };
        let deadline = Instant::now() + Duration::from_millis(config.max_conn_duration_ms);
        let connection = smtp::Connection {
            peer,
            mode,
            starttls_available: acceptor.is_some() && !mode.implicit_tls(),
            deadline: Some(deadline),
            shutdown: shutdown_rx.clone(),
        };
        let new_session = Arc::clone(&new_session);

        tokio::spawn(async move {
            // The session enforces `deadline` itself, between reads, so a
            // message is never cut off between its spool commit and its
            // reply. This outer limit only stops a task that is stuck
            // (a TLS handshake or a reply write that never completes).
            let result = timeout_at(
                deadline + CONNECTION_BACKSTOP_GRACE,
                handle_connection(
                    stream,
                    acceptor,
                    limits,
                    peer,
                    mode,
                    new_session(connection),
                ),
            )
            .await;

            // The spawned task's outcome must not be silently discarded.
            match result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => error!(peer = %peer, error = %e, "connection handler failed"),
                Err(_) => warn!(peer = %peer, "connection stuck past its duration limit; dropped"),
            }

            // Free the connection's capacity (both guards would on a
            // panic too).
            drop(permit);
            drop(slot);
        });
    }
}

/// Accept the next connection on `listener`, or wait forever when there
/// is none (a disabled listener in the accept loop's `select!`).
///
/// # Errors
///
/// As [`TcpListener::accept`].
pub(crate) async fn accept_on(
    listener: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

/// Returns `peer` with an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`,
/// what a dual-stack `[::]` listener reports for IPv4 clients) turned back
/// into plain IPv4; other addresses are unchanged. Without this, SPF `ip4:`/`a`/`mx`
/// never match IPv4 senders, and an IPv4 client's per-IP limits, logs and
/// `Received:` show the mapped form.
pub(crate) fn canonical_peer(peer: SocketAddr) -> SocketAddr {
    SocketAddr::new(peer.ip().to_canonical(), peer.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An IPv4 client on a dual-stack listener is seen
    /// as plain IPv4; real IPv6 peers are untouched.
    #[test]
    fn mapped_peers_are_canonical() {
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:2525".parse().unwrap();
        assert_eq!(canonical_peer(mapped), "192.0.2.7:2525".parse().unwrap());
        let v6: SocketAddr = "[2001:db8::7]:25".parse().unwrap();
        assert_eq!(canonical_peer(v6), v6);
        let v4: SocketAddr = "192.0.2.7:25".parse().unwrap();
        assert_eq!(canonical_peer(v4), v4);
    }
}
