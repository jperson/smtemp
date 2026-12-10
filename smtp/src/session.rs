//! The policy side of a session: [`SmtpSession`], the hooks the protocol
//! calls for every command, and what a server tells a new session about
//! its connection ([`Connection`], [`ListenerMode`]).

use std::future::Future;
use std::net::SocketAddr;
use tokio::time::Instant;

use crate::reply;
use crate::{Control, DataControl, Reply};

/// The policy of an SMTP session: every reply, and every decision to
/// accept or refuse a command, as a [`Control`] the protocol obeys. The
/// protocol itself (the state machine, command syntax, framing, DATA
/// transparency) is [`Conversation`](crate::Conversation)'s, and an
/// implementor can't change it: there is nothing here to override.
pub trait SmtpSession {
    /// Returns the banner to send when the connection opens.
    fn server_greet(&self) -> impl Future<Output = Reply> + Send;

    /// HELO/EHLO with the non-empty, trailing-whitespace-trimmed domain
    /// argument `arg`. `ehlo` distinguishes the verbs so the reply can
    /// carry the multiline capability list (RFC 5321 Section 3.2).
    /// `Accept` advances the session to [`SmtpState::Ready`](crate::SmtpState::Ready); anything
    /// else leaves it in [`SmtpState::Idle`](crate::SmtpState::Idle).
    fn helo(&mut self, ehlo: bool, arg: &str) -> impl Future<Output = Control> + Send;

    /// MAIL FROM. `path` is everything after `FROM:` (the path plus any
    /// ESMTP parameters), trailing whitespace trimmed, never empty.
    /// `Accept` records the envelope sender; the state stays Ready either
    /// way.
    fn mail_from(&mut self, path: &str) -> impl Future<Output = Control> + Send;

    /// RCPT TO. `path` is everything after `TO:`, as for
    /// [`SmtpSession::mail_from`]. `Accept` records the recipient.
    fn rcpt_to(&mut self, path: &str) -> impl Future<Output = Control> + Send;

    /// DATA. `Accept` starts message-data mode; a rejection (e.g. no valid
    /// recipients) leaves the session in [`SmtpState::Ready`](crate::SmtpState::Ready).
    fn start_data(&mut self) -> impl Future<Output = Control> + Send;

    /// One line of message data: the (dot-unstuffed) content followed by
    /// the line ending exactly as the client sent it (CRLF, bare LF, or
    /// nothing for an unterminated final line). Raw bytes — the body may
    /// contain any 8-bit content and must be preserved verbatim.
    fn recv_data(&mut self, line: &[u8]) -> impl Future<Output = DataControl> + Send;

    /// The message is complete. The session always returns to
    /// [`SmtpState::Ready`](crate::SmtpState::Ready); the control only carries the reply.
    fn end_data(&mut self) -> impl Future<Output = Control> + Send;

    /// RSET: abandon the current transaction. The policy must clear the
    /// envelope (sender, recipients, data).
    fn reset(&mut self) -> impl Future<Output = Control> + Send;

    /// STARTTLS (RFC 3207). `Upgrade` pauses the session for the TLS
    /// handshake ([`EndReason::TlsHandshake`](crate::EndReason::TlsHandshake)); `Reject` keeps the session
    /// in its current state. The policy is responsible for refusing when
    /// TLS is unavailable (454) or already active (503).
    fn starttls(&mut self) -> impl Future<Output = Control> + Send;

    /// Called by the connection driver after the TLS handshake completes.
    /// The policy should discard pre-TLS knowledge (HELO name, SPF
    /// results, envelope): the protocol restarts, and the client must
    /// re-issue EHLO (RFC 3207 Section 4.2).
    fn tls_established(&mut self) -> impl Future<Output = ()> + Send;

    /// AUTH (RFC 4954). `mechanism` is the SASL name (PLAIN, LOGIN, ...);
    /// `initial` is the optional base64 initial response — the special
    /// value `=` means an empty response, per the RFC. A
    /// [`Control::Challenge`] result begins the continuation dance in
    /// [`SmtpState::Auth`](crate::SmtpState::Auth).
    fn auth(
        &mut self,
        mechanism: &str,
        initial: Option<&[u8]>,
    ) -> impl Future<Output = Control> + Send;

    /// One continuation `line` of an in-progress AUTH exchange (without
    /// its line ending): the base64 response to the previous challenge. A
    /// client abort (`*`) is intercepted by the protocol layer and never
    /// reaches this method. Only called in [`SmtpState::Auth`](crate::SmtpState::Auth).
    fn auth_line(&mut self, line: &[u8]) -> impl Future<Output = Control> + Send;

    /// A message-data line exceeded `limit` ([`Limits::max_data_line`](crate::Limits::max_data_line)),
    /// so the transfer is being aborted (the rest is discarded until the
    /// terminator). Returns the reply to send, by default
    /// [`reply::DATA_LINE_TOO_LONG`]. The line never reaches
    /// [`SmtpSession::recv_data`], so this is the policy's only chance to
    /// record the dropped message (e.g. log it).
    fn data_line_too_long(&mut self, limit: usize) -> impl Future<Output = Reply> + Send {
        let _ = limit;
        async { reply::DATA_LINE_TOO_LONG }
    }

    /// Resolves once the server has started a graceful shutdown. By
    /// default it never resolves.
    ///
    /// The read loop only waits on this **between transactions** (Idle or
    /// Ready): it then sends [`reply::SHUTTING_DOWN`] (`421`, RFC 5321
    /// §3.8) and ends the session, so the client retries later. A message
    /// transfer (Data/Discard) or an AUTH exchange in progress is never
    /// interrupted: the session finishes it, sends its reply, and gets the
    /// `421` at its next command.
    fn shutdown_signal(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }

    /// When the whole connection must end, or `None` (the default) for no
    /// limit.
    ///
    /// The deadline bounds **reads** only: each read waits at most until
    /// the deadline (as well as at most [`Limits::max_read`](crate::Limits::max_read)), and when
    /// it is reached the session gets [`reply::TIME_LIMIT`] and
    /// ends. Handling a line and writing its reply are never cut short,
    /// so a message whose terminator has arrived is always processed and
    /// answered: a server that stores mail before replying never stores a
    /// message whose client then saw no reply (and would send again).
    fn deadline(&self) -> Option<Instant> {
        None
    }

    /// Called once by the connection driver when the connection ends,
    /// however it ends (QUIT, a closed or failed stream, a time limit, a
    /// shutdown, a failed TLS handshake): the place for the session's own
    /// end-of-connection work, such as logging its record. After a failed
    /// STARTTLS handshake the session has seen what came before it; on an
    /// implicit-TLS listener it may have seen nothing (not even
    /// [`tls_established`](SmtpSession::tls_established)). The default
    /// does nothing.
    fn closed(&mut self) -> impl Future<Output = ()> + Send {
        async {}
    }
}

/// The listener a connection arrived on: its role decides the policy a
/// session applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerMode {
    /// The MX listener (port 25): inbound mail from other servers. AUTH
    /// is never offered or accepted.
    Mx,
    /// Message submission with STARTTLS (port 587, RFC 6409): AUTH is
    /// offered after STARTTLS and required before MAIL FROM; HELO SPF is
    /// not evaluated (clients send from arbitrary networks).
    Submission,
    /// Message submission over implicit TLS (port 465, RFC 8314): as
    /// [`ListenerMode::Submission`], with TLS from the first byte.
    Submissions,
}

impl ListenerMode {
    /// Whether this is a submission listener (587 or 465).
    pub fn is_submission(self) -> bool {
        self != ListenerMode::Mx
    }

    /// Whether TLS starts with the first byte (port 465, RFC 8314), so the
    /// handshake comes before the greeting and STARTTLS is never offered.
    pub fn implicit_tls(self) -> bool {
        self == ListenerMode::Submissions
    }

    /// The mode's name, as written in logs (`Mx`, `Submission`,
    /// `Submissions`).
    pub fn name(self) -> &'static str {
        match self {
            ListenerMode::Mx => "Mx",
            ListenerMode::Submission => "Submission",
            ListenerMode::Submissions => "Submissions",
        }
    }
}

/// What a server tells a new session about its connection: whatever
/// makes the session for an accepted connection is given this.
#[derive(Debug, Clone)]
pub struct Connection {
    /// The client's address.
    pub peer: SocketAddr,
    /// The listener the connection arrived on.
    pub mode: ListenerMode,
    /// Whether STARTTLS can be offered (a TLS acceptor is configured and
    /// the connection isn't already TLS).
    pub starttls_available: bool,
    /// When the whole connection must end (see [`SmtpSession::deadline`]).
    pub deadline: Option<Instant>,
    /// Becomes `true` when the server shuts down (see
    /// [`SmtpSession::shutdown_signal`]).
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}
