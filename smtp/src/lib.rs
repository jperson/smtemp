//! SMTP wire protocol: state machine, framing, and DATA transparency.
//!
//! This crate owns *what SMTP is* (verbs, states, sequencing, line caps,
//! dot-unstuffing); the [`SmtpSession`] implementor owns *what this server
//! is* (policy: every reply and every accept/reject decision, expressed as
//! [`Control`] verdicts that bind the state machine).

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{Instant, timeout_at};

/// What the session policy decided about a command: the reply to send to
/// the client, and whether the protocol state machine is allowed to
/// advance.
///
/// This is what makes rejections binding rather than advisory: a rejected
/// HELO leaves the session in [`SmtpState::Idle`], a rejected DATA leaves
/// it in [`SmtpState::Ready`], and so on — a client cannot proceed past a
/// refused command even if it ignores the reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The command succeeded. The state machine advances where the
    /// protocol defines a transition (HELO: Idle→Ready, DATA: Ready→Data).
    Accept(Vec<u8>),
    /// Permanently refused (a 5xx reply). The state does not advance.
    Reject(Vec<u8>),
    /// Temporarily failed (a 4xx reply). The state does not advance; the
    /// client may retry.
    Tempfail(Vec<u8>),
    /// Pause the session for a transport upgrade (STARTTLS, RFC 3207): the
    /// reply is written, the read loop returns
    /// [`EndReason::TlsHandshake`], and the caller performs the TLS
    /// handshake before resuming with a fresh `run` call.
    Upgrade(Vec<u8>),
    /// Continue an interactive exchange (the AUTH PLAIN/LOGIN continuation
    /// dance, RFC 4954): the reply (a `334` challenge) is sent, the machine
    /// enters [`SmtpState::Auth`], and further lines go to
    /// [`SmtpSession::auth_line`] until it returns a final verdict.
    Challenge(Vec<u8>),
    /// Refuse and end the session (a `421`, RFC 5321 §3.8): the reply is
    /// written and the connection is closed, as after QUIT. Honoured for
    /// MAIL and RCPT; elsewhere it is an ordinary refusal.
    Close(Vec<u8>),
}

impl Control {
    /// Build an [`Control::Accept`].
    pub fn accept(reply: impl Into<Vec<u8>>) -> Self {
        Control::Accept(reply.into())
    }

    /// Build a [`Control::Reject`]. The reply must be a 5xx reply
    /// (checked in debug builds).
    pub fn reject(reply: impl Into<Vec<u8>>) -> Self {
        let reply = reply.into();
        debug_assert!(
            reply.first() == Some(&b'5'),
            "Control::reject needs a 5xx reply, got {:?}",
            String::from_utf8_lossy(&reply)
        );
        Control::Reject(reply)
    }

    /// Build a [`Control::Tempfail`]. The reply must be a 4xx reply
    /// (checked in debug builds).
    pub fn tempfail(reply: impl Into<Vec<u8>>) -> Self {
        let reply = reply.into();
        debug_assert!(
            reply.first() == Some(&b'4'),
            "Control::tempfail needs a 4xx reply, got {:?}",
            String::from_utf8_lossy(&reply)
        );
        Control::Tempfail(reply)
    }

    /// Build a [`Control::Upgrade`] (STARTTLS pause).
    pub fn upgrade(reply: impl Into<Vec<u8>>) -> Self {
        Control::Upgrade(reply.into())
    }

    /// Build a [`Control::Close`] (refuse and end the session).
    pub fn close(reply: impl Into<Vec<u8>>) -> Self {
        Control::Close(reply.into())
    }

    /// Build a [`Control::Challenge`] (AUTH continuation).
    pub fn challenge(reply: impl Into<Vec<u8>>) -> Self {
        Control::Challenge(reply.into())
    }

    /// Returns the reply bytes to send to the client.
    pub fn reply(&self) -> &[u8] {
        match self {
            Control::Accept(r)
            | Control::Reject(r)
            | Control::Tempfail(r)
            | Control::Upgrade(r)
            | Control::Challenge(r)
            | Control::Close(r) => r,
        }
    }

    /// Returns the reply bytes, consuming the control.
    pub fn into_reply(self) -> Vec<u8> {
        match self {
            Control::Accept(r)
            | Control::Reject(r)
            | Control::Tempfail(r)
            | Control::Upgrade(r)
            | Control::Challenge(r)
            | Control::Close(r) => r,
        }
    }

    /// Returns the state after a MAIL or RCPT answered with this control
    /// in `Ready`: [`SmtpState::Quit`] for [`Control::Close`], otherwise
    /// `Ready`.
    fn next_after_envelope(&self) -> SmtpState {
        match self {
            Control::Close(_) => SmtpState::Quit,
            _ => SmtpState::Ready,
        }
    }

    /// Returns whether this control lets the command through (only
    /// [`Control::Accept`] does).
    pub fn is_accept(&self) -> bool {
        matches!(self, Control::Accept(_))
    }
}

/// The verdict on a single message-data line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataControl {
    /// Keep reading message data; nothing is sent to the client.
    Continue,
    /// Abort the transfer: reply now, then discard lines until the "."
    /// terminator (e.g. when the message exceeds the size limit).
    Abort(Vec<u8>),
}

/// The protocol state machine's states.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum SmtpState {
    /// Waiting for HELO/EHLO.
    Idle,
    /// HELO accepted; envelope commands allowed.
    Ready,
    /// Receiving message data.
    Data,
    /// A data transfer was aborted; discarding lines until the ".".
    Discard,
    /// The policy accepted STARTTLS: the `220` reply was written and the
    /// read loop is paused for the caller to perform the TLS handshake.
    /// Never visible to policy; the driver resets to Idle after the
    /// handshake (RFC 3207 Section 4.2: the protocol restarts).
    TlsHandshake,
    /// Mid-authentication (RFC 4954): lines go to
    /// [`SmtpSession::auth_line`] until it returns a final verdict, which
    /// returns the session to the carried state. A client `*` aborts
    /// (RFC 4954 Section 4).
    Auth(Box<SmtpState>),
    /// The client asked to end the session.
    Quit,
}

/// Where the protocol loop stands, owned by the connection driver so the
/// state survives a STARTTLS pause: the driver performs the TLS handshake
/// and calls [`SmtpSession::run`] again with the same session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionState {
    /// The state-machine state.
    pub state: SmtpState,
    /// The banner has been sent on this connection — exactly once, not
    /// once per `run` call.
    pub greeted: bool,
}

impl Default for SessionState {
    fn default() -> Self {
        SessionState {
            state: SmtpState::Idle,
            greeted: false,
        }
    }
}

/// Why the protocol loop returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    /// QUIT, EOF, read timeout, or I/O error: the session is over.
    Closed,
    /// The policy accepted STARTTLS and the `220` reply was written: the
    /// caller must perform the TLS handshake on the raw stream, mark the
    /// session with [`SmtpSession::tls_established`], reset the protocol
    /// state to Idle, and call `run` again over the TLS stream.
    TlsHandshake,
}

/// One read line from the wire.
enum Line {
    /// A full line up to and including its '\n' (or the final unterminated
    /// bytes at EOF).
    Complete(Vec<u8>),
    /// More than the configured cap was read. `terminated` says whether
    /// the newline was reached (and consumed) before the cap was
    /// exceeded — when false, the remainder of the line is still on the
    /// wire and must be drained before any further line is read.
    /// `last` is the last octet read so far (used to tell a CRLF ending
    /// from a bare LF once the line is drained).
    Overflow { terminated: bool, last: Option<u8> },
}

/// Whether the command-state line `line` may exceed
/// [`SmtpSession::MAX_CMD_LINE`] (up to [`SmtpSession::MAX_AUTH_LINE`]):
/// an AUTH command, or a line of an AUTH exchange in progress (RFC 4954
/// §4).
fn may_be_long(state: &SmtpState, line: &[u8]) -> bool {
    matches!(state, SmtpState::Auth(_))
        || (line.len() > 4
            && line[..4].eq_ignore_ascii_case(b"auth")
            && matches!(line[4], b' ' | b'\t'))
}

/// Returns when a read starting now must give up: after
/// `max_read_duration_ms`, or at the connection's `deadline` if that is
/// sooner.
fn read_deadline(max_read_duration_ms: u64, deadline: Option<Instant>) -> Instant {
    let per_read = Instant::now() + Duration::from_millis(max_read_duration_ms);
    deadline.map_or(per_read, |d| d.min(per_read))
}

/// Read one line (up to and including '\n') from `reader`, never
/// buffering more than `cap` octets before reporting overflow.
///
/// Returns [`Line::Complete`] (empty at EOF with nothing read) or
/// [`Line::Overflow`].
///
/// # Errors
///
/// Any I/O error from the reader.
async fn read_line_capped<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    cap: usize,
) -> std::io::Result<Line> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            // EOF: whatever was accumulated (possibly nothing) is the
            // final unterminated line.
            return Ok(Line::Complete(line));
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                let overflows = line.len() + pos + 1 > cap;
                line.extend_from_slice(&buf[..=pos]);
                reader.consume(pos + 1);
                return Ok(if overflows {
                    // The octet before the '\n' (CR for a CRLF ending).
                    let last = line.len().checked_sub(2).map(|i| line[i]);
                    Line::Overflow {
                        terminated: true,
                        last,
                    }
                } else {
                    Line::Complete(line)
                });
            }
            None => {
                let n = buf.len();
                line.extend_from_slice(buf);
                reader.consume(n);
                if line.len() > cap {
                    return Ok(Line::Overflow {
                        terminated: false,
                        last: line.last().copied(),
                    });
                }
            }
        }
    }
}

/// Consume bytes from `reader` up to and including the next '\n' (or
/// EOF), discarding them. Used to drain the remainder of an over-long
/// line. `last` is the last octet already consumed before the drain.
///
/// Returns whether the line ended with CRLF (false for a bare LF or EOF).
///
/// # Errors
///
/// Any I/O error from the reader.
async fn drain_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    mut last: Option<u8>,
) -> std::io::Result<bool> {
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(false);
        }
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                let before = if pos > 0 { Some(buf[pos - 1]) } else { last };
                reader.consume(pos + 1);
                return Ok(before == Some(b'\r'));
            }
            None => {
                let n = buf.len();
                last = buf.last().copied();
                reader.consume(n);
            }
        }
    }
}

/// Decode the base64 AUTH token `input` (surrounding whitespace ignored).
/// The special initial response `=` means an empty response (RFC 4954
/// Section 4).
///
/// Returns the decoded bytes, or `None` if `input` is not UTF-8 or not
/// valid standard base64.
pub fn decode_b64(input: &[u8]) -> Option<Vec<u8>> {
    if input == b"=" {
        return Some(Vec::new());
    }
    let text = std::str::from_utf8(input).ok()?;
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .ok()
}

/// Decode the RFC 4616 PLAIN message `input`: `authzid NUL authcid NUL
/// passwd`.
///
/// Returns `(authcid, passwd)`, or `None` unless there are exactly three
/// UTF-8 fields and the authorization identity is empty or equal to the
/// authentication identity (the only form this server supports).
pub fn decode_plain(input: &[u8]) -> Option<(String, String)> {
    let parts: Vec<&[u8]> = input.split(|&b| b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let authzid = std::str::from_utf8(parts[0]).ok()?;
    let authcid = std::str::from_utf8(parts[1]).ok()?;
    let passwd = std::str::from_utf8(parts[2]).ok()?;
    if !authzid.is_empty() && authzid != authcid {
        return None;
    }
    Some((authcid.to_string(), passwd.to_string()))
}

/// Split the command `content` at its first space.
///
/// Returns the verb and the rest of the line (`None` without a space).
fn split_verb(content: &[u8]) -> (&[u8], Option<&[u8]>) {
    match content.iter().position(|&b| b == b' ') {
        Some(i) => (&content[..i], Some(&content[i + 1..])),
        None => (content, None),
    }
}

/// The protocol side of an SMTP session: the state machine, command
/// syntax, reply framing, and DATA transparency (dot-unstuffing, bounded
/// line reads). The implementor is the policy: it decides every reply and
/// whether a command advances the session.
pub trait SmtpSession {
    /// `250 Ok` generic positive reply.
    const OK: &'static [u8] = b"250 Ok\r\n";
    /// `354` reply that starts message-data mode.
    const SEND_DATA: &'static [u8] = b"354 End data with <CR>.<CR><LF>\r\n";
    /// `221` reply that closes the session.
    const QUIT: &'static [u8] = b"221 Bye\r\n";
    /// `500` reply for unrecognized commands.
    const UNKNOWN: &'static [u8] = b"500 Unknown\r\n";
    /// `501` reply for malformed arguments.
    const SYNTAX_ERR: &'static [u8] = b"501 5.5.4 Syntax error\r\n";
    /// `503` reply for commands out of sequence (kept for policy use).
    const INVALID_SEQ: &'static [u8] = b"503 5.5.1 Invalid sequence.\r\n";
    /// `503` reply for a transaction command (MAIL, RCPT, DATA) before
    /// HELO/EHLO (RFC 5321 §4.1.4).
    const NEED_HELO: &'static [u8] = b"503 5.5.1 Send HELO/EHLO first\r\n";
    /// `503` reply for a repeated MAIL FROM.
    const MULTI_MAIL: &'static [u8] = b"503 5.5.1 Multiple MAIL FROM commands not allowed.\r\n";
    /// Reply when a command line exceeds `MAX_CMD_LINE`.
    const LINE_TOO_LONG: &'static [u8] = b"500 5.5.2 Line too long\r\n";
    /// Reply when a message-data line exceeds `MAX_DATA_LINE`; the rest
    /// of the transfer is discarded.
    const DATA_LINE_TOO_LONG: &'static [u8] =
        b"552 5.3.4 Line exceeds fixed maximum message line size\r\n";
    /// `421` sent when the server shuts down between transactions (RFC
    /// 5321 §3.8): the client must retry later.
    const SHUTTING_DOWN: &'static [u8] = b"421 4.3.2 Service shutting down, try again later\r\n";
    /// `421` sent when the connection reaches its [`SmtpSession::deadline`]
    /// while waiting for the client.
    const TIME_LIMIT: &'static [u8] = b"421 4.4.2 Connection time limit reached, closing\r\n";

    /// Command lines are capped at 512 octets including CRLF (RFC 5321
    /// Section 4.5.3.1.4). An over-long command is answered with
    /// `LINE_TOO_LONG` and the session continues.
    const MAX_CMD_LINE: usize = 512;
    /// AUTH command lines and the lines of an AUTH exchange may be longer
    /// (RFC 4954 §4: at least 12288 octets), for long initial responses
    /// and tokens; every other command keeps [`SmtpSession::MAX_CMD_LINE`].
    const MAX_AUTH_LINE: usize = 12288;
    /// Message-data lines are capped at this many octets including the
    /// line ending, so a single line can never exhaust memory regardless
    /// of the message-size policy. RFC 5321 sets 1000 for
    /// interoperability, but real mail regularly carries longer lines, so
    /// the default is generous. An over-long data line aborts the transfer
    /// (`DATA_LINE_TOO_LONG`, then discard-until-dot).
    const MAX_DATA_LINE: usize = 64 * 1024;

    /// Returns the banner to send when the connection opens.
    fn server_greet(&self) -> impl Future<Output = Vec<u8>> + Send;

    /// HELO/EHLO with the non-empty, trailing-whitespace-trimmed domain
    /// argument `arg`. `ehlo` distinguishes the verbs so the reply can
    /// carry the multiline capability list (RFC 5321 Section 3.2).
    /// `Accept` advances the session to [`SmtpState::Ready`]; anything
    /// else leaves it in [`SmtpState::Idle`].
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
    /// recipients) leaves the session in [`SmtpState::Ready`].
    fn start_data(&mut self) -> impl Future<Output = Control> + Send;

    /// One line of message data: the (dot-unstuffed) content followed by
    /// the line ending exactly as the client sent it (CRLF, bare LF, or
    /// nothing for an unterminated final line). Raw bytes — the body may
    /// contain any 8-bit content and must be preserved verbatim.
    fn recv_data(&mut self, line: &[u8]) -> impl Future<Output = DataControl> + Send;

    /// The message is complete. The session always returns to
    /// [`SmtpState::Ready`]; the control only carries the reply.
    fn end_data(&mut self) -> impl Future<Output = Control> + Send;

    /// RSET: abandon the current transaction. The policy must clear the
    /// envelope (sender, recipients, data).
    fn reset(&mut self) -> impl Future<Output = Control> + Send;

    /// STARTTLS (RFC 3207). `Upgrade` pauses the session for the TLS
    /// handshake ([`EndReason::TlsHandshake`]); `Reject` keeps the session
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
    /// [`SmtpState::Auth`].
    fn auth(
        &mut self,
        mechanism: &str,
        initial: Option<&[u8]>,
    ) -> impl Future<Output = Control> + Send;

    /// One continuation `line` of an in-progress AUTH exchange (without
    /// its line ending): the base64 response to the previous challenge. A
    /// client abort (`*`) is intercepted by the protocol layer and never
    /// reaches this method. Only called in [`SmtpState::Auth`].
    fn auth_line(&mut self, line: &[u8]) -> impl Future<Output = Control> + Send;

    /// A message-data line exceeded [`SmtpSession::MAX_DATA_LINE`], so the
    /// transfer is being aborted (the rest is discarded until the
    /// terminator). Returns the reply to send, by default
    /// [`SmtpSession::DATA_LINE_TOO_LONG`]. The line never reaches
    /// [`SmtpSession::recv_data`], so this is the policy's only chance to
    /// record the dropped message (e.g. log it).
    fn data_line_too_long(&mut self) -> impl Future<Output = Vec<u8>> + Send {
        async { Self::DATA_LINE_TOO_LONG.to_vec() }
    }

    /// Resolves once the server has started a graceful shutdown. By
    /// default it never resolves.
    ///
    /// The read loop only waits on this **between transactions** (Idle or
    /// Ready): it then sends [`SmtpSession::SHUTTING_DOWN`] (`421`, RFC 5321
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
    /// the deadline (as well as at most `max_read_duration_ms`), and when
    /// it is reached the session gets [`SmtpSession::TIME_LIMIT`] and
    /// ends. Handling a line and writing its reply are never cut short,
    /// so a message whose terminator has arrived is always processed and
    /// answered: a server that stores mail before replying never stores a
    /// message whose client then saw no reply (and would send again).
    fn deadline(&self) -> Option<Instant> {
        None
    }

    /// Serve one connection over `stream`: read bounded lines, run them
    /// through `handler`, write replies, until QUIT, EOF, an error, a
    /// read timeout, a graceful shutdown, or a STARTTLS pause.
    ///
    /// Each read (including the drain of an over-long line) may take at
    /// most `max_read_duration_ms`. `session_state` carries the state and
    /// whether the banner was sent, so a call after a STARTTLS pause
    /// resumes where the previous one stopped. `_peer` and `_domain` are
    /// unused by the protocol layer.
    ///
    /// Generic over the stream so sessions can be tested in-process
    /// against an in-memory duplex — and so the driver can hand a
    /// plaintext stream first and a TLS stream after a STARTTLS upgrade.
    ///
    /// Returns why the loop ended. Read errors, timeouts and write
    /// failures end the session as [`EndReason::Closed`]; this never
    /// returns `Err` today.
    fn run<R>(
        &mut self,
        stream: &mut BufReader<R>,
        _peer: &SocketAddr,
        _domain: &str,
        max_read_duration_ms: &u64,
        session_state: &mut SessionState,
    ) -> impl Future<Output = Result<EndReason>> + Send
    where
        R: AsyncRead + AsyncWrite + Unpin + Send,
        Self: Send,
    {
        async move {
            // The banner is sent once per connection, not once per run()
            // call: a STARTTLS resume must not re-greet.
            if !session_state.greeted {
                let _ = stream.write_all(&self.server_greet().await).await;
                session_state.greeted = true;
            }

            // Whether the previous message-data line ended with a bare LF.
            // The DATA terminator is `<CRLF>.<CRLF>`: a `.` line only ends
            // the transfer when the line before it ended with CRLF.
            // Otherwise `<LF>.<CRLF>` would end DATA here while an upstream
            // relay treats it as body text — the SMTP-smuggling parser
            // differential (CVE-2023-51764 class). Such a `.` line is
            // message data; it is handed to the handler dot-stuffed so
            // the ordinary unstuffing delivers it as a literal ".".
            let mut after_bare_lf = false;

            loop {
                let in_data = matches!(session_state.state, SmtpState::Data | SmtpState::Discard);
                if !in_data {
                    after_bare_lf = false;
                }
                // Commands are read up to the AUTH limit; anything but AUTH
                // over the ordinary command limit is refused below.
                let cap = if in_data {
                    Self::MAX_DATA_LINE
                } else {
                    Self::MAX_AUTH_LINE.max(Self::MAX_CMD_LINE)
                };

                let read = timeout_at(
                    read_deadline(*max_read_duration_ms, self.deadline()),
                    read_line_capped(stream, cap),
                );
                // Between transactions, a graceful shutdown ends the session
                // with a 421 (see `shutdown_signal`). Checked first
                // (`biased`), so a client that keeps sending commands can't
                // hold the session open through a shutdown. Mid-transfer
                // and mid-AUTH, the read is never raced: those finish first.
                let read = if matches!(session_state.state, SmtpState::Idle | SmtpState::Ready) {
                    tokio::select! {
                        biased;
                        () = self.shutdown_signal() => None,
                        read = read => Some(read),
                    }
                } else {
                    Some(read.await)
                };
                let Some(read) = read else {
                    let _ = stream.write_all(Self::SHUTTING_DOWN).await;
                    return Ok(EndReason::Closed);
                };
                let line = match read {
                    // EOF (empty line) ends the session; a final
                    // unterminated line is still delivered.
                    Ok(Ok(line)) if line.is_complete_and_empty() => return Ok(EndReason::Closed),
                    Ok(Ok(line)) => line,
                    // The connection's deadline: say so, then close.
                    Err(_) if self.deadline().is_some_and(|d| Instant::now() >= d) => {
                        let _ = stream.write_all(Self::TIME_LIMIT).await;
                        return Ok(EndReason::Closed);
                    }
                    // Read error or per-read timeout: the session ends
                    // silently.
                    _ => return Ok(EndReason::Closed),
                };

                match line {
                    Line::Complete(line)
                        if !in_data
                            && line.len() > Self::MAX_CMD_LINE
                            && !may_be_long(&session_state.state, &line) =>
                    {
                        let _ = stream.write_all(Self::LINE_TOO_LONG).await;
                    }
                    Line::Complete(mut line) => {
                        if in_data {
                            if after_bare_lf && line == b".\r\n" {
                                line.insert(0, b'.');
                            }
                            after_bare_lf = line.ends_with(b"\n") && !line.ends_with(b"\r\n");
                        }
                        let (reply, next) = self.handler(&session_state.state, &line).await;
                        session_state.state = next;
                        if !reply.is_empty() {
                            let _ = stream.write_all(&reply).await;
                        }
                        match session_state.state {
                            SmtpState::Quit => break,
                            // The policy accepted STARTTLS; the `220` is
                            // on the wire and the caller takes over for
                            // the handshake.
                            SmtpState::TlsHandshake => return Ok(EndReason::TlsHandshake),
                            _ => {}
                        }
                    }
                    Line::Overflow { terminated, last } => {
                        // Only drain when the line's newline is still on
                        // the wire; a line that arrived fully within one
                        // buffered chunk was already consumed to its end.
                        // The drain is a read and gets the same read
                        // timeout as every other read: a client that goes
                        // silent mid-line must not block the session
                        // forever.
                        let drained = if terminated {
                            Ok(Ok(last == Some(b'\r')))
                        } else {
                            timeout_at(
                                read_deadline(*max_read_duration_ms, self.deadline()),
                                drain_line(stream, last),
                            )
                            .await
                        };
                        let Ok(Ok(ended_crlf)) = drained else {
                            return Ok(EndReason::Closed);
                        };
                        if in_data {
                            after_bare_lf = !ended_crlf;
                        }
                        match session_state.state {
                            SmtpState::Data => {
                                // The line never reached the policy; abort
                                // the transfer the same way a policy size
                                // abort would.
                                let reply = self.data_line_too_long().await;
                                let _ = stream.write_all(&reply).await;
                                session_state.state = SmtpState::Discard;
                            }
                            // Already discarding: keep draining silently.
                            SmtpState::Discard => {}
                            _ => {
                                let _ = stream.write_all(Self::LINE_TOO_LONG).await;
                            }
                        }
                    }
                }
            }
            Ok(EndReason::Closed)
        }
    }

    /// Apply one line `msg` (including its line ending as received) in
    /// `state`.
    ///
    /// Returns the reply to send and the next state. Every command
    /// produces a reply — there is no silent error path; only message
    /// data lines and the end of a discarded transfer produce an empty
    /// reply.
    ///
    /// DATA framing (RFC 5321 Section 4.1.1.4 / 4.5.2): in `Data` and
    /// `Discard` states every line is message data — `RSET`, `QUIT`, and
    /// every other verb are content, never commands, so message text can
    /// never inject SMTP commands (the SMTP-smuggling class,
    /// CVE-2023-51764/51765/51766). The only exit from DATA is a line
    /// whose content is exactly `.` **with a CRLF ending** (the
    /// terminator is `<CRLF>.<CRLF>`); a bare-LF `.` is message data,
    /// never a terminator. Any other line beginning with `.` has that
    /// first dot removed before the line is handed to `recv_data`.
    fn handler(
        &mut self,
        state: &SmtpState,
        msg: &[u8],
    ) -> impl Future<Output = (Vec<u8>, SmtpState)> + Send
    where
        Self: Send,
    {
        async move {
            // Split the line into its content and the original line
            // ending, so data lines preserve the ending as received.
            let (content, ending): (&[u8], &[u8]) = match msg.strip_suffix(b"\n") {
                Some(s) => match s.strip_suffix(b"\r") {
                    Some(s2) => (s2, &b"\r\n"[..]),
                    None => (s, &b"\n"[..]),
                },
                None => (msg, &b""[..]),
            };

            // DATA framing first: in Data and Discard states the line is
            // message content, full stop. Verbs are only verbs outside
            // DATA.
            if matches!(state, SmtpState::Data | SmtpState::Discard) {
                // The one exit: <CRLF>.<CRLF>. A bare-LF `.` is data.
                if content == b"." && ending == b"\r\n" {
                    return match state {
                        SmtpState::Data => (self.end_data().await.into_reply(), SmtpState::Ready),
                        // An aborted transfer has ended: the transaction is
                        // over, so the policy must clear its envelope and
                        // any buffered data, exactly as for RSET (RFC 5321
                        // §4.1.1.4). The abort reply was already sent, so
                        // the reset's own reply is not.
                        _ => {
                            let _ = self.reset().await;
                            (Vec::new(), SmtpState::Ready)
                        }
                    };
                }
                if matches!(state, SmtpState::Data) {
                    // Dot-unstuffing: a data line starting with '.' has
                    // that first dot removed.
                    let unstuffed = content.strip_prefix(b".").unwrap_or(content);
                    let mut line = Vec::with_capacity(unstuffed.len() + ending.len());
                    line.extend_from_slice(unstuffed);
                    line.extend_from_slice(ending);
                    return match self.recv_data(&line).await {
                        DataControl::Continue => (Vec::new(), SmtpState::Data),
                        DataControl::Abort(reply) => (reply, SmtpState::Discard),
                    };
                }
                // Discard: swallow everything until the terminator.
                return (Vec::new(), SmtpState::Discard);
            }

            let (verb, arg) = split_verb(content);

            match (state, verb) {
                // RSET aborts the current transaction but the session stays
                // greeted (RFC 5321 Section 4.1.1.5): the next MAIL needs no
                // new EHLO. Unreachable in Data/Discard (handled above —
                // mid-DATA, RSET is message data).
                (_, v) if v.eq_ignore_ascii_case(b"rset") => {
                    let next = match state {
                        SmtpState::Idle => SmtpState::Idle,
                        SmtpState::Auth(return_to) => (**return_to).clone(),
                        _ => SmtpState::Ready,
                    };
                    (self.reset().await.into_reply(), next)
                }
                (_, v) if v.eq_ignore_ascii_case(b"quit") => (Self::QUIT.to_vec(), SmtpState::Quit),

                (&SmtpState::Idle | &SmtpState::Ready, v)
                    if v.eq_ignore_ascii_case(b"helo") || v.eq_ignore_ascii_case(b"ehlo") =>
                {
                    match arg
                        .map(<[u8]>::trim_ascii_end)
                        .and_then(|a| std::str::from_utf8(a).ok())
                    {
                        // RFC 5321 Section 4.1.1.1: a domain argument is
                        // required. Commands must be ASCII.
                        Some(arg) if !arg.is_empty() => {
                            match self.helo(v.eq_ignore_ascii_case(b"ehlo"), arg).await {
                                Control::Accept(reply) => (reply, SmtpState::Ready),
                                refused => (refused.into_reply(), SmtpState::Idle),
                            }
                        }
                        _ => (Self::SYNTAX_ERR.to_vec(), SmtpState::Idle),
                    }
                }

                // STARTTLS (RFC 3207): only before a transaction — in Data
                // or Discard state the verb is message data, which is the
                // RFC-correct response to a mid-transfer upgrade attempt.
                (&SmtpState::Idle | &SmtpState::Ready, v)
                    if v.eq_ignore_ascii_case(b"starttls") =>
                {
                    match self.starttls().await {
                        Control::Upgrade(reply) => (reply, SmtpState::TlsHandshake),
                        refused => (refused.into_reply(), state.clone()),
                    }
                }

                // AUTH (RFC 4954): the verb carries the SASL mechanism and
                // the optional base64 initial response.
                (&SmtpState::Idle | &SmtpState::Ready, v) if v.eq_ignore_ascii_case(b"auth") => {
                    let (mechanism, initial) = match arg.map(<[u8]>::trim_ascii_end) {
                        Some(arg) => match arg.iter().position(|&b| b == b' ') {
                            Some(i) => (
                                &arg[..i],
                                Some(
                                    std::str::from_utf8(arg[i + 1..].trim_ascii_end())
                                        .unwrap_or("")
                                        .as_bytes(),
                                ),
                            ),
                            None => (arg, None),
                        },
                        None => {
                            return (Self::SYNTAX_ERR.to_vec(), state.clone());
                        }
                    };
                    let Ok(mechanism) = std::str::from_utf8(mechanism) else {
                        return (Self::SYNTAX_ERR.to_vec(), state.clone());
                    };
                    match self.auth(mechanism, initial).await {
                        Control::Challenge(reply) => {
                            (reply, SmtpState::Auth(Box::new(state.clone())))
                        }
                        refused => (refused.into_reply(), state.clone()),
                    }
                }

                // Mid-authentication lines (RFC 4954 Section 4): the
                // base64 response, or `*` to abort.
                (SmtpState::Auth(return_to), _) => {
                    if content == b"*" {
                        (
                            b"501 5.7.0 Authentication aborted\r\n".to_vec(),
                            (**return_to).clone(),
                        )
                    } else {
                        match self.auth_line(content).await {
                            Control::Challenge(reply) => {
                                (reply, SmtpState::Auth(return_to.clone()))
                            }
                            done => (done.into_reply(), (**return_to).clone()),
                        }
                    }
                }

                (&SmtpState::Ready, v) if v.eq_ignore_ascii_case(b"mail") => {
                    match Self::envelope_arg(arg, b"from:") {
                        Ok(path) => {
                            let control = self.mail_from(path).await;
                            let next = control.next_after_envelope();
                            (control.into_reply(), next)
                        }
                        Err(reply) => (reply, SmtpState::Ready),
                    }
                }

                (&SmtpState::Ready, v) if v.eq_ignore_ascii_case(b"rcpt") => {
                    match Self::envelope_arg(arg, b"to:") {
                        Ok(path) => {
                            let control = self.rcpt_to(path).await;
                            let next = control.next_after_envelope();
                            (control.into_reply(), next)
                        }
                        Err(reply) => (reply, SmtpState::Ready),
                    }
                }

                (&SmtpState::Ready, v) if v.eq_ignore_ascii_case(b"data") => {
                    match self.start_data().await {
                        Control::Accept(reply) => (reply, SmtpState::Data),
                        refused => (refused.into_reply(), SmtpState::Ready),
                    }
                }

                // RFC 5321 §4.1.4: these may be used at any time outside
                // DATA, before HELO/EHLO too.
                (&SmtpState::Idle | &SmtpState::Ready, v)
                    if v.eq_ignore_ascii_case(b"vrfy")
                        || v.eq_ignore_ascii_case(b"noop")
                        || v.eq_ignore_ascii_case(b"help")
                        || v.eq_ignore_ascii_case(b"expn") =>
                {
                    (Self::OK.to_vec(), state.clone())
                }

                // A transaction command before HELO/EHLO is a sequencing
                // error (503), not an unknown command (500).
                (&SmtpState::Idle, v)
                    if v.eq_ignore_ascii_case(b"mail")
                        || v.eq_ignore_ascii_case(b"rcpt")
                        || v.eq_ignore_ascii_case(b"data") =>
                {
                    (Self::NEED_HELO.to_vec(), SmtpState::Idle)
                }

                // An unknown or out-of-state verb is refused but the
                // session keeps its state: dropping to Idle would silently
                // discard the envelope (a later MAIL would then see the
                // stale sender) and de-greet the session.
                _ => (Self::UNKNOWN.to_vec(), state.clone()),
            }
        }
    }

    /// Validate the argument `arg` of MAIL FROM / RCPT TO: an ASCII
    /// case-insensitive `prefix` (`from:`/`to:`) and a non-empty, UTF-8
    /// path.
    ///
    /// Returns the path after the prefix, trailing whitespace trimmed.
    ///
    /// # Errors
    ///
    /// The reply to send: [`SmtpSession::UNKNOWN`] when the prefix is
    /// missing, [`SmtpSession::SYNTAX_ERR`] for no argument, a non-UTF-8
    /// path or an empty path. Either way the session stays in Ready.
    fn envelope_arg<'a>(
        arg: Option<&'a [u8]>,
        prefix: &[u8],
    ) -> std::result::Result<&'a str, Vec<u8>> {
        let Some(arg) = arg else {
            return Err(Self::SYNTAX_ERR.to_vec());
        };
        if arg.len() < prefix.len() || !arg[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return Err(Self::UNKNOWN.to_vec());
        }
        let path = match std::str::from_utf8(arg[prefix.len()..].trim_ascii_end()) {
            Ok(path) => path,
            Err(_) => return Err(Self::SYNTAX_ERR.to_vec()),
        };
        if path.is_empty() {
            return Err(Self::SYNTAX_ERR.to_vec());
        }
        Ok(path)
    }
}

impl Line {
    /// Whether this is an empty complete line: EOF with nothing read.
    fn is_complete_and_empty(&self) -> bool {
        matches!(self, Line::Complete(line) if line.is_empty())
    }
}

#[cfg(test)]
mod tests;
