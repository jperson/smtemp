use super::*;
use tokio::io::duplex;

/// A configurable SmtpSession that records what the protocol machine
/// hands to the callbacks. Plain `do_*` methods hold the behavior so
/// the const overrides ([`SmallSession`]) can reuse it.
#[derive(Default)]
struct TestSession {
    helo: Option<String>,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    data_lines: Vec<Vec<u8>>,
    end_data_calls: usize,
    reset_calls: usize,
    reject_helo: bool,
    reject_start_data: bool,
    reject_end_data: bool,
    /// When set, abort the data transfer once more than this many
    /// bytes have been received.
    data_limit: Option<usize>,
    received_bytes: usize,
    /// STARTTLS policy: None refuses with 454; Some upgrades.
    offer_tls: Option<Vec<u8>>,
    tls_active: bool,
    tls_established_calls: usize,
    /// AUTH policy: None refuses; Some is the (user, password) pair
    /// accepted by PLAIN and LOGIN, and the challenge replies to
    /// expect.
    auth_users: Option<(String, String)>,
    authenticated: Option<String>,
    /// LOGIN continuation state.
    auth_login_user: Option<String>,
    /// The mechanism of the in-progress continuation.
    auth_pending: Option<&'static str>,
    /// Graceful-shutdown signal (None: never shuts down).
    shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    /// Connection deadline (None: no limit).
    deadline: Option<Instant>,
    /// How long `end_data` takes (simulated storage and checks).
    end_data_delay: Duration,
    /// When set, RCPT answers `Close` once this many were accepted.
    close_after_rcpts: Option<usize>,
}

impl TestSession {
    fn do_helo(&mut self, ehlo: bool, arg: &str) -> Control {
        let _ = ehlo;
        if self.reject_helo {
            return Control::reject(b"550 nope\r\n");
        }
        self.helo = Some(arg.to_string());
        Control::accept(b"250 hello\r\n")
    }

    fn do_starttls(&mut self) -> Control {
        if self.tls_active {
            return Control::reject(b"503 5.5.1 TLS already active\r\n");
        }
        match self.offer_tls.take() {
            Some(reply) => Control::upgrade(reply),
            None => Control::tempfail(b"454 4.7.0 TLS not available\r\n"),
        }
    }

    fn do_tls_established(&mut self) {
        self.tls_active = true;
        self.tls_established_calls += 1;
        self.helo = None;
        self.mail_from = None;
        self.authenticated = None;
    }

    fn verify(&mut self, user: &str, pass: &str) -> Control {
        match &self.auth_users {
            Some((u, p)) if u == user && p == pass => {
                self.authenticated = Some(user.to_string());
                Control::accept(b"235 2.7.0 Authentication successful\r\n")
            }
            _ => Control::reject(b"535 5.7.8 Authentication credentials invalid\r\n"),
        }
    }

    fn do_auth(&mut self, mechanism: &str, initial: Option<&[u8]>) -> Control {
        if !self.tls_active {
            return Control::reject(b"538 5.7.11 Encryption required for authentication\r\n");
        }
        if self.authenticated.is_some() {
            return Control::reject(b"503 5.5.1 Already authenticated\r\n");
        }
        let Some((_, _)) = &self.auth_users else {
            return Control::reject(b"502 5.5.1 Authentication not supported\r\n");
        };
        match mechanism {
            "PLAIN" => {
                let Some(initial) = initial else {
                    self.auth_pending = Some("PLAIN");
                    return Control::challenge(b"334 \r\n");
                };
                match decode_b64(initial).as_deref().and_then(decode_plain) {
                    Some((user, pass)) => self.verify(&user, &pass),
                    None => Control::reject(b"501 5.5.2 Invalid base64 data\r\n"),
                }
            }
            "LOGIN" => {
                if let Some(initial) = initial {
                    match decode_b64(initial) {
                        Some(user) => {
                            self.auth_login_user =
                                Some(String::from_utf8_lossy(&user).into_owned());
                            self.auth_pending = Some("LOGIN");
                            Control::challenge(b"334 UGFzc3dvcmQ6\r\n")
                        }
                        None => Control::reject(b"501 5.5.2 Invalid base64 data\r\n"),
                    }
                } else {
                    self.auth_pending = Some("LOGIN");
                    Control::challenge(b"334 VXNlcm5hbWU6\r\n")
                }
            }
            _ => Control::reject(b"504 5.5.4 Unrecognized authentication type\r\n"),
        }
    }

    fn do_auth_line(&mut self, line: &[u8]) -> Control {
        match decode_b64(line) {
            None => Control::reject(b"501 5.5.2 Invalid base64 data\r\n"),
            Some(data) => match self.auth_pending.take() {
                Some("PLAIN") => match decode_plain(&data) {
                    Some((user, pass)) => self.verify(&user, &pass),
                    None => Control::reject(b"501 5.5.2 Invalid PLAIN response\r\n"),
                },
                Some("LOGIN") => {
                    if let Some(user) = self.auth_login_user.take() {
                        let pass = String::from_utf8_lossy(&data).into_owned();
                        self.verify(&user, &pass)
                    } else {
                        self.auth_login_user = Some(String::from_utf8_lossy(&data).into_owned());
                        self.auth_pending = Some("LOGIN");
                        Control::challenge(b"334 UGFzc3dvcmQ6\r\n")
                    }
                }
                _ => Control::reject(b"501 5.5.2 No authentication in progress\r\n"),
            },
        }
    }

    fn do_mail_from(&mut self, path: &str) -> Control {
        self.mail_from = Some(path.to_string());
        Control::accept(Self::OK)
    }

    fn do_rcpt_to(&mut self, path: &str) -> Control {
        if self
            .close_after_rcpts
            .is_some_and(|n| self.rcpt_to.len() >= n)
        {
            return Control::close(b"421 4.7.0 Too many recipients, closing\r\n");
        }
        self.rcpt_to.push(path.to_string());
        Control::accept(Self::OK)
    }

    fn do_start_data(&mut self) -> Control {
        if self.reject_start_data {
            return Control::reject(b"503 5.5.1 No valid recipients\r\n");
        }
        Control::accept(Self::SEND_DATA)
    }

    fn do_recv_data(&mut self, line: &[u8]) -> DataControl {
        self.received_bytes += line.len();
        if let Some(limit) = self.data_limit
            && self.received_bytes > limit
        {
            return DataControl::Abort(b"552 5.3.4 too big\r\n".to_vec());
        }
        self.data_lines.push(line.to_vec());
        DataControl::Continue
    }

    fn do_end_data(&mut self) -> Control {
        self.end_data_calls += 1;
        if self.reject_end_data {
            return Control::reject(b"550 nope\r\n");
        }
        Control::accept(b"250 accepted\r\n")
    }

    fn do_reset(&mut self) -> Control {
        self.reset_calls += 1;
        self.mail_from = None;
        self.rcpt_to.clear();
        self.data_lines.clear();
        Control::accept(Self::OK)
    }
}

impl SmtpSession for TestSession {
    async fn server_greet(&self) -> Vec<u8> {
        b"220 test ready\r\n".to_vec()
    }

    async fn shutdown_signal(&self) {
        if let Some(mut rx) = self.shutdown.clone()
            && rx.wait_for(|&down| down).await.is_ok()
        {
            return;
        }
        std::future::pending::<()>().await
    }

    fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    async fn helo(&mut self, ehlo: bool, arg: &str) -> Control {
        self.do_helo(ehlo, arg)
    }

    async fn starttls(&mut self) -> Control {
        self.do_starttls()
    }

    async fn tls_established(&mut self) {
        self.do_tls_established()
    }

    async fn auth(&mut self, mechanism: &str, initial: Option<&[u8]>) -> Control {
        self.do_auth(mechanism, initial)
    }

    async fn auth_line(&mut self, line: &[u8]) -> Control {
        self.do_auth_line(line)
    }

    async fn mail_from(&mut self, path: &str) -> Control {
        self.do_mail_from(path)
    }

    async fn rcpt_to(&mut self, path: &str) -> Control {
        self.do_rcpt_to(path)
    }

    async fn start_data(&mut self) -> Control {
        self.do_start_data()
    }

    async fn recv_data(&mut self, line: &[u8]) -> DataControl {
        self.do_recv_data(line)
    }

    async fn end_data(&mut self) -> Control {
        tokio::time::sleep(self.end_data_delay).await;
        self.do_end_data()
    }

    async fn reset(&mut self) -> Control {
        self.do_reset()
    }
}

/// Same behavior as [`TestSession`] with tiny line caps, so framing
/// overflow can be tested without moving kilobytes through the duplex.
#[derive(Default)]
struct SmallSession(TestSession);

impl SmtpSession for SmallSession {
    const MAX_CMD_LINE: usize = 16;
    const MAX_AUTH_LINE: usize = 24;
    const MAX_DATA_LINE: usize = 32;

    async fn server_greet(&self) -> Vec<u8> {
        b"220 test ready\r\n".to_vec()
    }

    async fn helo(&mut self, ehlo: bool, arg: &str) -> Control {
        self.0.do_helo(ehlo, arg)
    }

    async fn starttls(&mut self) -> Control {
        self.0.do_starttls()
    }

    async fn tls_established(&mut self) {
        self.0.do_tls_established()
    }

    async fn auth(&mut self, mechanism: &str, initial: Option<&[u8]>) -> Control {
        self.0.do_auth(mechanism, initial)
    }

    async fn auth_line(&mut self, line: &[u8]) -> Control {
        self.0.do_auth_line(line)
    }

    async fn mail_from(&mut self, path: &str) -> Control {
        self.0.do_mail_from(path)
    }

    async fn rcpt_to(&mut self, path: &str) -> Control {
        self.0.do_rcpt_to(path)
    }

    async fn start_data(&mut self) -> Control {
        self.0.do_start_data()
    }

    async fn recv_data(&mut self, line: &[u8]) -> DataControl {
        self.0.do_recv_data(line)
    }

    async fn end_data(&mut self) -> Control {
        self.0.do_end_data()
    }

    async fn reset(&mut self) -> Control {
        self.0.do_reset()
    }
}

/// Drive one command through the handler and assert the reply and the
/// resulting state.
async fn expect(
    session: &mut TestSession,
    state: SmtpState,
    line: &[u8],
    want_reply: &[u8],
    want_next: SmtpState,
) {
    let (reply, next) = session.handler(&state, line).await;
    assert_eq!(reply, want_reply, "reply for {line:?}");
    assert_eq!(next, want_next, "next state for {line:?}");
}

#[tokio::test]
async fn helo_and_ehlo_advance_to_ready() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"HELO example.org\r\n",
        b"250 hello\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.helo.as_deref(), Some("example.org"));

    expect(
        &mut s,
        SmtpState::Idle,
        b"EHLO mail.example.net\r\n",
        b"250 hello\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.helo.as_deref(), Some("mail.example.net"));
}

/// The core of the binding-control design: a rejected HELO leaves the
/// session in Idle, so a client that ignores the rejection still
/// cannot proceed to MAIL.
#[tokio::test]
async fn rejected_helo_leaves_session_idle() {
    let mut s = TestSession {
        reject_helo: true,
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Idle,
        b"HELO example.org\r\n",
        b"550 nope\r\n",
        SmtpState::Idle,
    )
    .await;

    // The client ignores the 550 and tries to send mail anyway.
    expect(
        &mut s,
        SmtpState::Idle,
        b"MAIL FROM:<a@b>\r\n",
        TestSession::NEED_HELO,
        SmtpState::Idle,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Idle,
        b"RCPT TO:<c@d>\r\n",
        TestSession::NEED_HELO,
        SmtpState::Idle,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Idle,
        b"DATA\r\n",
        TestSession::NEED_HELO,
        SmtpState::Idle,
    )
    .await;
    assert_eq!(
        s.mail_from, None,
        "no envelope may be recorded before an accepted HELO"
    );
}

#[tokio::test]
async fn helo_without_argument_is_a_syntax_error() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"HELO\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Idle,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Idle,
        b"EHLO\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Idle,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Idle,
        b"HELO \r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Idle,
    )
    .await;
    assert_eq!(s.helo, None, "callback must not run on a syntax error");
}

/// A command argument that is not valid UTF-8 is a syntax error, not
/// a panic or a mojibake path.
#[tokio::test]
async fn command_with_invalid_utf8_arg_is_a_syntax_error() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"HELO \xff\xfe\xfd\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Idle,
    )
    .await;
    assert_eq!(s.helo, None);

    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<a@b>\xff\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.mail_from, None);
}

#[tokio::test]
async fn mail_from_requires_helo_first() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"MAIL FROM:<a@b>\r\n",
        TestSession::NEED_HELO,
        SmtpState::Idle,
    )
    .await;
    assert_eq!(s.mail_from, None);
}

#[tokio::test]
async fn mail_from_passes_the_path_to_the_callback() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<alice@example.org>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.mail_from.as_deref(), Some("<alice@example.org>"));

    // The null sender is a valid non-empty path.
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.mail_from.as_deref(), Some("<>"));
}

#[tokio::test]
async fn mail_argument_errors_keep_the_session_in_ready() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Ready,
    )
    .await;
    // A malformed keyword leaves the state unchanged (still Ready).
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL X:<a@b>\r\n",
        TestSession::UNKNOWN,
        SmtpState::Ready,
    )
    .await;
}

#[tokio::test]
async fn rcpt_argument_errors_keep_the_session_in_ready() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT TO:\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT FROM:<a@b>\r\n",
        TestSession::UNKNOWN,
        SmtpState::Ready,
    )
    .await;
}

#[tokio::test]
async fn rcpt_to_passes_the_path_to_the_callback() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT TO:<bob@example.net>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.rcpt_to, vec!["<bob@example.net>".to_string()]);
}

#[tokio::test]
async fn data_requires_ready_state() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"DATA\r\n",
        TestSession::NEED_HELO,
        SmtpState::Idle,
    )
    .await;
}

/// A rejected DATA (e.g. no valid recipients) leaves the session in
/// Ready, able to accept more RCPTs or a new MAIL.
#[tokio::test]
async fn rejected_start_data_stays_ready() {
    let mut s = TestSession {
        reject_start_data: true,
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        b"503 5.5.1 No valid recipients\r\n",
        SmtpState::Ready,
    )
    .await;

    // The client adds a recipient and retries DATA successfully.
    s.reject_start_data = false;
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT TO:<bob@example.net>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;
}

#[tokio::test]
async fn data_mode_records_lines_until_crlf_dot() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;

    // Message lines yield no reply and stay in Data mode.
    expect(
        &mut s,
        SmtpState::Data,
        b"line one\r\n",
        b"",
        SmtpState::Data,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Data,
        b"line two\r\n",
        b"",
        SmtpState::Data,
    )
    .await;
    assert_eq!(
        s.data_lines,
        vec![b"line one\r\n".to_vec(), b"line two\r\n".to_vec()]
    );
    assert_eq!(s.end_data_calls, 0);

    expect(
        &mut s,
        SmtpState::Data,
        b".\r\n",
        b"250 accepted\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.end_data_calls, 1);
}

/// Dot-unstuffing (RFC 5321 Section 4.5.2): a data line beginning with
/// '.' loses that dot before reaching the policy; ".." becomes ".".
#[tokio::test]
async fn dot_unstuffing() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Data,
        b".hidden\r\n",
        b"",
        SmtpState::Data,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Data,
        b"..two dots\r\n",
        b"",
        SmtpState::Data,
    )
    .await;
    expect(&mut s, SmtpState::Data, b"plain\r\n", b"", SmtpState::Data).await;
    // A bare-LF line is unstuffed and keeps its ending.
    expect(&mut s, SmtpState::Data, b".lf line\n", b"", SmtpState::Data).await;

    assert_eq!(
        s.data_lines,
        vec![
            b"hidden\r\n".to_vec(),
            b".two dots\r\n".to_vec(),
            b"plain\r\n".to_vec(),
            b"lf line\n".to_vec(),
        ]
    );
}

/// The terminator is exactly <CRLF>.<CRLF>. A bare-LF `.` is message
/// data (an empty line), never a terminator — this closes the
/// SMTP-smuggling parser differential (CVE-2023-51764 class).
#[tokio::test]
async fn lf_dot_is_message_data_not_a_terminator() {
    let mut s = TestSession::default();
    // Bare-LF dot: an empty line of data, still in DATA.
    expect(&mut s, SmtpState::Data, b".\n", b"", SmtpState::Data).await;
    assert_eq!(s.data_lines, vec![b"\n".to_vec()]);
    assert_eq!(s.end_data_calls, 0);

    // Only CRLF.CRLF terminates.
    expect(
        &mut s,
        SmtpState::Data,
        b".\r\n",
        b"250 accepted\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.end_data_calls, 1);
}

/// Message data is bytes, not text: 8-bit and invalid-UTF-8 content
/// reaches the policy verbatim.
#[tokio::test]
async fn data_lines_are_raw_bytes() {
    let mut s = TestSession::default();
    let raw = b"binary \xFF\xFE\x00 bytes\r\n";
    expect(&mut s, SmtpState::Data, raw, b"", SmtpState::Data).await;
    assert_eq!(s.data_lines, vec![raw.to_vec()]);
}

/// A size-abort replies once, discards the rest of the message until
/// the terminator, and returns the session to Ready.
#[tokio::test]
async fn data_size_abort_discards_until_dot() {
    let mut s = TestSession {
        data_limit: Some(10),
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;

    expect(&mut s, SmtpState::Data, b"short\r\n", b"", SmtpState::Data).await;
    // This line crosses the limit.
    expect(
        &mut s,
        SmtpState::Data,
        b"this line is too long\r\n",
        b"552 5.3.4 too big\r\n",
        SmtpState::Discard,
    )
    .await;

    // Remaining body lines are swallowed without being recorded or
    // mistaken for commands — including QUIT (message content, not a
    // command — the SMTP-smuggling class). The only exit is the
    // CRLF dot terminator.
    expect(
        &mut s,
        SmtpState::Discard,
        b"more body\r\n",
        b"",
        SmtpState::Discard,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Discard,
        b"QUIT\r\n",
        b"",
        SmtpState::Discard,
    )
    .await;
    s.mail_from = Some("a@b".into());
    assert_eq!(s.reset_calls, 0);
    expect(&mut s, SmtpState::Discard, b".\r\n", b"", SmtpState::Ready).await;
    // The aborted transaction is over: the policy was told (reset), so
    // its envelope and buffered data are gone and the next MAIL works.
    assert_eq!(s.reset_calls, 1);
    assert_eq!(s.mail_from, None);
    assert!(s.data_lines.is_empty());
    assert_eq!(s.end_data_calls, 0, "an aborted message is never delivered");
}

#[tokio::test]
async fn discarded_lines_swallowed_until_dot() {
    let mut s = TestSession {
        data_limit: Some(10),
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Data,
        b"this line is too long\r\n",
        b"552 5.3.4 too big\r\n",
        SmtpState::Discard,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Discard,
        b"more body\r\n",
        b"",
        SmtpState::Discard,
    )
    .await;
    expect(&mut s, SmtpState::Discard, b".\r\n", b"", SmtpState::Ready).await;
    assert_eq!(s.data_lines, Vec::<Vec<u8>>::new());

    // The session is usable again.
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<a@b>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
}

#[tokio::test]
async fn end_data_rejection_still_returns_to_ready() {
    let mut s = TestSession {
        reject_end_data: true,
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Data,
        b".\r\n",
        b"550 nope\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.end_data_calls, 1);
}

/// RSET aborts the transaction but the session stays greeted
/// (RFC 5321 Section 4.1.1.5): the next MAIL works without a new
/// EHLO.
#[tokio::test]
async fn rset_clears_envelope_and_keeps_the_session_greeted() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<a@b>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT TO:<c@d>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;

    expect(
        &mut s,
        SmtpState::Ready,
        b"RSET\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.reset_calls, 1);
    assert_eq!(s.mail_from, None, "RSET must clear the envelope");
    assert!(s.rcpt_to.is_empty());

    // The session is still greeted: MAIL works without a new EHLO.
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<e@f>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
}

/// SMTP smuggling (CVE-2023-51764 class): in DATA state, message
/// lines that look like commands — RSET, QUIT, MAIL, DATA, even a
/// bare-LF dot — are message content, never commands. The message
/// continues to its real CRLF.CRLF terminator and nothing inside the
/// body reaches the command parser.
#[tokio::test]
async fn smtp_smuggling_is_prevented() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;

    // Every one of these is message data.
    for line in [
        &b"RSET\r\n"[..],
        b"QUIT\r\n".as_slice(),
        b"MAIL FROM:<attacker@evil.example>\r\n".as_slice(),
        b"RCPT TO:<victim@example.org>\r\n".as_slice(),
        b"DATA\r\n".as_slice(),
        b".\n".as_slice(),
    ] {
        expect(&mut s, SmtpState::Data, line, b"", SmtpState::Data).await;
    }
    assert_eq!(s.reset_calls, 0, "nothing mid-DATA may abort the message");
    assert_eq!(s.end_data_calls, 0);
    assert_eq!(s.data_lines.len(), 6);

    // The real terminator ends the transaction; the body lines were
    // never commands.
    expect(
        &mut s,
        SmtpState::Data,
        b".\r\n",
        b"250 accepted\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.end_data_calls, 1);
    assert_eq!(s.mail_from, None, "no smuggled MAIL FROM may be recorded");
}

// -- AUTH (RFC 4954) -------------------------------------------------

fn b64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .encode(s)
        .into_bytes()
}

fn tls_session() -> TestSession {
    TestSession {
        tls_active: true,
        auth_users: Some(("alice".to_string(), "secret".to_string())),
        ..Default::default()
    }
}

#[tokio::test]
async fn auth_plain_with_initial_response() {
    let mut s = tls_session();
    // authzid NUL authcid NUL passwd, base64'd.
    let initial = b64("\0alice\0secret");
    expect(
        &mut s,
        SmtpState::Ready,
        [b"AUTH PLAIN ".as_slice(), &initial, b"\r\n"]
            .concat()
            .as_slice(),
        b"235 2.7.0 Authentication successful\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.authenticated.as_deref(), Some("alice"));

    // Bad credentials.
    let mut s = tls_session();
    let initial = b64("\0alice\0wrong");
    expect(
        &mut s,
        SmtpState::Ready,
        [b"AUTH PLAIN ".as_slice(), &initial, b"\r\n"]
            .concat()
            .as_slice(),
        b"535 5.7.8 Authentication credentials invalid\r\n",
        SmtpState::Ready,
    )
    .await;
}

#[tokio::test]
async fn auth_plain_continuation_and_abort() {
    let mut s = tls_session();
    // No initial response: the machine enters the continuation state,
    // remembering where to return (Ready).
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH PLAIN\r\n",
        b"334 \r\n",
        SmtpState::Auth(Box::new(SmtpState::Ready)),
    )
    .await;
    // The client completes the exchange.
    expect(
        &mut s,
        SmtpState::Auth(Box::new(SmtpState::Ready)),
        &b64("\0alice\0secret"),
        b"235 2.7.0 Authentication successful\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.authenticated.as_deref(), Some("alice"));

    // A client aborts with `*`: back to the remembered state.
    let mut s = tls_session();
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH PLAIN\r\n",
        b"334 \r\n",
        SmtpState::Auth(Box::new(SmtpState::Ready)),
    )
    .await;
    expect(
        &mut s,
        SmtpState::Auth(Box::new(SmtpState::Ready)),
        b"*\r\n",
        b"501 5.7.0 Authentication aborted\r\n",
        SmtpState::Ready,
    )
    .await;
}

#[tokio::test]
async fn auth_login_dance() {
    let mut s = tls_session();
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH LOGIN\r\n",
        b"334 VXNlcm5hbWU6\r\n", // base64 "Username:"
        SmtpState::Auth(Box::new(SmtpState::Ready)),
    )
    .await;
    expect(
        &mut s,
        SmtpState::Auth(Box::new(SmtpState::Ready)),
        &b64("alice"),
        b"334 UGFzc3dvcmQ6\r\n", // base64 "Password:"
        SmtpState::Auth(Box::new(SmtpState::Ready)),
    )
    .await;
    expect(
        &mut s,
        SmtpState::Auth(Box::new(SmtpState::Ready)),
        &b64("secret"),
        b"235 2.7.0 Authentication successful\r\n",
        SmtpState::Ready,
    )
    .await;
    assert_eq!(s.authenticated.as_deref(), Some("alice"));
}

#[tokio::test]
async fn auth_policy_gates() {
    // AUTH over a plaintext connection is refused (RFC 8310: the
    // password must not traverse an unencrypted channel).
    let mut s = tls_session();
    s.tls_active = false;
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH PLAIN\r\n",
        b"538 5.7.11 Encryption required for authentication\r\n",
        SmtpState::Ready,
    )
    .await;

    // No configured users: not supported.
    let mut s = TestSession {
        tls_active: true,
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH PLAIN\r\n",
        b"502 5.5.1 Authentication not supported\r\n",
        SmtpState::Ready,
    )
    .await;

    // Unsupported mechanism.
    let mut s = tls_session();
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH CRAM-MD5\r\n",
        b"504 5.5.4 Unrecognized authentication type\r\n",
        SmtpState::Ready,
    )
    .await;

    // AUTH without an argument is a syntax error.
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH\r\n",
        TestSession::SYNTAX_ERR,
        SmtpState::Ready,
    )
    .await;

    // Already authenticated.
    let mut s = tls_session();
    s.authenticated = Some("alice".to_string());
    expect(
        &mut s,
        SmtpState::Ready,
        b"AUTH PLAIN\r\n",
        b"503 5.5.1 Already authenticated\r\n",
        SmtpState::Ready,
    )
    .await;
}

#[tokio::test]
async fn quit_terminates_the_session() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"QUIT\r\n",
        TestSession::QUIT,
        SmtpState::Quit,
    )
    .await;
}

#[tokio::test]
async fn misc_commands_accepted_in_ready_state() {
    let mut s = TestSession::default();
    for cmd in [
        b"NOOP\r\n".as_slice(),
        b"VRFY user\r\n",
        b"HELP\r\n",
        b"EXPN list\r\n",
    ] {
        expect(
            &mut s,
            SmtpState::Ready,
            cmd,
            TestSession::OK,
            SmtpState::Ready,
        )
        .await;
    }
}

#[tokio::test]
async fn unknown_command_is_rejected() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"FROB\r\n",
        TestSession::UNKNOWN,
        SmtpState::Idle,
    )
    .await;
}

// -- STARTTLS (RFC 3207) -------------------------------------------

/// The policy's Upgrade verdict pauses the machine in TlsHandshake; a
/// refusal keeps the current state.
#[tokio::test]
async fn starttls_upgrade_and_refusal() {
    let mut s = TestSession {
        offer_tls: Some(b"220 2.0.0 Ready to start TLS\r\n".to_vec()),
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Ready,
        b"STARTTLS\r\n",
        b"220 2.0.0 Ready to start TLS\r\n",
        SmtpState::TlsHandshake,
    )
    .await;

    // Refused (no TLS available): the session stays where it was.
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Ready,
        b"STARTTLS\r\n",
        b"454 4.7.0 TLS not available\r\n",
        SmtpState::Ready,
    )
    .await;
    // Also valid from Idle (before HELO).
    expect(
        &mut s,
        SmtpState::Idle,
        b"STARTTLS\r\n",
        b"454 4.7.0 TLS not available\r\n",
        SmtpState::Idle,
    )
    .await;
}

/// STARTTLS mid-transaction is message data, not a command (RFC 3207
/// Section 4: the command must not be issued during a transfer).
#[tokio::test]
async fn starttls_during_data_is_message_data() {
    let mut s = TestSession {
        offer_tls: Some(b"220 2.0.0 Ready to start TLS\r\n".to_vec()),
        ..Default::default()
    };
    expect(
        &mut s,
        SmtpState::Data,
        b"STARTTLS\r\n",
        b"",
        SmtpState::Data,
    )
    .await;
    assert_eq!(s.data_lines, vec![b"STARTTLS\r\n".to_vec()]);
}

/// The driver contract: run writes the 220, returns TlsHandshake; the
/// resumed run does not re-greet and continues from the reset state.
#[tokio::test]
async fn starttls_pause_and_resume_over_duplex() {
    let (client, server) = duplex(1024);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();

    let task = tokio::spawn(async move {
        let mut session = TestSession {
            offer_tls: Some(b"220 2.0.0 Ready to start TLS\r\n".to_vec()),
            ..Default::default()
        };
        let mut stream = BufReader::new(server);
        let mut state = SessionState::default();
        let first = session
            .run(&mut stream, &peer, "example.org", &2000, &mut state)
            .await;

        // The driver: handshake goes here (abstracted away in this
        // test); the protocol restarts in Idle with no new greeting.
        session.do_tls_established();
        state.state = SmtpState::Idle;
        state.greeted = true;

        let second = session
            .run(&mut stream, &peer, "example.org", &2000, &mut state)
            .await;
        (session, first, second)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    assert_eq!(greet, "220 test ready\r\n");

    client.write_all(b"EHLO client.test\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 hello\r\n");

    client.write_all(b"STARTTLS\r\n").await.unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "220 2.0.0 Ready to start TLS\r\n"
    );

    // (TLS would be negotiated here.)

    // After the handshake the client re-issues EHLO; the server must
    // not re-send the banner.
    client.write_all(b"EHLO client.test\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 hello\r\n");

    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "221 Bye\r\n");
    drop(client);

    let (session, first, second) = task.await.unwrap();
    assert_eq!(first.unwrap(), EndReason::TlsHandshake);
    assert_eq!(second.unwrap(), EndReason::Closed);
    assert!(session.tls_active);
    // The pre-TLS HELO knowledge was discarded at the upgrade, then
    // legitimately re-established by the client's post-TLS EHLO.
    assert_eq!(session.tls_established_calls, 1);
    assert_eq!(session.helo.as_deref(), Some("client.test"));
}

#[tokio::test]
async fn verbs_are_case_insensitive() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"helo example.org\r\n",
        b"250 hello\r\n",
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"MaIl FrOm:<a@b>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"rCpT tO:<c@d>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"dAta\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Data,
        b".\r\n",
        b"250 accepted\r\n",
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"qUiT\r\n",
        TestSession::QUIT,
        SmtpState::Quit,
    )
    .await;
}

#[tokio::test]
async fn full_session_happy_path() {
    let mut s = TestSession::default();
    expect(
        &mut s,
        SmtpState::Idle,
        b"HELO client.example\r\n",
        b"250 hello\r\n",
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"MAIL FROM:<alice@example.org>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"RCPT TO:<bob@example.net>\r\n",
        TestSession::OK,
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"DATA\r\n",
        TestSession::SEND_DATA,
        SmtpState::Data,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Data,
        b"Subject: hi\r\n",
        b"",
        SmtpState::Data,
    )
    .await;
    expect(&mut s, SmtpState::Data, b"\r\n", b"", SmtpState::Data).await;
    expect(&mut s, SmtpState::Data, b"body\r\n", b"", SmtpState::Data).await;
    expect(
        &mut s,
        SmtpState::Data,
        b".\r\n",
        b"250 accepted\r\n",
        SmtpState::Ready,
    )
    .await;
    expect(
        &mut s,
        SmtpState::Ready,
        b"QUIT\r\n",
        TestSession::QUIT,
        SmtpState::Quit,
    )
    .await;

    assert_eq!(s.helo.as_deref(), Some("client.example"));
    assert_eq!(s.mail_from.as_deref(), Some("<alice@example.org>"));
    assert_eq!(s.rcpt_to, vec!["<bob@example.net>".to_string()]);
    assert_eq!(
        s.data_lines,
        vec![
            b"Subject: hi\r\n".to_vec(),
            b"\r\n".to_vec(),
            b"body\r\n".to_vec()
        ]
    );
    assert_eq!(s.end_data_calls, 1);
}

// -- Framing tests over an in-memory duplex (exercise `run`, the read
//    caps, and the greet/reply wire loop) -------------------------------

/// Read one reply line from the client side of the duplex.
async fn read_reply(client: &mut BufReader<tokio::io::DuplexStream>) -> String {
    let mut buf = String::new();
    client.read_line(&mut buf).await.unwrap();
    buf
}

#[tokio::test]
async fn full_session_over_duplex() {
    let (client, server) = duplex(1024);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();

    let task = tokio::spawn(async move {
        let mut session = TestSession::default();
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &2000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    assert_eq!(greet, "220 test ready\r\n");

    client.write_all(b"HELO client.example\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 hello\r\n");

    client.write_all(b"MAIL FROM:<a@b>\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 Ok\r\n");

    client.write_all(b"RCPT TO:<c@d>\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 Ok\r\n");

    client.write_all(b"DATA\r\n").await.unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "354 End data with <CR>.<CR><LF>\r\n"
    );

    // Stuffed lines arrive on the wire and reach the policy unstuffed.
    client
        .write_all(b".stuffed\r\n..dots\r\nplain\r\n.\r\n")
        .await
        .unwrap();
    assert_eq!(read_reply(&mut client).await, "250 accepted\r\n");

    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "221 Bye\r\n");
    drop(client);

    let (session, result) = task.await.unwrap();
    result.unwrap();
    assert_eq!(
        session.data_lines,
        vec![
            b"stuffed\r\n".to_vec(),
            b".dots\r\n".to_vec(),
            b"plain\r\n".to_vec()
        ]
    );
    assert_eq!(session.end_data_calls, 1);
    assert_eq!(session.helo.as_deref(), Some("client.example"));
}

/// Start `run` over a duplex with a TestSession wired to a shutdown
/// signal; returns the client side, the shutdown sender, and the task.
#[allow(clippy::type_complexity)]
fn spawn_with_shutdown() -> (
    BufReader<tokio::io::DuplexStream>,
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<(TestSession, Result<EndReason>)>,
) {
    let (client, server) = duplex(4096);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();
    let task = tokio::spawn(async move {
        let mut session = TestSession {
            shutdown: Some(rx),
            ..Default::default()
        };
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &5000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });
    (BufReader::new(client), tx, task)
}

/// Graceful shutdown between transactions: an idle session is told
/// `421` (RFC 5321 §3.8) and closed at once, without waiting for the
/// client's next command or the read timeout.
#[tokio::test]
async fn shutdown_ends_an_idle_session_with_421() {
    let (mut client, shutdown, task) = spawn_with_shutdown();
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    client.write_all(b"HELO client.example\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 hello\r\n");

    shutdown.send(true).unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "421 4.3.2 Service shutting down, try again later\r\n"
    );
    let (_, result) = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("session ends promptly")
        .unwrap();
    assert_eq!(result.unwrap(), EndReason::Closed);
}

/// Graceful shutdown during a transfer: the message in progress is
/// finished and answered normally; the `421` comes after its reply.
#[tokio::test]
async fn shutdown_lets_a_transfer_in_progress_finish() {
    let (mut client, shutdown, task) = spawn_with_shutdown();
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    for (cmd, reply) in [
        (&b"HELO client.example\r\n"[..], "250 hello\r\n"),
        (b"MAIL FROM:<a@b>\r\n", "250 Ok\r\n"),
        (b"RCPT TO:<c@d>\r\n", "250 Ok\r\n"),
        (b"DATA\r\n", "354 End data with <CR>.<CR><LF>\r\n"),
    ] {
        client.write_all(cmd).await.unwrap();
        assert_eq!(read_reply(&mut client).await, reply);
    }
    client.write_all(b"first line\r\n").await.unwrap();
    // Let the session read that line, then start shutting down.
    tokio::time::sleep(Duration::from_millis(50)).await;
    shutdown.send(true).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.write_all(b"second line\r\n.\r\n").await.unwrap();

    assert_eq!(read_reply(&mut client).await, "250 accepted\r\n");
    assert_eq!(
        read_reply(&mut client).await,
        "421 4.3.2 Service shutting down, try again later\r\n"
    );
    let (session, result) = task.await.unwrap();
    assert_eq!(result.unwrap(), EndReason::Closed);
    assert_eq!(session.end_data_calls, 1, "the message was completed");
    assert_eq!(session.data_lines.len(), 2);
}

/// Run `session` over a duplex; returns the client side (greeting
/// already read) and the task.
fn spawn_session(
    mut session: TestSession,
) -> (
    BufReader<tokio::io::DuplexStream>,
    tokio::task::JoinHandle<(TestSession, Result<EndReason>)>,
) {
    let (client, server) = duplex(4096);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();
    let task = tokio::spawn(async move {
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &5000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });
    (BufReader::new(client), task)
}

/// Send the HELO, MAIL, RCPT and DATA commands of a transaction over
/// `client`, checking each reply.
async fn open_transaction(client: &mut BufReader<tokio::io::DuplexStream>) {
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    for (cmd, reply) in [
        (&b"HELO client.example\r\n"[..], "250 hello\r\n"),
        (b"MAIL FROM:<a@b>\r\n", "250 Ok\r\n"),
        (b"RCPT TO:<c@d>\r\n", "250 Ok\r\n"),
        (b"DATA\r\n", "354 End data with <CR>.<CR><LF>\r\n"),
    ] {
        client.write_all(cmd).await.unwrap();
        assert_eq!(read_reply(client).await, reply);
    }
}

/// A `Close` from RCPT sends its `421` and ends the session: nothing
/// the client sends afterwards is processed.
#[tokio::test]
async fn close_from_rcpt_ends_the_session() {
    let (mut client, task) = spawn_session(TestSession {
        close_after_rcpts: Some(1),
        ..Default::default()
    });
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    for (cmd, reply) in [
        (&b"HELO client.example\r\n"[..], "250 hello\r\n"),
        (b"MAIL FROM:<a@b>\r\n", "250 Ok\r\n"),
        (b"RCPT TO:<c@d>\r\n", "250 Ok\r\n"),
        (
            b"RCPT TO:<e@f>\r\n",
            "421 4.7.0 Too many recipients, closing\r\n",
        ),
    ] {
        client.write_all(cmd).await.unwrap();
        assert_eq!(read_reply(&mut client).await, reply);
    }
    let _ = client.write_all(b"RCPT TO:<g@h>\r\n").await;
    let (session, result) = task.await.unwrap();
    assert_eq!(result.unwrap(), EndReason::Closed);
    assert_eq!(session.rcpt_to, vec!["<c@d>"]);
}

/// An idle session that reaches its deadline is told so (`421`) and
/// closed, even though the per-read timeout is longer.
#[tokio::test]
async fn deadline_ends_an_idle_session_with_421() {
    let (mut client, task) = spawn_session(TestSession {
        deadline: Some(Instant::now() + Duration::from_millis(200)),
        ..Default::default()
    });
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "421 4.4.2 Connection time limit reached, closing\r\n"
    );
    assert_eq!(task.await.unwrap().1.unwrap(), EndReason::Closed);
}

/// The deadline never cuts off a message whose terminator has
/// arrived: end-of-data runs past the deadline and its reply is still
/// sent, then the session ends. (Cutting it off after a store but
/// before the reply is what makes the client send it again.)
#[tokio::test]
async fn deadline_lets_end_of_data_finish_and_reply() {
    let (mut client, task) = spawn_session(TestSession {
        deadline: Some(Instant::now() + Duration::from_millis(300)),
        end_data_delay: Duration::from_millis(600),
        ..Default::default()
    });
    open_transaction(&mut client).await;
    client.write_all(b"body\r\n.\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 accepted\r\n");
    assert_eq!(
        read_reply(&mut client).await,
        "421 4.4.2 Connection time limit reached, closing\r\n"
    );
    let (session, result) = task.await.unwrap();
    assert_eq!(result.unwrap(), EndReason::Closed);
    assert_eq!(session.end_data_calls, 1);
}

/// A client that drips DATA past the deadline is cut off mid-transfer:
/// the message is never completed.
#[tokio::test]
async fn deadline_cuts_off_a_slow_transfer_before_end_of_data() {
    let (mut client, task) = spawn_session(TestSession {
        deadline: Some(Instant::now() + Duration::from_millis(300)),
        ..Default::default()
    });
    open_transaction(&mut client).await;
    client.write_all(b"line one\r\n").await.unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "421 4.4.2 Connection time limit reached, closing\r\n"
    );
    let (session, result) = task.await.unwrap();
    assert_eq!(result.unwrap(), EndReason::Closed);
    assert_eq!(session.end_data_calls, 0, "never completed");
}

/// SMTP smuggling, `<LF>.<CRLF>` variant (CVE-2023-51764): a `.` line
/// only terminates DATA when the line before it ended with CRLF.
/// After a bare-LF line, `.<CRLF>` is message data, so the smuggled
/// commands that follow stay in the body and never reach the
/// command parser.
#[tokio::test]
async fn lf_dot_crlf_does_not_terminate_data() {
    let (client, server) = duplex(4096);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();
    let task = tokio::spawn(async move {
        let mut session = TestSession::default();
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &2000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    client.write_all(b"HELO client.example\r\n").await.unwrap();
    read_reply(&mut client).await;
    client.write_all(b"MAIL FROM:<a@b>\r\n").await.unwrap();
    read_reply(&mut client).await;
    client.write_all(b"RCPT TO:<c@d>\r\n").await.unwrap();
    read_reply(&mut client).await;
    client.write_all(b"DATA\r\n").await.unwrap();
    read_reply(&mut client).await;

    client
        .write_all(b"first\n.\r\nMAIL FROM:<evil@x>\r\nlast\r\n.\r\n")
        .await
        .unwrap();
    // Exactly one end-of-data reply: the real terminator.
    assert_eq!(read_reply(&mut client).await, "250 accepted\r\n");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "221 Bye\r\n");
    drop(client);

    let (session, result) = task.await.unwrap();
    result.unwrap();
    assert_eq!(session.end_data_calls, 1);
    assert_eq!(
        session.data_lines,
        vec![
            b"first\n".to_vec(),
            b".\r\n".to_vec(),
            b"MAIL FROM:<evil@x>\r\n".to_vec(),
            b"last\r\n".to_vec(),
        ]
    );
    assert_eq!(session.mail_from.as_deref(), Some("<a@b>"));
}

/// RFC 4954 §4: an AUTH command line, and a line of an AUTH exchange,
/// may be far longer than 512 octets (here a 3000-byte password); any
/// other command over 512 octets is still refused.
#[tokio::test]
async fn auth_lines_may_exceed_the_command_limit() {
    let password = "p".repeat(3000);
    let (mut client, task) = spawn_session(TestSession {
        tls_active: true,
        auth_users: Some(("alice".to_string(), password.clone())),
        ..Default::default()
    });
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();

    let initial = String::from_utf8(b64(&format!("\0alice\0{password}"))).unwrap();
    assert!(initial.len() > 512);
    client
        .write_all(format!("AUTH PLAIN {initial}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "235 2.7.0 Authentication successful\r\n"
    );

    // The same length as a continuation line of a fresh exchange.
    let (mut client2, task2) = spawn_session(TestSession {
        tls_active: true,
        auth_users: Some(("alice".to_string(), password)),
        ..Default::default()
    });
    client2.read_line(&mut greet).await.unwrap();
    client2.write_all(b"AUTH PLAIN\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client2).await, "334 \r\n");
    client2
        .write_all(format!("{initial}\r\n").as_bytes())
        .await
        .unwrap();
    assert_eq!(
        read_reply(&mut client2).await,
        "235 2.7.0 Authentication successful\r\n"
    );

    // Any other long command: 500, and the session goes on.
    let long_helo = format!("HELO {}\r\n", "h".repeat(600));
    client.write_all(long_helo.as_bytes()).await.unwrap();
    assert_eq!(read_reply(&mut client).await, "500 5.5.2 Line too long\r\n");
    client.write_all(b"QUIT\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "221 Bye\r\n");
    assert!(task.await.unwrap().1.is_ok());
    client2.write_all(b"QUIT\r\n").await.unwrap();
    drop(task2);
}

/// RFC 5321 §4.1.4: NOOP, HELP, VRFY and EXPN work before HELO/EHLO
/// and leave the session where it was.
#[tokio::test]
async fn always_allowed_commands_work_before_helo() {
    let mut s = TestSession::default();
    for cmd in [&b"NOOP\r\n"[..], b"HELP\r\n", b"VRFY x\r\n", b"EXPN x\r\n"] {
        expect(
            &mut s,
            SmtpState::Idle,
            cmd,
            TestSession::OK,
            SmtpState::Idle,
        )
        .await;
    }
}

/// An over-long command line is answered with 500 and the session
/// continues with the next (valid) command.
#[tokio::test]
async fn oversized_command_line_is_rejected_and_session_continues() {
    let (client, server) = duplex(1024);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();

    let task = tokio::spawn(async move {
        let mut session = SmallSession::default();
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &2000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();

    // MAX_CMD_LINE is 16 for SmallSession; this line is 22 octets.
    client.write_all(b"AAAAAAAAAAAAAAAAAAAA\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "500 5.5.2 Line too long\r\n");

    // The session is unaffected.
    client.write_all(b"HELO x\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 hello\r\n");

    client.write_all(b"QUIT\r\n").await.unwrap();
    drop(client);
    let (_, result) = task.await.unwrap();
    result.unwrap();
}

/// An over-long data line aborts the transfer with 552, the rest of
/// the message is discarded until the terminator, and the session
/// returns to Ready.
#[tokio::test]
async fn oversized_data_line_aborts_and_discards() {
    let (client, server) = duplex(1024);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();

    let task = tokio::spawn(async move {
        let mut session = SmallSession::default();
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &2000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();

    for cmd in [
        &b"HELO x\r\n"[..],
        &b"MAIL FROM:<a@b>\r\n"[..],
        &b"RCPT TO:<c@d>\r\n"[..],
        &b"DATA\r\n"[..],
    ] {
        client.write_all(cmd).await.unwrap();
        read_reply(&mut client).await;
    }

    // MAX_DATA_LINE is 32 for SmallSession; this line is 41 octets.
    client.write_all(&[b'X'; 40]).await.unwrap();
    client.write_all(b"\r\n").await.unwrap();
    assert_eq!(
        read_reply(&mut client).await,
        "552 5.3.4 Line exceeds fixed maximum message line size\r\n"
    );

    // Subsequent body lines are swallowed silently.
    client.write_all(b"more body\r\n").await.unwrap();
    // The "." terminator ends the discard — with no reply.
    client.write_all(b".\r\n").await.unwrap();

    // The session is usable again, in Ready. SmallSession's 16-octet
    // command cap limits the command length; MAIL FROM:<a> is 15
    // octets and valid in Ready.
    client.write_all(b"MAIL FROM:<a>\r\n").await.unwrap();
    assert_eq!(read_reply(&mut client).await, "250 Ok\r\n");

    client.write_all(b"QUIT\r\n").await.unwrap();
    drop(client);
    let (session, result) = task.await.unwrap();
    result.unwrap();
    // The oversized line never reached the policy.
    assert_eq!(session.0.data_lines, Vec::<Vec<u8>>::new());
}

/// A client that sends an over-long line and then goes silent must
/// not block the session forever: the drain of the unterminated line
/// is subject to the same read timeout as every other read.
#[tokio::test]
async fn silent_client_mid_overflow_line_ends_the_session() {
    let (client, server) = duplex(1024);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();

    let task = tokio::spawn(async move {
        let mut session = SmallSession::default();
        let mut stream = BufReader::new(server);
        // Short read timeout: the drain must give up on this clock.
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &100,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();

    // 40 octets, no newline, then silence. MAX_DATA_LINE is 32 for
    // SmallSession, but this arrives in command (Idle) state, capped
    // at MAX_CMD_LINE = 16.
    client.write_all(&[b'X'; 40]).await.unwrap();

    // The run task must terminate on its own (drain read timeout);
    // awaiting it here is the assertion.
    let (session, result) = tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("session must end after the read timeout, not hang")
        .unwrap();
    result.unwrap();

    // The session ended before any reply was produced, and nothing
    // reached the policy.
    assert_eq!(session.0.data_lines, Vec::<Vec<u8>>::new());
    assert_eq!(session.0.end_data_calls, 0);
}

/// The client closing the connection ends the session cleanly.
#[tokio::test]
async fn eof_ends_the_session() {
    let (client, server) = duplex(1024);
    let peer: SocketAddr = "127.0.0.1:2525".parse().unwrap();

    let task = tokio::spawn(async move {
        let mut session = TestSession::default();
        let mut stream = BufReader::new(server);
        let result = session
            .run(
                &mut stream,
                &peer,
                "example.org",
                &2000,
                &mut SessionState::default(),
            )
            .await;
        (session, result)
    });

    let mut client = BufReader::new(client);
    let mut greet = String::new();
    client.read_line(&mut greet).await.unwrap();
    assert_eq!(greet, "220 test ready\r\n");

    drop(client);
    let (session, result) = task.await.unwrap();
    result.unwrap();
    assert_eq!(session.end_data_calls, 0);
}
