//! The SMTP policy for one connection. [`UserSession`] implements
//! [`smtp::SmtpSession`]: HELO, STARTTLS and AUTH, MAIL FROM (with SPF),
//! RCPT TO (through the recipient authority), and end of data (the From:
//! and bare-CR checks, DKIM, DMARC, the spool write and the fast-path
//! delivery). [`SessionConfig`] is what the server hands each session.

use serde::Serialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::str;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tracing::{info, instrument, warn};
use uuid::Uuid;

use crate::address::{
    clean_path, path_domain, size_param, unsafe_local_part, valid_helo, valid_reverse_path,
};
use crate::authority::{self, Resolution};
use crate::quota::{INSUFFICIENT_STORAGE, MAILBOX_FULL, StorageLimits};
use crate::verdict::{DkimSummary, DmarcSummary};
use crate::{auth, limit, sink, spool};
use smtp::SmtpSession;
use spf::SpfResult;

/// How long a single authority lookup may take before the RCPT is
/// refused with a temporary failure (fail-closed).
pub(crate) const AUTHORITY_TIMEOUT: Duration = Duration::from_secs(5);

/// The RCPT-time authority outcome after cache/timeout handling.
pub(crate) enum AuthorityAnswer {
    /// Accept: mail routes to the resolved recipient.
    Accept(authority::Recipient),
    /// The domain is not hosted here: relay access denied.
    NotHosted,
    /// The domain is hosted but the address cannot receive mail.
    Refuse {
        /// The domain's policy mode, for the refusal log.
        mode: authority::PolicyMode,
        /// Why, for the refusal log (never revealed to the sender).
        reason: authority::RefusalReason,
    },
    /// The authority could not be consulted (the error text): fail closed
    /// with 451.
    Unavailable(String),
}

/// RFC 7208 Section 8: the sender is not authorized to use the domain.
pub(crate) const SPF_FAILED: &[u8] = b"550 5.7.23 SPF validation failed\r\n";

/// RFC 7208 Section 8: transient failure while evaluating SPF; the client
/// may retry.
pub(crate) const SPF_TEMPFAIL: &[u8] = b"451 4.4.3 Temporary SPF failure\r\n";

/// RFC 7208 Section 8: the domain's SPF record is unusable.
pub(crate) const SPF_PERMERROR: &[u8] = b"550 5.7.7 SPF policy error\r\n";

/// RFC 5321 §4.1.1.1: the HELO/EHLO argument is not a domain or address
/// literal (it would be copied into `Received:`).
pub(crate) const BAD_HELO: &[u8] = b"501 5.5.2 Invalid HELO/EHLO domain\r\n";

/// An authenticated user's MAIL FROM is not one their login may use
/// (`--auth-senders`; RFC 3463 5.7.1, delivery not authorized).
pub(crate) const SENDER_NOT_OWNED: &[u8] =
    b"553 5.7.1 Sender address not owned by authenticated user\r\n";

/// An authenticated user's message has a `From:` author their login may
/// not use (RFC 3463 5.7.1).
pub(crate) const FROM_NOT_OWNED: &[u8] =
    b"550 5.7.1 From address not owned by authenticated user\r\n";

/// AUTH refused without checking: this session or its source IP has used
/// up its failure budget (RFC 4954 §6: temporary authentication failure).
pub(crate) const AUTH_TOO_MANY_FAILURES: &[u8] =
    b"454 4.7.0 Too many failed authentication attempts, try again later\r\n";

/// AUTH refused without checking: every password-check slot stayed busy
/// for [`auth::AUTH_CHECK_WAIT`] (AUDIT P9). Temporary, and counted as no
/// failure: the client should retry.
pub(crate) const AUTH_BUSY: &[u8] = b"454 4.7.0 Authentication service busy, try again later\r\n";

/// Malformed address in a MAIL FROM path.
pub(crate) const BAD_ADDRESS: &[u8] = b"501 5.1.7 Bad sender address syntax\r\n";

/// Malformed or unacceptable address in a RCPT TO path (RFC 3463: 5.1.3
/// bad destination mailbox address syntax).
pub(crate) const BAD_RCPT: &[u8] = b"553 5.1.3 Bad recipient address syntax\r\n";

/// The source IP's share of DNS-backed checks stayed exhausted for the
/// whole wait ([`limit::DNS_LIMIT_WAIT`]); retryable.
pub(crate) const DNS_BUSY: &[u8] =
    b"451 4.7.0 Too many concurrent DNS checks from your address, try again later\r\n";

/// The header block has a bare CR (RFC 5322 §2.2: CR only occurs in
/// CRLF). Refused because parsers disagree on where such a line ends.
pub(crate) const BARE_CR_IN_HEADER: &[u8] = b"550 5.6.0 Message header contains a bare CR\r\n";

/// The header block has more than [`MAX_HEADER_FIELDS`] fields. Refused
/// before any header is parsed, since the parsers hold an entry per
/// field.
pub(crate) const TOO_MANY_HEADER_FIELDS: &[u8] =
    b"552 5.3.4 Message header has too many fields\r\n";

/// The DMARC policy lookup failed (SERVFAIL, query timeout): deferred,
/// never treated as "no policy".
pub(crate) const DMARC_TEMPFAIL: &[u8] =
    b"451 4.4.3 Temporary failure looking up the sender's DMARC policy, try again later\r\n";

/// The end-of-data DNS work (DKIM key lookups plus the DMARC policy
/// fetch) didn't finish within [`END_OF_DATA_DNS_DEADLINE`]; retryable.
pub(crate) const EOD_DNS_TIMEOUT: &[u8] =
    b"451 4.4.3 Message checks timed out waiting for DNS, try again later\r\n";

/// The overall time limit for end-of-data DNS work: every DKIM key lookup
/// and the DMARC policy fetch together. Without it,
/// up to 5 signatures (`dkim::MAX_SIGNATURES`) each waiting the 5 s
/// per-query timeout, plus the DMARC fetch, could run past the connection
/// cap, dropping the session with no reply. The same 20 s as
/// `spf::EVALUATION_DEADLINE`; running out is a temporary failure, never a
/// permanent rejection (skipping the checks would fail DMARC and reject
/// legitimate mail).
pub const END_OF_DATA_DNS_DEADLINE: Duration = Duration::from_secs(20);

/// A recipient's mailbox usage couldn't be measured for its quota check
/// (fail closed: the sender retries).
pub(crate) const MAILBOX_CHECK_FAILED: &[u8] =
    b"451 4.3.0 Mailbox check failed, try again later\r\n";

/// RFC 5321 Section 4.5.3.1.8: at least 100 recipients.
pub(crate) const MAX_RCPT: usize = 100;

/// RFC 5321 Section 3.3: DATA with no accepted recipients.
pub(crate) const NO_RECIPIENTS: &[u8] = b"503 5.5.1 No valid recipients\r\n";

/// RFC 5321 Section 4.2.3.4 / 6.2: the message exceeds the advertised size
/// limit; the rest of the transfer is discarded.
pub(crate) const MESSAGE_TOO_BIG: &[u8] =
    b"552 5.3.4 Message size exceeds fixed maximum message size\r\n";

/// Returns the MAIL FROM reply for SPF `result` on the sender identity
/// (RFC 7208 Section 8): Pass/Neutral/SoftFail/None are accepted (the
/// result is logged for downstream policy), Fail and PermError are
/// permanent rejections, TempError is retryable.
pub(crate) fn mail_from_reply(result: &SpfResult) -> smtp::Control {
    use smtp::Control;
    match result {
        SpfResult::Pass | SpfResult::Neutral | SpfResult::SoftFail | SpfResult::None => {
            Control::accept(UserSession::OK)
        }
        SpfResult::Fail => Control::reject(SPF_FAILED),
        SpfResult::TempError => Control::tempfail(SPF_TEMPFAIL),
        SpfResult::PermError => Control::reject(SPF_PERMERROR),
    }
}

/// Log why the SPF evaluation of `identity` (helo or mail_from) for
/// `domain` ended in `error` (the error is otherwise only visible as the
/// TempError/PermError it maps to). An exceeded
/// evaluation deadline is a `warn`: it means slow or unresponsive DNS for
/// the sender's records, which operators should see.
pub(crate) fn log_spf_error(identity: &str, domain: &str, error: &spf::SpfError) {
    match error {
        spf::SpfError::Deadline(limit) => warn!(
            identity,
            domain,
            limit_ms = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX),
            "spf evaluation exceeded its time limit; temperror"
        ),
        other => info!(identity, domain, error = %other, "spf evaluation error"),
    }
}

/// Log that a check was refused because its source IP's DNS share stayed
/// exhausted (`stage`: helo, mail_from, end_of_data). The session's span
/// already carries the peer.
pub(crate) fn log_dns_busy(stage: &str) {
    warn!(
        stage,
        wait_ms = u64::try_from(limit::DNS_LIMIT_WAIT.as_millis()).unwrap_or(u64::MAX),
        "per-IP DNS limit: no permit within the wait; temporary failure"
    );
}

pub(crate) use smtp::ListenerMode;

/// Serialize a [`ListenerMode`] by name in the session record.
fn serialize_mode<S: serde::Serializer>(mode: &ListenerMode, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(mode.name())
}

/// `421` for a connection, or source IP, that has had too many recipients
/// refused (address probing): the session ends and the sender retries
/// later.
pub(crate) const TOO_MANY_REFUSED: &[u8] =
    b"421 4.7.0 Too many refused recipients, closing connection\r\n";

/// `530`: a submission listener requires AUTH before MAIL FROM (RFC 4954
/// §6).
pub(crate) const AUTH_REQUIRED: &[u8] = b"530 5.7.0 Authentication required\r\n";

/// One mail transaction (RFC 5321 §3.3): created when MAIL FROM is
/// accepted, dropped at end of data, RSET (including the reset after an
/// aborted transfer), a new HELO/EHLO, or STARTTLS. Owning a message's
/// state in one value means ending the transaction is dropping it: no
/// field can be forgotten and carried into the next message.
#[derive(Serialize)]
pub(crate) struct Transaction {
    /// The envelope sender (brackets removed; `""` for the null sender).
    mail_from: String,
    /// The size the client declared with `MAIL FROM ... SIZE=` (RFC 1870),
    /// checked against each recipient's limit at RCPT time.
    #[serde(skip)]
    declared_size: Option<u64>,
    /// SPF verdict for the MAIL FROM identity; `None` for authenticated
    /// sessions (SPF skipped).
    spf_result: Option<SpfResult>,
    /// Accepted recipients with their authority-resolved routing.
    rcpt_to: Vec<spool::SpoolRcpt>,
    /// The size limit: the server's, lowered to the accepted recipients'
    /// domain limit (`max-message-bytes`) when their domain set one. Every
    /// recipient shares it (see `rcpt_to`).
    #[serde(skip)]
    limit: usize,
    /// The message so far, raw bytes exactly as received (only while
    /// within `limit`).
    #[serde(skip)]
    data: Vec<u8>,
    /// Bytes of message data received, including any past `limit`.
    #[serde(skip)]
    received: usize,
    /// The quota of each mailbox the accepted recipients route to that
    /// has one (lowercased mailbox, quota bytes), as checked at RCPT; see
    /// [`UserSession::recheck_quotas_for_size`].
    #[serde(skip)]
    quotas: Vec<(String, u64)>,
}

impl Transaction {
    /// A transaction for the accepted envelope sender `mail_from`, with
    /// the declared size `declared_size`, the sender's SPF verdict
    /// `spf_result`, and the server's size limit `limit`.
    fn new(
        mail_from: String,
        declared_size: Option<u64>,
        spf_result: Option<SpfResult>,
        limit: usize,
    ) -> Self {
        Transaction {
            mail_from,
            declared_size,
            spf_result,
            rcpt_to: Vec::new(),
            limit,
            data: Vec::new(),
            received: 0,
            quotas: Vec::new(),
        }
    }

    /// Returns the domains of the accepted recipients, lowercased, sorted
    /// and deduplicated, for logs.
    fn rcpt_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = self
            .rcpt_to
            .iter()
            .filter_map(|r| path_domain(&r.address).map(str::to_ascii_lowercase))
            .collect();
        domains.sort();
        domains.dedup();
        domains
    }
}

/// The state of one SMTP connection: the [`smtp::SmtpSession`]
/// implementation that applies this server's policy (HELO and MAIL FROM
/// SPF, recipient authority, size limits, AUTH, end-of-data DKIM/DMARC,
/// spooling and fast-path delivery). Borrows the shared
/// [`SessionConfig`] for its lifetime; serialized fields form the session
/// log record.
#[derive(Serialize)]
pub struct UserSession {
    /// The mail transaction in progress, from an accepted MAIL FROM to end
    /// of data or RSET; `None` between transactions. Everything that
    /// belongs to one message lives in it, so nothing outlives the message.
    /// Logged with the session (flattened) when the connection ends
    /// mid-transaction.
    #[serde(flatten)]
    txn: Option<Transaction>,

    /// Unique ID of this connection, for log correlation.
    pub session_id: Uuid,
    /// This server's domain.
    domain: String,
    /// The connected client.
    peer: SocketAddr,

    /// The accepted HELO/EHLO identity.
    helo: Option<String>,
    /// SPF verdict for the HELO/EHLO identity; `None` before HELO and for
    /// address-literal HELOs.
    spf_helo: Option<SpfResult>,
    /// DKIM verdicts of the last message on this connection that reached
    /// the DKIM check, for the session log (at most
    /// `dkim::MAX_SIGNATURES`; per message, so the record stays bounded).
    /// Never used for DMARC, which only sees the current message's.
    dkim: Vec<DkimSummary>,
    /// Number of completed message transactions on this connection.
    pub(crate) message_count: usize,
    /// Whether STARTTLS was accepted and the TLS handshake completed.
    pub(crate) tls_active: bool,
    /// Whether a TLS acceptor was configured (advertised via EHLO).
    starttls_available: bool,
    /// The authenticated identity for this connection, if any.
    authenticated: Option<String>,
    /// The listener this connection arrived on (set by the driver;
    /// [`ListenerMode::Mx`] by default).
    #[serde(serialize_with = "serialize_mode")]
    pub(crate) mode: ListenerMode,
    /// Failed AUTH attempts on this connection (capped at
    /// [`auth::MAX_FAILURES_PER_SESSION`]; survives STARTTLS).
    auth_failures: u32,
    /// AUTH LOGIN continuation state: the user name already received.
    auth_login_user: Option<String>,
    /// The mechanism of the in-progress AUTH continuation.
    auth_pending: Option<&'static str>,
    /// Cache of *accepted* resolutions for the transaction in progress,
    /// keyed by lowercased address. Refusals are never cached — every
    /// refusal must reach the authority (the "exactly once" invariant).
    /// Emptied whenever a transaction ends ([`Self::end_transaction`]), so
    /// it holds at most [`MAX_RCPT`] entries and one connection can't grow
    /// it with every address it has ever been accepted for
    /// (AUDIT_20261126 R3); the next transaction asks the authority again,
    /// which also picks up a mailbox revoked in the meantime.
    #[serde(skip_serializing)]
    rcpt_cache: HashMap<String, authority::Recipient>,
    /// DMARC verdict of the last completed message, for the session log.
    dmarc: Option<DmarcSummary>,
    /// Recipients refused on this connection (unknown addresses and relay
    /// attempts). Per connection, not per transaction: RSET doesn't reset
    /// it.
    refused_rcpts: u32,
    /// The shared configuration this session was created from: limits,
    /// the DNS client, AUTH, the authority, the spool and the sink.
    #[serde(skip_serializing)]
    cfg: Arc<SessionConfig>,
    /// When the connection must end (see `SmtpSession::deadline`).
    #[serde(skip_serializing)]
    deadline: Option<Instant>,
    /// Graceful-shutdown signal (see `SmtpSession::shutdown_signal`).
    #[serde(skip_serializing)]
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl UserSession {
    /// A fresh session for the new `connection`, configured from `cfg`.
    pub fn new(connection: smtp::Connection, cfg: Arc<SessionConfig>) -> Self {
        let smtp::Connection {
            peer,
            mode,
            starttls_available,
            deadline,
            shutdown,
        } = connection;
        UserSession {
            session_id: Uuid::new_v4(),

            domain: cfg.domain.clone(),
            peer,

            helo: None,
            spf_helo: None,
            dkim: Vec::new(),
            message_count: 0,
            tls_active: false,
            starttls_available,
            authenticated: None,
            mode,
            auth_failures: 0,
            auth_login_user: None,
            auth_pending: None,
            rcpt_cache: HashMap::new(),
            dmarc: None,
            refused_rcpts: 0,
            txn: None,
            cfg,
            deadline,
            shutdown,
        }
    }

    /// Abandon the transaction in progress, if any, dropping its envelope,
    /// verdicts and buffered data (the allocation too: an aborted 10 MiB
    /// transfer must not keep its memory for the rest of the session).
    fn clear_envelope(&mut self) {
        drop(self.end_transaction());
    }

    /// End the transaction in progress: take it out of the session (`None`
    /// without one) and drop the state that belongs to it alone, the
    /// recipient cache.
    fn end_transaction(&mut self) -> Option<Transaction> {
        self.rcpt_cache = HashMap::new();
        self.txn.take()
    }

    /// Log a message refused for its size (`stage`: mail_from, rcpt_to,
    /// data, or data_line), with the offending `size` if known, the
    /// `limit` it exceeded and a human-readable `detail`. Envelope and
    /// sizes only, never content.
    fn log_size_refusal(&self, stage: &str, size: Option<u64>, limit: usize, detail: &str) {
        info!(
            stage,
            size,
            limit,
            server_limit = self.cfg.max_data,
            mail_from = ?self.txn.as_ref().map(|t| &t.mail_from),
            recipients = self.txn.as_ref().map_or(0, |t| t.rcpt_to.len()),
            rcpt_domains = ?self.txn.as_ref().map(Transaction::rcpt_domains),
            detail,
            "message refused: size limit"
        );
    }

    /// Count a refused recipient against this connection's and its source
    /// IP's probing budgets.
    fn count_refusal(&mut self) {
        self.refused_rcpts = self.refused_rcpts.saturating_add(1);
        self.cfg.probing.record_refusal(self.peer.ip());
    }

    /// Whether a watched filesystem is below the free-disk floor (logged
    /// at `warn` when it is).
    fn storage_is_low(&self) -> bool {
        match self.cfg.storage.low_disk() {
            Some((dir, free)) => {
                warn!(
                    dir = %dir.display(),
                    free_bytes = free,
                    min_free_disk_bytes = self.cfg.storage.min_free_disk,
                    "storage low; deferring new mail"
                );
                true
            }
            None => false,
        }
    }

    /// Apply the mailbox quota to the recipient `address`, routed to
    /// `mailbox`, whose authority set the quota `authority_quota` (see
    /// [`StorageLimits::quota_for`]): its stored bytes
    /// ([`sink::DeliverySink::usage`]) plus any
    /// size declared at MAIL FROM must fit.
    ///
    /// The copies this transaction has already accepted for the same
    /// mailbox (catch-all addresses, aliases) count too, though nothing is
    /// stored yet, each at the declared size. Otherwise every recipient of
    /// one message would be checked against the same reading, and one
    /// message to 100 addresses could put 100 copies into a full mailbox.
    /// The first copy is still checked at its declared size (0 if none),
    /// so a mailbox ends up at most one message over its quota.
    ///
    /// Without a declared size nothing is known yet about what the copies
    /// cost, so none is reserved here; [`Self::recheck_quotas_for_size`]
    /// checks them at end of data at their real size, to the same bound.
    /// (Reserving the size limit instead defers every copy after the first
    /// whenever the quota is no larger than the limit, as at the shipped
    /// defaults: AUDIT_20261126 R8.)
    ///
    /// Returns `None` when the recipient may be accepted (or there is no
    /// quota), `452 4.2.2` when the mailbox is full, and `451` when
    /// its usage can't be measured (fail closed: the sender retries).
    async fn check_mailbox_quota(
        &self,
        address: &str,
        mailbox: &str,
        authority_quota: Option<u64>,
    ) -> Option<smtp::Control> {
        let quota = self.cfg.storage.quota_for(authority_quota)?;
        let declared = self.txn.as_ref().and_then(|t| t.declared_size);
        let incoming = declared.unwrap_or(0);
        let pending_copies = self.txn.as_ref().map_or(0, |t| {
            t.rcpt_to
                .iter()
                .filter(|r| r.mailbox.eq_ignore_ascii_case(mailbox))
                .count()
        }) as u64;
        let pending = pending_copies.saturating_mul(incoming);
        match self.cfg.sink.usage(mailbox).await {
            Ok(usage) if crate::quota::has_room(quota, usage.saturating_add(pending), incoming) => {
                None
            }
            Ok(usage) => {
                info!(
                    rcpt = %address,
                    mailbox = %mailbox,
                    usage_bytes = usage,
                    pending_copies,
                    pending_bytes = pending,
                    declared_bytes = incoming,
                    quota_bytes = quota,
                    "recipient deferred: mailbox over quota"
                );
                Some(smtp::Control::tempfail(MAILBOX_FULL))
            }
            Err(e) => {
                warn!(rcpt = %address, mailbox = %mailbox, error = %format!("{e:#}"), "mailbox usage unavailable; refusing temporarily");
                Some(smtp::Control::tempfail(MAILBOX_CHECK_FAILED))
            }
        }
    }

    /// At end of data, check the mailbox quotas again when the message is
    /// larger than the size `declared` at MAIL FROM, or when no size was
    /// declared.
    ///
    /// [`Self::check_mailbox_quota`] counts the copies a transaction adds
    /// to one mailbox at the declared size, which the sender chooses: with
    /// `SIZE=10`, a hundred catch-all recipients all fit, and a hundred
    /// copies of the real message would be stored. Without `SIZE=` it
    /// counts them at nothing. So for a message of `received` bytes over
    /// its declaration (or with none), each mailbox in `quotas` (see
    /// [`Transaction::quotas`]) must have room for the copies `rcpt_to`
    /// routes to it at their real size: at most one message over the
    /// quota. An honest estimate (the size at most the declaration)
    /// changes nothing.
    ///
    /// Returns `None` when every copy fits (or nothing needs checking),
    /// `452 4.2.2` when one mailbox would go over, and `451` when a usage
    /// can't be measured.
    pub(super) async fn recheck_quotas_for_size(
        &self,
        declared: Option<u64>,
        received: u64,
        rcpt_to: &[spool::SpoolRcpt],
        quotas: &[(String, u64)],
    ) -> Option<smtp::Control> {
        if declared.is_some_and(|declared| received <= declared) {
            return None;
        }
        for (mailbox, quota) in quotas {
            let copies = rcpt_to
                .iter()
                .filter(|r| r.mailbox.eq_ignore_ascii_case(mailbox))
                .count() as u64;
            let others = copies.saturating_sub(1).saturating_mul(received);
            match self.cfg.sink.usage(mailbox).await {
                Ok(usage) if crate::quota::has_room(*quota, usage.saturating_add(others), 0) => {}
                Ok(usage) => {
                    info!(
                        mailbox = %mailbox,
                        usage_bytes = usage,
                        copies,
                        received_bytes = received,
                        declared_bytes = declared,
                        quota_bytes = quota,
                        "message deferred: its copies at their real size don't fit the mailbox quota"
                    );
                    return Some(smtp::Control::tempfail(MAILBOX_FULL));
                }
                Err(e) => {
                    warn!(mailbox = %mailbox, error = %format!("{e:#}"), "mailbox usage unavailable; refusing temporarily");
                    return Some(smtp::Control::tempfail(MAILBOX_CHECK_FAILED));
                }
            }
        }
        None
    }

    /// Check `user`/`pass` against `auth` (an argon2id check on the
    /// blocking pool, rate-limited per source IP; see
    /// [`auth::AuthConfig::check`]); on a match, the session becomes
    /// authenticated as `user`.
    ///
    /// Returns `235` on success and `535` on a mismatch. Once this
    /// session has failed [`auth::MAX_FAILURES_PER_SESSION`] times, or
    /// its IP has used up its failure budget, returns `454` without
    /// checking anything; so does a check slot that stays busy for
    /// [`auth::AUTH_CHECK_WAIT`] (counted as no failure).
    async fn verify_credentials(
        &mut self,
        auth: &Arc<auth::AuthConfig>,
        user: &str,
        pass: &str,
    ) -> smtp::Control {
        if self.auth_failures >= auth::MAX_FAILURES_PER_SESSION {
            return smtp::Control::tempfail(AUTH_TOO_MANY_FAILURES);
        }
        // Never log the password.
        match auth.check(self.peer.ip(), user, pass).await {
            auth::AuthCheck::Accepted => {
                self.authenticated = Some(user.to_string());
                info!(user = %user, "authenticated");
                smtp::Control::accept(b"235 2.7.0 Authentication successful\r\n")
            }
            auth::AuthCheck::Rejected => {
                self.auth_failures += 1;
                info!(user = %user, failures = self.auth_failures, "authentication failed");
                smtp::Control::reject(b"535 5.7.8 Authentication credentials invalid\r\n")
            }
            auth::AuthCheck::Blocked => {
                warn!(user = %user, "authentication refused: too many failures from this address");
                smtp::Control::tempfail(AUTH_TOO_MANY_FAILURES)
            }
            auth::AuthCheck::Busy => {
                // No slot freed in time; nothing was checked, so this
                // counts against neither the session nor the IP budget.
                warn!(user = %user, "authentication refused: check slots busy");
                smtp::Control::tempfail(AUTH_BUSY)
            }
        }
    }
}

impl smtp::SmtpSession for UserSession {
    #[instrument(skip(self), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn server_greet(&self) -> Vec<u8> {
        format!("220 {} SMTP service ready\r\n", self.domain).into_bytes()
    }

    #[instrument(skip(self, arg), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn helo(&mut self, ehlo: bool, arg: &str) -> smtp::Control {
        let h = arg.trim();
        if !valid_helo(h) {
            // Refused before it is recorded: the rejected HELO leaves the
            // session Idle, so nothing reaches the spool or `Received:`.
            info!(helo = ?h, "helo refused: invalid identity");
            return smtp::Control::reject(BAD_HELO);
        }
        self.helo = Some(h.to_string());

        // RFC 7208 Section 2.4: evaluate the HELO identity against the
        // HELO name itself, with the macro sender postmaster@HELO.
        // Address literals publish no SPF. A definitive Fail is
        // rejected; every other outcome defers to the MAIL FROM check.
        // Not on submission listeners: a mail client sends from whatever
        // network it is on, which no HELO record will authorize, and must
        // be able to reach AUTH.
        self.spf_helo = if h.starts_with('[') || self.mode.is_submission() {
            None
        } else {
            // The evaluation holds one of this source IP's DNS permits
            // (DESIGN §9). If none frees up in time, the HELO identity
            // is TempError, which never rejects HELO: MAIL FROM decides.
            match self.cfg.dns_limit.acquire(self.peer.ip()).await {
                Err(limit::DnsBusy) => {
                    log_dns_busy("helo");
                    Some(SpfResult::TempError)
                }
                Ok(_permit) => match spf::check_host(
                    &spf::DotResolver::shared(self.cfg.dns.clone()),
                    self.peer.ip(),
                    &format!("postmaster@{h}"),
                    h.to_string(),
                    &self.helo,
                )
                .await
                {
                    Ok(result) => Some(result),
                    // Map evaluation errors to their results: transient
                    // DNS failures and an exceeded evaluation deadline are
                    // TempError, unusable records and exhausted lookup
                    // budgets are PermError. The reason is logged — it is
                    // otherwise lost in the mapping.
                    Err(e) => {
                        log_spf_error("helo", h, &e);
                        Some(e.to_result())
                    }
                },
            }
        };

        info!(spf_helo = ?self.spf_helo, "helo identity spf");

        if self.spf_helo == Some(SpfResult::Fail) {
            return smtp::Control::reject(SPF_FAILED);
        }
        // RFC 5321 §4.1.4: an accepted HELO/EHLO resets the session as RSET
        // does, so a transaction in progress ends here.
        self.clear_envelope();

        if !ehlo {
            // HELO: single-line reply (RFC 5321 Section 4.1.1.1).
            return smtp::Control::accept(format!(
                "250 {} Hello [{}]\r\n",
                self.domain,
                self.peer.ip()
            ));
        }

        // EHLO: multiline capability response (RFC 5321 Section 3.2 —
        // continuations with a dash, final line with a space).
        let mut reply = format!("250-{} Hello [{}]\r\n", self.domain, self.peer.ip());
        // RFC 1870: the size we actually enforce at DATA time.
        reply.push_str(&format!("250-SIZE {}\r\n", self.cfg.max_data));
        // RFC 3207 Section 2: advertise STARTTLS while TLS is not yet
        // active; it MUST NOT be advertised on an established TLS
        // connection.
        if self.starttls_available && !self.tls_active {
            reply.push_str("250-STARTTLS\r\n");
        }
        // AUTH only on submission listeners, and (RFC 8310 Section 2) only
        // on an encrypted session — credentials must not traverse
        // plaintext. The MX never offers it.
        if self.mode.is_submission() && self.tls_active && self.cfg.auth.is_some() {
            reply.push_str("250-AUTH PLAIN LOGIN\r\n");
        }
        reply.push_str("250 HELP\r\n");
        smtp::Control::accept(reply)
    }

    #[instrument(skip(self), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn starttls(&mut self) -> smtp::Control {
        if self.tls_active {
            return smtp::Control::reject(b"503 5.5.1 TLS already active\r\n");
        }
        if !self.starttls_available {
            return smtp::Control::tempfail(
                b"454 4.7.0 TLS not available due to local problem\r\n",
            );
        }
        smtp::Control::upgrade(b"220 2.0.0 Ready to start TLS\r\n")
    }

    #[instrument(skip(self), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn tls_established(&mut self) {
        self.tls_active = true;
        // RFC 3207 Section 4.2: the protocol restarts; discard pre-TLS
        // knowledge (including authentication) so nothing carries over
        // into the secure session.
        self.helo = None;
        self.spf_helo = None;
        self.authenticated = None;
        self.auth_pending = None;
        self.auth_login_user = None;
        self.clear_envelope();
    }

    // `mechanism` and `initial` must be skipped: `initial` holds the
    // base64 of the client's SASL response (for PLAIN, `\0user\0pass`),
    // and recording it as a span field would write credentials into every
    // log line the span covers (AUDIT_20261129 H1). The mechanism is not
    // sensitive, so it is recorded explicitly.
    #[instrument(
        skip(self, mechanism, initial),
        fields(
            session = self.session_id.to_string(),
            peer = self.peer.to_string(),
            mechanism = mechanism
        )
    )]
    async fn auth(&mut self, mechanism: &str, initial: Option<&[u8]>) -> smtp::Control {
        // The MX never takes credentials: AUTH is a submission feature.
        if !self.mode.is_submission() {
            return smtp::Control::reject(b"502 5.5.1 Authentication not supported\r\n");
        }
        // RFC 8310 Section 2: credentials must not traverse an unencrypted
        // channel; only offer/accept AUTH on an established TLS session.
        if !self.tls_active {
            return smtp::Control::reject(
                b"538 5.7.11 Encryption required for requested authentication mechanism\r\n",
            );
        }
        if self.authenticated.is_some() {
            return smtp::Control::reject(b"503 5.5.1 Already authenticated\r\n");
        }
        let Some(users) = self.cfg.auth.clone() else {
            return smtp::Control::reject(b"502 5.5.1 Authentication not supported\r\n");
        };
        // A new exchange starts clean, however the last one ended (a `*`
        // abort or RSET mid-exchange never reaches the policy), so a stale
        // LOGIN user name can never pair with this exchange's password.
        self.auth_pending = None;
        self.auth_login_user = None;

        // RFC 4954 §4: SASL mechanism names are case-insensitive.
        match mechanism.to_ascii_uppercase().as_str() {
            "PLAIN" => {
                let Some(initial) = initial else {
                    self.auth_pending = Some("PLAIN");
                    return smtp::Control::challenge(b"334 \r\n");
                };
                match smtp::decode_b64(initial)
                    .as_deref()
                    .and_then(smtp::decode_plain)
                {
                    Some((user, pass)) => self.verify_credentials(&users, &user, &pass).await,
                    None => smtp::Control::reject(b"501 5.5.2 Invalid base64 data\r\n"),
                }
            }
            "LOGIN" => {
                self.auth_pending = Some("LOGIN");
                match initial {
                    Some(initial) => match smtp::decode_b64(initial) {
                        Some(user) => {
                            self.auth_login_user =
                                Some(String::from_utf8_lossy(&user).into_owned());
                            smtp::Control::challenge(b"334 UGFzc3dvcmQ6\r\n")
                        }
                        None => smtp::Control::reject(b"501 5.5.2 Invalid base64 data\r\n"),
                    },
                    None => smtp::Control::challenge(b"334 VXNlcm5hbWU6\r\n"),
                }
            }
            _ => smtp::Control::reject(b"504 5.5.4 Unrecognized authentication type\r\n"),
        }
    }

    #[instrument(skip(self, line), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn auth_line(&mut self, line: &[u8]) -> smtp::Control {
        let Some(data) = smtp::decode_b64(line) else {
            return smtp::Control::reject(b"501 5.5.2 Invalid base64 data\r\n");
        };
        let Some(users) = self.cfg.auth.clone() else {
            return smtp::Control::reject(b"502 5.5.1 Authentication not supported\r\n");
        };
        match self.auth_pending.take() {
            Some("PLAIN") => match smtp::decode_plain(&data) {
                Some((user, pass)) => self.verify_credentials(&users, &user, &pass).await,
                None => smtp::Control::reject(b"501 5.5.2 Invalid PLAIN response\r\n"),
            },
            Some("LOGIN") => {
                if let Some(user) = self.auth_login_user.take() {
                    let pass = String::from_utf8_lossy(&data).into_owned();
                    self.verify_credentials(&users, &user, &pass).await
                } else {
                    self.auth_login_user = Some(String::from_utf8_lossy(&data).into_owned());
                    self.auth_pending = Some("LOGIN");
                    smtp::Control::challenge(b"334 UGFzc3dvcmQ6\r\n")
                }
            }
            _ => smtp::Control::reject(b"501 5.5.2 No authentication in progress\r\n"),
        }
    }

    #[instrument(skip(self, path), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn mail_from(&mut self, path: &str) -> smtp::Control {
        if self.txn.is_some() {
            return smtp::Control::reject(UserSession::MULTI_MAIL);
        }
        // Submission is for authenticated users only (RFC 6409 §4.3).
        if self.mode.is_submission() && self.authenticated.is_none() {
            return smtp::Control::reject(AUTH_REQUIRED);
        }

        // No new transaction while storage is low: the sender retries, and
        // mail already accepted keeps the remaining space for delivery.
        if self.storage_is_low() {
            return smtp::Control::tempfail(INSUFFICIENT_STORAGE);
        }

        let Some((addr, params)) = clean_path(path) else {
            return smtp::Control::reject(BAD_ADDRESS);
        };
        // RFC 1870: a declared size over the advertised limit is refused
        // up front, before any data is transferred.
        let declared_size = size_param(params);
        if let Some(size) = declared_size.filter(|&size| size > self.cfg.max_data as u64) {
            self.log_size_refusal(
                "mail_from",
                Some(size),
                self.cfg.max_data,
                "declared SIZE over the server limit",
            );
            return smtp::Control::reject(MESSAGE_TOO_BIG);
        }
        // RFC 5321 §4.1.2: a non-null reverse-path is a mailbox with a
        // domain. Anything else is refused before SPF: its "domain" would
        // be whatever follows the last `@`, which may name a real domain
        // while giving SPF nothing to query (`ceo@victim.example@`), and
        // the evaluation would come out `none` instead of `fail`
        // (AUDIT_20261126 R2).
        if !addr.is_empty() && !valid_reverse_path(addr) {
            info!(mail_from = ?addr, "mail from refused: invalid address syntax");
            return smtp::Control::reject(BAD_ADDRESS);
        }
        let addr = addr.to_string();

        // RFC 7208 Section 2.4: the SPF identity is the MAIL FROM
        // address; the null sender falls back to the HELO identity
        // (postmaster@HELO). Address-literal HELOs publish no SPF.
        let identity: Option<(String, String)> = if addr.is_empty() {
            match self.helo.as_deref() {
                Some(h) if !h.starts_with('[') => Some((format!("postmaster@{h}"), h.to_string())),
                _ => None,
            }
        } else {
            match path_domain(&addr) {
                Some(domain) => Some((addr.clone(), domain.to_string())),
                None => return smtp::Control::reject(BAD_ADDRESS),
            }
        };

        // An authenticated submission (MUA -> MSA) is not subject to SPF:
        // the client's IP is the user's home network, which the sender
        // domain's SPF record will not authorize. That skip is only safe
        // because the authenticated identity must own the address: it is
        // checked against the login's `--auth-senders` grants first, and
        // the null sender is refused (an MUA never sends a bounce). Being
        // authenticated never means "may use any sender".
        if let Some(user) = self.authenticated.as_deref() {
            let permitted = match (auth::split_address(&addr), self.cfg.auth.as_deref()) {
                (Some((local, domain)), Some(auth)) => auth.permits(user, local, domain),
                _ => false,
            };
            if !permitted {
                warn!(
                    auth_user = %user,
                    mail_from = %addr,
                    "authenticated sender refused: address not granted to this user"
                );
                return smtp::Control::reject(SENDER_NOT_OWNED);
            }
            info!(
                auth_user = self.authenticated.as_deref().unwrap_or("?"),
                mail_from = %addr,
                "authenticated mail from (spf skipped)"
            );
            self.txn = Some(Transaction::new(
                addr,
                declared_size,
                None,
                self.cfg.max_data,
            ));
            return smtp::Control::accept(UserSession::OK);
        }

        let result = match identity {
            Some((sender, domain)) => {
                // One of this source IP's DNS permits (DESIGN §9). If
                // none frees up in time, refuse temporarily: the sender
                // retries; nothing is recorded.
                let Ok(_permit) = self.cfg.dns_limit.acquire(self.peer.ip()).await else {
                    log_dns_busy("mail_from");
                    return smtp::Control::tempfail(DNS_BUSY);
                };
                match spf::check_host(
                    &spf::DotResolver::shared(self.cfg.dns.clone()),
                    self.peer.ip(),
                    &sender,
                    domain.clone(),
                    &self.helo,
                )
                .await
                {
                    Ok(result) => result,
                    // Map evaluation errors to their results: transient
                    // DNS failures and an exceeded evaluation deadline are
                    // TempError (retryable), unusable records and
                    // exhausted lookup budgets are PermError.
                    Err(e) => {
                        log_spf_error("mail_from", &domain, &e);
                        e.to_result()
                    }
                }
            }
            // No SPF-checkable identity: nothing to assert.
            None => SpfResult::None,
        };

        info!(spf_result = ?result, mail_from = %addr, "mail from identity spf");

        let control = mail_from_reply(&result);
        // The transaction starts only when MAIL FROM is accepted, so a
        // rejected one can be retried.
        if control.is_accept() {
            self.txn = Some(Transaction::new(
                addr,
                declared_size,
                Some(result),
                self.cfg.max_data,
            ));
        }
        control
    }

    #[instrument(skip(self, path), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn rcpt_to(&mut self, path: &str) -> smtp::Control {
        // The envelope sender must come first (RFC 5321 Section 3.3: the
        // transaction is MAIL, then RCPT, then DATA).
        let Some(txn) = &self.txn else {
            return smtp::Control::reject(b"503 5.5.1 Error: need MAIL command\r\n");
        };
        // Address probing: a connection that has had too many refusals, or
        // from an IP that has, ends here, before the authority is asked, so
        // a prober learns nothing more. Every RCPT gets the same 421,
        // valid recipients included.
        if let Some(scope) = self
            .cfg
            .probing
            .exhausted(self.peer.ip(), self.refused_rcpts)
        {
            warn!(
                peer = %self.peer,
                scope,
                refused_rcpts = self.refused_rcpts,
                "connection closed: too many refused recipients"
            );
            return smtp::Control::close(TOO_MANY_REFUSED);
        }
        // RFC 5321 Section 4.5.3.1.8: at least 100 recipients.
        if txn.rcpt_to.len() >= MAX_RCPT {
            return smtp::Control::tempfail(b"452 4.5.3 Too many recipients\r\n");
        }

        let Some((addr, _params)) = clean_path(path) else {
            return smtp::Control::reject(BAD_RCPT);
        };
        let addr = addr.to_string();
        let Some(domain) = path_domain(&addr).map(str::to_ascii_lowercase) else {
            return smtp::Control::reject(BAD_RCPT);
        };

        // The local-part becomes a filesystem path in maildir delivery.
        // RFC 5321 atext technically allows `/`, but the delivery sink
        // must never place client input into a path — a local-part with
        // `/` or `..` could write files anywhere the service user can.
        // Reject anything outside the mailbox-safe character set up front
        // so the client learns immediately; the sink re-validates as
        // defense in depth. This is a documented server policy, stricter
        // than the RFC's full atext set.
        if let Some(reason) = unsafe_local_part(&addr) {
            info!(rcpt = %addr, reason, "unsafe mailbox local-part refused");
            return smtp::Control::reject(BAD_RCPT);
        }

        // Relay access is closed and policy-owned by the authority: it
        // decides whether the domain is hosted, whether this address can
        // receive mail under the domain's policy mode, and where the
        // mail routes. Fail-closed: an authority that cannot be consulted
        // means a temporary refusal, never accept-then-fail.
        let cache_key = addr.to_ascii_lowercase();
        let answer = if let Some(hit) = self.rcpt_cache.get(&cache_key) {
            AuthorityAnswer::Accept(hit.clone())
        } else {
            let authority = self.cfg.authority.clone();
            let lookup = addr.clone();
            let attempt = tokio::time::timeout(
                AUTHORITY_TIMEOUT,
                tokio::task::spawn_blocking(move || authority.resolve(&lookup)),
            )
            .await;
            match attempt {
                Ok(Ok(Ok(Resolution::Accept(recipient)))) => {
                    // Successes-only cache: refusals always re-consult
                    // the authority, so every refusal is observed by it
                    // exactly once.
                    self.rcpt_cache.insert(cache_key, recipient.clone());
                    AuthorityAnswer::Accept(recipient)
                }
                Ok(Ok(Ok(Resolution::NotHosted))) => AuthorityAnswer::NotHosted,
                Ok(Ok(Ok(Resolution::Refuse { mode, reason }))) => {
                    AuthorityAnswer::Refuse { mode, reason }
                }
                Ok(Ok(Err(e))) => AuthorityAnswer::Unavailable(e.to_string()),
                Ok(Err(e)) => AuthorityAnswer::Unavailable(format!("authority task failed: {e}")),
                Err(_) => AuthorityAnswer::Unavailable("authority timed out".into()),
            }
        };

        match answer {
            AuthorityAnswer::Accept(recipient) => {
                // The recipient's size limit: its domain's own
                // `max-message-bytes`, which can only lower the server's.
                let limit = recipient
                    .max_message_bytes
                    .map_or(self.cfg.max_data, |l| l.min(self.cfg.max_data));
                // RFC 1870 §6.1: a declared SIZE over this recipient's
                // limit is refused here, before any data is sent; the
                // sender's MTA bounces (we never self-bounce).
                let Some(txn) = &self.txn else {
                    return smtp::Control::reject(b"503 5.5.1 Error: need MAIL command\r\n");
                };
                if let Some(size) = txn.declared_size.filter(|&s| s > limit as u64) {
                    self.log_size_refusal(
                        "rcpt_to",
                        Some(size),
                        limit,
                        "declared SIZE over the recipient domain's limit",
                    );
                    return smtp::Control::reject(
                        b"552 5.3.4 Message size exceeds the recipient's limit\r\n",
                    );
                }
                // One transaction carries one size limit. A recipient whose
                // limit differs from those already accepted is deferred to
                // a separate transaction (RFC 5321 §4.5.3.1.10), so one
                // tenant's lower limit can never cause mail to another
                // tenant to be refused.
                if !txn.rcpt_to.is_empty() && limit != txn.limit {
                    info!(
                        rcpt = %addr,
                        limit,
                        transaction_limit = txn.limit,
                        "recipient deferred: different message size limit"
                    );
                    return smtp::Control::tempfail(
                        b"452 4.5.3 Recipient has a different size limit; send it in a separate transaction\r\n",
                    );
                }
                if let Some(reply) = self
                    .check_mailbox_quota(&addr, &recipient.mailbox, recipient.quota_bytes)
                    .await
                {
                    return reply;
                }
                let quota = self.cfg.storage.quota_for(recipient.quota_bytes);
                let Some(txn) = self.txn.as_mut() else {
                    return smtp::Control::reject(b"503 5.5.1 Error: need MAIL command\r\n");
                };
                txn.limit = limit;
                if let Some(quota) = quota {
                    let mailbox = recipient.mailbox.to_ascii_lowercase();
                    if !txn.quotas.iter().any(|(m, _)| *m == mailbox) {
                        txn.quotas.push((mailbox, quota));
                    }
                }
                txn.rcpt_to.push(spool::SpoolRcpt {
                    address: addr,
                    mailbox: recipient.mailbox,
                    user: recipient.user,
                    public_key: recipient.public_key,
                    key_generation: recipient.key_generation,
                });
                smtp::Control::accept(UserSession::OK)
            }
            AuthorityAnswer::NotHosted => {
                self.count_refusal();
                info!(rcpt = %addr, domain = %domain, "relay access denied");
                smtp::Control::reject(b"550 5.7.1 Relay access denied\r\n")
            }
            AuthorityAnswer::Refuse { mode, reason } => {
                self.count_refusal();
                // Structured refusal event (the ops-side mirror of the
                // authority's event stream). One SMTP reply for every
                // reason: distinguishing "expired" from "nonexistent"
                // to the *sender* would leak which addresses once
                // existed; the reason lives here and in the authority.
                info!(
                    peer = %self.peer,
                    mail_from = ?self.txn.as_ref().map(|t| &t.mail_from),
                    rcpt = %addr,
                    domain = %domain,
                    mode = ?mode,
                    reason = ?reason,
                    "recipient refused"
                );
                smtp::Control::reject(b"550 5.1.1 No such mailbox\r\n")
            }
            AuthorityAnswer::Unavailable(message) => {
                warn!(
                    peer = %self.peer,
                    rcpt = %addr,
                    error = %message,
                    "authority unavailable; refusing temporarily"
                );
                smtp::Control::tempfail(
                    b"451 4.3.0 Recipient resolution unavailable, try again later\r\n",
                )
            }
        }
    }

    #[instrument(skip(self), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn start_data(&mut self) -> smtp::Control {
        // RFC 5321 Section 3.3: DATA with no valid recipients is refused;
        // the session stays in Ready.
        // Without a transaction (no MAIL, or a rejected one) there are no
        // recipients either.
        match &self.txn {
            Some(txn) if !txn.rcpt_to.is_empty() => smtp::Control::accept(UserSession::SEND_DATA),
            _ => smtp::Control::reject(NO_RECIPIENTS),
        }
    }

    // TRACE, not the INFO default: this runs once per line of message
    // data, and the bunyan layer writes a START and an END record for
    // every span it sees, so an INFO span would make logs several times
    // the size of the mail itself. At TRACE the default `RUST_LOG=info`
    // skips it.
    #[instrument(level = "trace", skip(self, line), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn recv_data(&mut self, line: &[u8]) -> smtp::DataControl {
        // Enforce the transaction's size limit (the server's, or the
        // recipients' domain limit if lower) across the whole message.
        // DATA is only accepted inside a transaction (`start_data`).
        let Some(txn) = self.txn.as_mut() else {
            return smtp::DataControl::Abort(NO_RECIPIENTS.to_vec());
        };
        txn.received += line.len();
        if txn.received > txn.limit {
            let (received, limit) = (txn.received, txn.limit);
            // The state machine replies 552 once and discards the rest of
            // the transfer; the terminator then resets the transaction.
            self.log_size_refusal(
                "data",
                Some(received as u64),
                limit,
                "message data over the size limit; rest of the transfer discarded",
            );
            return smtp::DataControl::Abort(MESSAGE_TOO_BIG.to_vec());
        }
        txn.data.extend_from_slice(line);
        smtp::DataControl::Continue
    }

    async fn data_line_too_long(&mut self) -> Vec<u8> {
        // Logged like an oversized message.
        self.log_size_refusal(
            "data_line",
            self.txn.as_ref().map(|t| t.received as u64),
            Self::MAX_DATA_LINE,
            "a message line exceeded the line-length limit; rest of the transfer discarded",
        );
        Self::DATA_LINE_TOO_LONG.to_vec()
    }

    async fn shutdown_signal(&self) {
        let mut shutdown = self.shutdown.clone();
        // A sender dropped without ever signalling means no shutdown is
        // coming: never resolve.
        if shutdown.wait_for(|&down| down).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Log the session record: the connection's envelopes, verdicts and
    /// TLS state (never message content).
    async fn closed(&mut self) {
        match serde_json::to_string(&*self) {
            Ok(record) => info!(
                tls = self.tls_active,
                messages = self.message_count,
                "{record}"
            ),
            Err(e) => warn!(error = %e, "session record could not be serialized"),
        }
    }

    #[instrument(skip(self), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn end_data(&mut self) -> smtp::Control {
        self.end_of_data().await
    }

    #[instrument(skip(self), fields(session = self.session_id.to_string(), peer = self.peer.to_string()))]
    async fn reset(&mut self) -> smtp::Control {
        self.clear_envelope();
        smtp::Control::accept(UserSession::OK)
    }
}

/// The policy's configuration, shared by every session the server runs
/// (one per server, behind an `Arc`).
#[derive(Clone)]
pub struct SessionConfig {
    /// This server's domain.
    pub domain: String,
    /// Server-wide message size limit.
    pub max_data: usize,
    /// AUTH configuration; `None` when AUTH is not configured.
    pub auth: Option<Arc<auth::AuthConfig>>,
    /// Recipient authority: hosted domains, policy modes, and the
    /// address-to-mailbox mapping.
    pub authority: Arc<dyn authority::RecipientResolver>,
    /// Shared DNS client used for SPF, DKIM key, and DMARC lookups.
    pub dns: Arc<dns::DnsClient>,
    /// Per-source-IP limit on concurrent DNS-backed checks.
    pub dns_limit: Arc<limit::DnsLimiter>,
    /// Overall time limit for the DNS work at end-of-data (DKIM key
    /// lookups plus the DMARC policy fetch); [`END_OF_DATA_DNS_DEADLINE`]
    /// in production.
    pub eod_dns_deadline: Duration,
    /// Spool backend: every accepted message is written here before the 250.
    pub spool: Arc<dyn spool::SpoolWriter>,
    /// Delivery sink for the fast path and quota usage.
    pub sink: Arc<dyn sink::DeliverySink>,
    /// Bounds the fast-path deliveries running after their replies were
    /// sent, server-wide. When none is free the fast path is skipped and
    /// the drain delivers the message.
    pub fast_path: Arc<tokio::sync::Semaphore>,
    /// The mailbox quota and free-disk floor.
    pub storage: Arc<StorageLimits>,
    /// The refused-recipient limits (per connection and per source IP).
    pub probing: Arc<limit::ProbeLimits>,
}

mod message;

#[cfg(test)]
mod tests {
    //! Session tests: the policy driven through `SmtpSession` methods and
    //! in-memory streams.

    use super::*;
    use crate::testutil::*;

    use std::sync::Arc;
    use std::time::Duration;

    impl UserSession {
        /// A session for an MX connection from `peer` over a copy of `cfg`,
        /// with no deadline and no shutdown.
        fn for_test(peer: SocketAddr, starttls_available: bool, cfg: &SessionConfig) -> Self {
            let connection = smtp::Connection {
                peer,
                mode: ListenerMode::Mx,
                starttls_available,
                deadline: None,
                shutdown: no_shutdown(),
            };
            UserSession::new(connection, Arc::new(cfg.clone()))
        }

        /// Start a transaction as if MAIL FROM `from` had been accepted (no
        /// SPF evaluated), for tests that begin at RCPT or DATA.
        fn begin(&mut self, from: &str) {
            self.txn = Some(Transaction::new(
                from.to_string(),
                None,
                None,
                self.cfg.max_data,
            ));
        }

        /// Returns the transaction in progress (panics without one).
        fn t(&mut self) -> &mut Transaction {
            self.txn.as_mut().expect("a transaction in progress")
        }
    }

    #[test]
    fn mail_from_reply_maps_verdicts() {
        use smtp::Control;
        // Accepted: Pass, and the explicitly non-committal results.
        for result in [
            SpfResult::Pass,
            SpfResult::Neutral,
            SpfResult::SoftFail,
            SpfResult::None,
        ] {
            let control = mail_from_reply(&result);
            assert!(control.is_accept(), "{result:?} should accept");
            assert_eq!(control.reply(), UserSession::OK);
        }
        // Rejected.
        assert_eq!(mail_from_reply(&SpfResult::Fail).reply(), SPF_FAILED);
        assert_eq!(
            mail_from_reply(&SpfResult::PermError).reply(),
            SPF_PERMERROR
        );
        // Retryable.
        assert!(matches!(
            mail_from_reply(&SpfResult::TempError),
            Control::Tempfail(_)
        ));
        assert_eq!(mail_from_reply(&SpfResult::TempError).reply(), SPF_TEMPFAIL);
    }

    /// Per-IP DNS limit (DESIGN §9): with this source IP's share
    /// exhausted, every DNS-backed stage fails *temporarily*, never
    /// permanently — HELO proceeds with SPF TempError, MAIL FROM and
    /// end-of-data get `451 4.7.0` — and once the share frees up the
    /// checks run again. The DNS client points at a closed local port, so
    /// nothing touches the network.
    #[tokio::test]
    async fn per_ip_dns_limit_tempfails_each_stage() {
        let dns_limit = Arc::new(limit::DnsLimiter::new(1, Duration::from_millis(100)));
        let cfg = SessionConfig {
            dns_limit: Arc::clone(&dns_limit),
            ..test_session(Arc::new(dns::DnsClient::with_timeout(
                "127.0.0.1".parse().unwrap(),
                Duration::from_millis(500),
            )))
        };
        let peer: SocketAddr = "192.0.2.7:40000".parse().unwrap();
        let mut session = UserSession::for_test(peer, false, &cfg);

        // Another session from the same IP holds its whole share.
        let held = dns_limit.acquire(peer.ip()).await.unwrap();

        // HELO: accepted, identity recorded as TempError.
        let control = session.helo(false, "client.example").await;
        assert!(control.is_accept(), "{control:?}");
        assert_eq!(session.spf_helo, Some(SpfResult::TempError));

        // MAIL FROM: 451, nothing recorded, so it can be retried.
        let control = session.mail_from("<a@sender.example>").await;
        assert_eq!(control, smtp::Control::tempfail(DNS_BUSY));
        assert!(session.txn.is_none());

        // End-of-data: 451 rather than skipping DKIM/DMARC; the envelope
        // is cleared.
        session.begin("a@sender.example");
        session.t().data = b"From: a@sender.example\r\nSubject: t\r\n\r\nbody\r\n".to_vec();
        let control = session.end_data().await;
        assert_eq!(control, smtp::Control::tempfail(DNS_BUSY));
        assert!(session.txn.is_none());
        assert_eq!(dns_limit.stats().refusals, 3);

        // Once the share frees up, the check really runs: the unreachable
        // resolver now gives the ordinary SPF TempError reply instead.
        drop(held);
        let control = session.mail_from("<a@sender.example>").await;
        assert_eq!(control, smtp::Control::tempfail(SPF_TEMPFAIL));
        assert_eq!(
            dns_limit.stats().active_ips,
            0,
            "permit released after the check"
        );
    }

    /// A domain's `max-message-bytes` lowers the transaction's limit: data
    /// past it is refused (552) for that domain's recipients, and the
    /// discarded transfer's terminator clears the transaction.
    #[tokio::test]
    async fn domain_size_limit_applies_to_its_recipients() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = size_limit_session(dir.path());
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        let mut state = smtp::SmtpState::Ready;
        session.begin("x@sender.example");

        assert!(session.rcpt_to("<a@small.example>").await.is_accept());
        assert_eq!(session.t().limit, 2048);

        // 3 KiB of data crosses the 2 KiB domain limit.
        let line = format!("{}\r\n", "y".repeat(1022));
        let mut aborted = None;
        for _ in 0..3 {
            match session.recv_data(line.as_bytes()).await {
                smtp::DataControl::Continue => {}
                smtp::DataControl::Abort(reply) => {
                    aborted = Some(reply);
                    state = smtp::SmtpState::Discard;
                    break;
                }
            }
        }
        assert_eq!(aborted.as_deref(), Some(MESSAGE_TOO_BIG));

        // The terminator of the discarded transfer ends the transaction.
        let (reply, next) = session.handler(&state, b".\r\n").await;
        assert!(reply.is_empty());
        assert_eq!(next, smtp::SmtpState::Ready);
        assert!(session.txn.is_none());

        // A domain without its own limit keeps the server limit.
        session.begin("x@sender.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        assert_eq!(session.t().limit, cfg.max_data);
    }

    /// Recipients with different limits never share a transaction: the
    /// second gets 452 (send it separately), so a small-limit tenant can't
    /// cause another tenant's mail to be refused. Same-limit recipients
    /// share a transaction normally.
    #[tokio::test]
    async fn recipients_with_different_limits_are_split() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = size_limit_session(dir.path());
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@sender.example");

        assert!(session.rcpt_to("<a@small.example>").await.is_accept());
        assert!(session.rcpt_to("<b@small.example>").await.is_accept());
        assert_eq!(
            session.rcpt_to("<c@big.example>").await,
            smtp::Control::tempfail(
                b"452 4.5.3 Recipient has a different size limit; send it in a separate transaction\r\n"
                    .to_vec()
            )
        );
        assert_eq!(session.t().rcpt_to.len(), 2);
        assert_eq!(session.t().limit, 2048);

        // The other order: the big domain first, then the small one.
        session.clear_envelope();
        session.begin("x@sender.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        assert!(matches!(
            session.rcpt_to("<a@small.example>").await,
            smtp::Control::Tempfail(_)
        ));
        assert_eq!(session.t().limit, cfg.max_data);
    }

    /// A SIZE declared at MAIL FROM is checked per recipient (RFC 1870
    /// §6.1): over a domain's limit, that RCPT gets 552 before any data;
    /// over the server limit, MAIL FROM itself does.
    #[tokio::test]
    async fn declared_size_is_checked_per_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = size_limit_session(dir.path());
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);

        // Over the server limit: refused at MAIL FROM (no DNS involved).
        assert_eq!(
            session.mail_from("<x@sender.example> SIZE=2000000").await,
            smtp::Control::reject(MESSAGE_TOO_BIG)
        );

        // Under the server limit but over small.example's.
        session.begin("x@sender.example");
        session.t().declared_size = Some(4096);
        assert_eq!(
            session.rcpt_to("<a@small.example>").await,
            smtp::Control::reject(
                b"552 5.3.4 Message size exceeds the recipient's limit\r\n".to_vec()
            )
        );
        assert!(session.t().rcpt_to.is_empty());
        // The same message is fine for the domain without a limit.
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
    }

    /// End-of-data DNS work has one overall deadline.
    /// Against a resolver that never answers, both the DKIM key lookup
    /// and the DMARC policy fetch end at the deadline with a *temporary*
    /// failure (never a permanent rejection), the transaction is cleared,
    /// and the session can carry on.
    #[tokio::test]
    async fn end_of_data_dns_deadline_tempfails() {
        let cfg = SessionConfig {
            eod_dns_deadline: Duration::from_millis(300),
            ..test_session(spawn_silent_resolver().await)
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);

        // DKIM stage: the key lookup for the signature never answers.
        session.begin("a@example.org");
        session.t().data =
            b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel; h=From; bh=AAAA; b=AAAA\r\n\
    From: a@example.org\r\nSubject: t\r\n\r\nbody\r\n"
                .to_vec();
        let started = std::time::Instant::now();
        let control = session.end_data().await;
        assert_eq!(control, smtp::Control::tempfail(EOD_DNS_TIMEOUT));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(session.txn.is_none(), "the transaction is over");
        assert_eq!(session.message_count, 1);
        // It was the DKIM stage: one query (the key) was sent, and DKIM
        // never produced a result (a finished verification records one).
        assert_eq!(cfg.dns.stats().queries, 1);
        assert!(session.dkim.is_empty());

        // DMARC stage: no signature, so the policy fetch is what hangs.
        session.begin("a@example.org");
        session.t().data = b"From: a@example.org\r\nSubject: t\r\n\r\nbody\r\n".to_vec();
        let started = std::time::Instant::now();
        let control = session.end_data().await;
        assert_eq!(control, smtp::Control::tempfail(EOD_DNS_TIMEOUT));
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(session.message_count, 2);
        // It was the DMARC stage: exactly one more query (_dmarc.example.org).
        assert_eq!(cfg.dns.stats().queries, 2);
    }

    /// DKIM verdicts must not leak across messages on one connection: a
    /// verified signature from an earlier message must not satisfy DMARC
    /// alignment for a later unsigned spoof of the same domain. Here a
    /// fake verified facebook.com verdict is left in the session, and an
    /// unsigned message `From: someone@facebook.com` (whose mock DMARC
    /// record is `p=reject`) must still be REJECTED — the DMARC evaluation
    /// consumes only this message's results.
    ///
    /// Hermetic: DMARC records come from a local mock DNS-over-TLS
    /// resolver, never the live internet.
    #[tokio::test]
    async fn dkim_verdicts_do_not_leak_across_messages() {
        let cfg = test_session(spawn_mock_dmarc_resolver().await);
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);

        // Simulate message 1 on this connection: a genuinely verified
        // facebook.com signature (e.g. a replayed newsletter).
        session.dkim.push(DkimSummary {
            domain: "facebook.com".to_string(),
            selector: "replay".to_string(),
            body_hash_ok: true,
            signature_ok: true,
            verified: true,
            error: None,
            temporary: false,
        });

        // Message 2: an unsigned spoof of the same domain.
        session.begin("x@attacker.example");
        session.t().data = b"From: someone@facebook.com\r\nSubject: spoof\r\n\r\nbody\r\n".to_vec();
        let control = session.end_data().await;

        assert!(
            matches!(control, smtp::Control::Reject(_)),
            "an unsigned spoof must be rejected even after a verified facebook.com\n             signature on the same connection: {control:?}"
        );
        assert_eq!(
            session.dmarc.as_ref().map(|d| d.dkim_aligned),
            Some(false),
            "the stale verified verdict must not count for alignment"
        );
    }

    /// When the DMARC policy can't be fetched
    /// (SERVFAIL), an unsigned spoof is deferred with 451, never delivered
    /// as if the domain published no policy.
    #[tokio::test]
    async fn dmarc_lookup_failure_defers_instead_of_delivering() {
        let cfg = test_session(spawn_mock_dmarc_resolver_with(2).await);
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@attacker.example");
        session.t().data = b"From: ceo@victim.example\r\nSubject: spoof\r\n\r\nbody\r\n".to_vec();
        let control = session.end_data().await;
        assert_eq!(control, smtp::Control::tempfail(DMARC_TEMPFAIL));
        assert!(session.txn.is_none(), "the transaction is over");
        assert_eq!(session.message_count, 1);
    }

    /// A refused HELO is rejected with 501 before it is recorded — and
    /// before any SPF lookup, so this needs no DNS.
    #[tokio::test]
    async fn invalid_helo_is_rejected_and_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = tests::size_limit_session(dir.path());
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        let state = smtp::SmtpState::Idle;
        let (reply, next) = session
            .handler(&state, b"EHLO evil.example\rX-Injected: yes\r\n")
            .await;
        assert_eq!(reply, BAD_HELO);
        assert_eq!(next, smtp::SmtpState::Idle);
        assert_eq!(session.helo, None);
    }

    /// [`tests::size_limit_session`] in `dir` plus AUTH: `alice` may send
    /// as `alice@example.org` and anything `@alice.example`; `carol` has
    /// no grants.
    fn session_cfg(dir: &std::path::Path) -> SessionConfig {
        let mut cfg = tests::size_limit_session(dir);
        cfg.auth = Some(Arc::new(
            auth::AuthConfig::from_credentials(
                &auth::test_credentials(&[("alice", "pw"), ("carol", "pw")]),
                Some("alice=alice@example.org|@alice.example"),
            )
            .unwrap(),
        ));
        cfg
    }

    /// A LOGIN exchange aborted with `*` leaves nothing behind: a new
    /// `AUTH LOGIN` (mechanism names are case-insensitive) asks for the
    /// user name again, so a line meant as the user name can never be
    /// taken as the aborted user's password.
    #[tokio::test]
    async fn aborted_login_state_does_not_carry_over() {
        use base64::Engine as _;
        let b64 = |s: &str| {
            format!(
                "{}\r\n",
                base64::engine::general_purpose::STANDARD.encode(s)
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let cfg = session_cfg(dir.path());
        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.tls_active = true;
        s.mode = ListenerMode::Submission;
        let state = smtp::SmtpState::Ready;

        let (reply, next) = s.handler(&state, b"AUTH LOGIN\r\n").await;
        assert!(reply.starts_with(b"334 VXNlcm5hbWU6"), "username prompt");
        let (reply, next) = s.handler(&next, b64("alice").as_bytes()).await;
        assert!(reply.starts_with(b"334 UGFzc3dvcmQ6"), "password prompt");
        let (reply, next) = s.handler(&next, b"*\r\n").await;
        assert!(reply.starts_with(b"501"), "aborted");

        let (reply, next) = s.handler(&next, b"auth login\r\n").await;
        assert!(
            reply.starts_with(b"334 VXNlcm5hbWU6"),
            "fresh username prompt"
        );
        // alice's password, sent where the user name belongs.
        let (reply, _) = s.handler(&next, b64("pw").as_bytes()).await;
        assert!(
            reply.starts_with(b"334 UGFzc3dvcmQ6"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        assert_eq!(s.authenticated, None);
    }

    /// A session gets `MAX_FAILURES_PER_SESSION` wrong passwords; after
    /// that every AUTH attempt, even with the right password, gets `454`
    /// without a check, through both PLAIN and LOGIN.
    #[tokio::test]
    async fn auth_failures_are_limited_per_session() {
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let dir = tempfile::tempdir().unwrap();
        let cfg = session_cfg(dir.path());
        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.tls_active = true;
        s.mode = ListenerMode::Submission;

        let wrong = b64("\0alice\0wrong");
        for _ in 0..auth::MAX_FAILURES_PER_SESSION {
            let reply = s.auth("PLAIN", Some(wrong.as_bytes())).await.into_reply();
            assert_eq!(reply, b"535 5.7.8 Authentication credentials invalid\r\n");
        }
        let right = b64("\0alice\0pw");
        assert_eq!(
            s.auth("PLAIN", Some(right.as_bytes())).await.into_reply(),
            AUTH_TOO_MANY_FAILURES
        );
        // LOGIN reaches the same check at its password step.
        assert!(s.auth("LOGIN", None).await.reply().starts_with(b"334 "));
        s.auth_line(b64("alice").as_bytes()).await;
        assert_eq!(
            s.auth_line(b64("pw").as_bytes()).await.into_reply(),
            AUTH_TOO_MANY_FAILURES
        );
        assert_eq!(s.authenticated, None);
    }

    /// AUDIT_20261129 H1: the AUTH span must never record its arguments.
    /// `initial` is the base64 of the client's SASL response (`\0user\0pw`
    /// for PLAIN), and tracing records span fields on every event in the
    /// span, so before the fix each AUTH command wrote the credentials
    /// (base64, trivially decodable) into the logs on the success and
    /// failure paths alike. This captures a real subscriber's output and
    /// asserts no `initial` field, no base64 token and no password ever
    /// reaches it; the mechanism stays visible for operators.
    #[tokio::test]
    async fn auth_credentials_never_reach_the_logs() {
        use base64::Engine as _;
        use std::sync::Mutex;

        /// A `MakeWriter` that collects everything written into one buffer.
        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        struct CaptureWriter(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for CaptureWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
            type Writer = CaptureWriter;
            fn make_writer(&'a self) -> Self::Writer {
                CaptureWriter(Arc::clone(&self.0))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = session_cfg(dir.path());
        // A distinctive password, so a decoded leak (not only the base64
        // token) is caught by the assertions below.
        cfg.auth = Some(Arc::new(
            auth::AuthConfig::from_credentials(
                &auth::test_credentials(&[("alice", "hunter2")]),
                Some("alice=alice@example.test"),
            )
            .unwrap(),
        ));
        let capture = Capture(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        // Thread-local default: `auth` (and the events it emits) run on
        // this test's current-thread runtime, so the capture sees them.
        let guard = tracing::subscriber::set_default(subscriber);

        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.tls_active = true;
        s.mode = ListenerMode::Submission;
        let token = base64::engine::general_purpose::STANDARD.encode("\0alice\0hunter2");
        let wrong = base64::engine::general_purpose::STANDARD.encode("\0alice\0hunter3");
        // Failure then success: both emit events inside the AUTH span.
        assert_eq!(
            s.auth("PLAIN", Some(wrong.as_bytes())).await.into_reply(),
            b"535 5.7.8 Authentication credentials invalid\r\n"
        );
        assert_eq!(
            s.auth("PLAIN", Some(token.as_bytes())).await.into_reply(),
            b"235 2.7.0 Authentication successful\r\n"
        );
        drop(guard);

        let logged = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(!logged.is_empty(), "the capture saw no log output");
        assert!(
            logged.contains("mechanism"),
            "the mechanism is still recorded (capture check): {logged}"
        );
        assert!(
            !logged.contains("initial"),
            "the AUTH span records the SASL response: {logged}"
        );
        for secret in [token.as_str(), wrong.as_str(), "hunter2", "hunter3"] {
            assert!(
                !logged.contains(secret),
                "credential material {secret:?} reached the log: {logged}"
            );
        }
    }

    /// AUDIT P9: with every password-check slot busy, AUTH is refused with
    /// `454` once [`auth::AUTH_CHECK_WAIT`] passes (time is paused, so the
    /// wait elapses at once), counted as no failure; a freed slot lets the
    /// same credentials authenticate.
    #[tokio::test(start_paused = true)]
    async fn busy_check_slots_refuse_auth_promptly() {
        use base64::Engine as _;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let dir = tempfile::tempdir().unwrap();
        let cfg = session_cfg(dir.path());
        let auth = cfg.auth.clone().unwrap();
        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.tls_active = true;
        s.mode = ListenerMode::Submission;

        let held = auth.occupy_check_slots().await;
        let right = b64("\0alice\0pw");
        assert_eq!(
            s.auth("PLAIN", Some(right.as_bytes())).await.into_reply(),
            AUTH_BUSY
        );
        assert_eq!(s.auth_failures, 0, "a busy refusal counts as no failure");
        assert_eq!(s.authenticated, None);

        drop(held);
        assert_eq!(
            s.auth("PLAIN", Some(right.as_bytes())).await.into_reply(),
            b"235 2.7.0 Authentication successful\r\n"
        );
    }

    /// Listener policy: the MX never takes AUTH, even over TLS, and
    /// doesn't advertise it; a submission listener refuses MAIL FROM
    /// until the client has authenticated.
    #[tokio::test]
    async fn auth_is_a_submission_feature() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        let cfg = session_cfg(dir.path());
        let right = base64::engine::general_purpose::STANDARD.encode("\0alice\0pw");

        let mut mx = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        mx.tls_active = true;
        assert_eq!(
            mx.auth("PLAIN", Some(right.as_bytes())).await.into_reply(),
            b"502 5.5.1 Authentication not supported\r\n"
        );
        assert_eq!(mx.authenticated, None);

        let mut sub = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        sub.mode = ListenerMode::Submission;
        sub.tls_active = true;
        assert_eq!(
            sub.mail_from("<alice@example.org>").await.into_reply(),
            AUTH_REQUIRED
        );
        assert!(sub.txn.is_none());
        assert!(
            sub.auth("PLAIN", Some(right.as_bytes()))
                .await
                .reply()
                .starts_with(b"235 ")
        );
    }

    /// MAIL FROM of an authenticated session is limited to the login's
    /// grants; the null sender and logins without grants are refused.
    /// Refusals happen before any DNS.
    #[tokio::test]
    async fn authenticated_mail_from_must_be_granted() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = session_cfg(dir.path());
        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.mode = ListenerMode::Submission;

        s.authenticated = Some("alice".into());
        for refused in [
            "<ceo@victim.example>",
            "<bob@example.org>",
            "<alice@sub.alice.example>",
            "<>",
        ] {
            assert_eq!(
                s.mail_from(refused).await.into_reply(),
                SENDER_NOT_OWNED,
                "{refused}"
            );
            assert!(s.txn.is_none());
        }
        assert!(s.mail_from("<ALICE@example.org>").await.is_accept());
        s.clear_envelope();
        assert!(
            s.mail_from("<anything@alice.example> SIZE=10")
                .await
                .is_accept()
        );
        s.clear_envelope();

        // carol can authenticate but has no grants: fail closed.
        s.authenticated = Some("carol".into());
        assert_eq!(
            s.mail_from("<carol@example.org>").await.into_reply(),
            SENDER_NOT_OWNED
        );
    }

    /// Every From author of an authenticated message must be granted, even
    /// when the envelope sender is; the refused transaction is cleared.
    #[tokio::test]
    async fn authenticated_from_authors_must_be_granted() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = session_cfg(dir.path());
        // Authors spanning several domains, and group syntax, are already
        // refused by the RFC 7489 malformed-From check, before this one.
        let malformed: &[u8] = b"550 5.7.1 Message rejected: missing or malformed From header\r\n";
        for (from, expected) in [
            ("From: CEO <ceo@victim.example>", FROM_NOT_OWNED),
            (
                "From: \"alice@example.org\" <ceo@victim.example>",
                FROM_NOT_OWNED,
            ),
            ("From: alice@example.org, bob@example.org", FROM_NOT_OWNED),
            ("From: alice@example.org, ceo@victim.example", malformed),
            ("From: undisclosed:;", malformed),
        ] {
            let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
            s.authenticated = Some("alice".into());
            assert!(s.mail_from("<alice@example.org>").await.is_accept());
            assert!(s.rcpt_to("<a@small.example>").await.is_accept());
            for line in [format!("{from}\r\n"), "\r\n".into(), "body\r\n".into()] {
                assert!(matches!(
                    s.recv_data(line.as_bytes()).await,
                    smtp::DataControl::Continue
                ));
            }
            let reply = s.end_data().await.into_reply();
            assert_eq!(reply, expected, "{from}");
            assert!(s.txn.is_none(), "transaction cleared");
        }
    }

    /// AUDIT_20261126C G1 (Medium, submission only). The grant check covers
    /// the envelope sender and every `From:` author — but not the other
    /// headers that name a sender. An authenticated login granted only
    /// `alice@example.org` can submit a message carrying `Sender:`,
    /// `Resent-From:` or `Resent-Sender:` naming any address at all, and it
    /// is delivered under our `Authentication-Results:` `auth=pass` verdict
    /// (verified against the live server). `Sender:` is the identity some
    /// auto-responders, bounces and filters treat as the real sender, and
    /// `Resent-From:` reads as a second, DMARC-unevaluated `From:` — so a
    /// grant holder can claim an identity the operator never granted. The
    /// envelope-sender check refuses these the same way (`550 5.7.1`); the
    /// header sender checks must too. (`Reply-To:` stays free: redirecting
    /// replies is ordinary mail practice.)
    #[tokio::test]
    async fn authenticated_sender_headers_must_be_granted() {
        let dir = tempfile::tempdir().unwrap();
        // NXDOMAIN for everything, so no DMARC policy exists and the
        // accepted-and-delivered path (today) answers 250, not 451.
        let mut cfg = session_cfg(dir.path());
        cfg.dns = spawn_nxdomain_resolver().await;
        for header in [
            "Sender: ceo@victim.example",
            "Resent-From: ceo@victim.example",
            "Resent-Sender: ceo@victim.example",
            // A near miss of a granted domain: alice holds `@alice.example`,
            // not its subdomains, so this identity is ungranted and must
            // refuse. (`anyone@alice.example` itself *is* granted, and the
            // guard test below requires it to be accepted.)
            "Sender: anyone@sub.alice.example",
        ] {
            let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
            s.authenticated = Some("alice".into());
            assert!(s.mail_from("<alice@example.org>").await.is_accept());
            assert!(s.rcpt_to("<a@small.example>").await.is_accept());
            for line in [
                format!("From: alice@example.org\r\n{header}\r\n"),
                "\r\n".into(),
                "body\r\n".into(),
            ] {
                assert!(matches!(
                    s.recv_data(line.as_bytes()).await,
                    smtp::DataControl::Continue
                ));
            }
            let reply = s.end_data().await.into_reply();
            assert_eq!(reply, FROM_NOT_OWNED, "message with {header:?}");
            assert!(s.txn.is_none(), "transaction cleared");
        }
    }

    /// AUDIT_20261126C G1, the fix *boundary* (guard, passes today and after
    /// the fix). The check must be "is this identity granted", not "the
    /// message may not carry a `Sender:`": a grant holder that puts a
    /// **granted** address in `Sender:`/`Resent-Sender:` must still be
    /// accepted, and `Reply-To:` (redirecting replies is ordinary mail
    /// practice) must stay free. This test exists so a fix for G1 that
    /// over-blocks would fail loudly rather than pass the single
    /// refusal-only regression test.
    #[tokio::test]
    async fn authenticated_granted_sender_headers_and_reply_to_stay_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = session_cfg(dir.path());
        cfg.dns = spawn_nxdomain_resolver().await;
        for header in [
            "Sender: alice@example.org",
            "Resent-Sender: alice@example.org",
            "Resent-From: alice@example.org",
            "Sender: someone@alice.example",
            "Reply-To: someone@elsewhere.example",
        ] {
            let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
            s.authenticated = Some("alice".into());
            assert!(s.mail_from("<alice@example.org>").await.is_accept());
            assert!(s.rcpt_to("<a@small.example>").await.is_accept());
            for line in [
                format!("From: alice@example.org\r\n{header}\r\n"),
                "\r\n".into(),
                "body\r\n".into(),
            ] {
                assert!(matches!(
                    s.recv_data(line.as_bytes()).await,
                    smtp::DataControl::Continue
                ));
            }
            let reply = s.end_data().await.into_reply();
            assert_eq!(reply, UserSession::OK.to_vec(), "message with {header:?}");
            assert!(s.txn.is_none(), "transaction cleared");
        }
    }

    /// A `250` at end of data means the message is in the spool: the reply
    /// can't be sent for a message that wasn't stored. (A session used to be
    /// able to run without a spool, answer `250` and drop the message.)
    #[tokio::test]
    async fn accepted_message_is_spooled_with_its_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Arc::new(MemorySpool::default());
        let mut cfg = session_cfg(dir.path());
        cfg.dns = spawn_nxdomain_resolver().await;
        // The default sink holds mail, so the message is still queued below.
        cfg.spool = spool.clone();

        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.authenticated = Some("alice".into());
        assert!(s.mail_from("<alice@example.org>").await.is_accept());
        assert!(s.rcpt_to("<a@small.example>").await.is_accept());
        for line in ["From: alice@example.org\r\n", "\r\n", "body\r\n"] {
            assert!(matches!(
                s.recv_data(line.as_bytes()).await,
                smtp::DataControl::Continue
            ));
        }
        assert_eq!(s.end_data().await.into_reply(), UserSession::OK.to_vec());

        let stored = spool.messages();
        assert_eq!(stored.len(), 1, "exactly one message spooled");
        let (meta, payload) = &stored[0];
        assert_eq!(meta.mail_from.as_deref(), Some("alice@example.org"));
        assert_eq!(meta.rcpt_to.len(), 1);
        assert_eq!(meta.rcpt_to[0].address, "a@small.example");
        assert!(payload.ends_with(b"\r\nbody\r\n"), "the body is stored");
    }

    /// The message is refused at end-of-data with 550 before any DNS
    /// work, and the transaction is cleared.
    #[tokio::test]
    async fn bare_cr_message_is_refused_before_dns() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = tests::size_limit_session(dir.path());
        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.begin("a@evil.example");
        s.t().data =
            b"Subject: x\rFrom: CEO <ceo@victim.example>\r\nFrom: a@evil.example\r\n\r\nbody\r\n"
                .to_vec();
        assert_eq!(s.end_data().await.into_reply(), BARE_CR_IN_HEADER);
        assert!(s.txn.is_none());
        assert_eq!(
            cfg.dns.stats().queries,
            0,
            "no DNS work for a refused message"
        );
    }

    /// A header block of more than MAX_HEADER_FIELDS fields (two bytes
    /// each, millions in a 10 MiB message, an entry apiece in every header
    /// scan) is refused at end of data before DNS work or any header parse.
    #[tokio::test]
    async fn too_many_header_fields_are_refused_before_dns() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = tests::size_limit_session(dir.path());
        let mut s = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        s.begin("a@evil.example");
        let mut data = b"From: a@evil.example\r\n".to_vec();
        data.extend_from_slice(&b"a:b\r\n".repeat(crate::headers::MAX_HEADER_FIELDS));
        data.extend_from_slice(b"\r\nbody\r\n");
        s.t().data = data;
        assert_eq!(s.end_data().await.into_reply(), TOO_MANY_HEADER_FIELDS);
        assert!(s.txn.is_none());
        assert_eq!(
            cfg.dns.stats().queries,
            0,
            "no DNS work for a refused message"
        );
    }

    /// An accepted HELO/EHLO ends the transaction in progress, like RSET
    /// (RFC 5321 §4.1.4): the next RCPT needs a new MAIL FROM.
    #[tokio::test]
    async fn ehlo_resets_the_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = size_limit_session(dir.path());
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@sender.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());

        assert!(session.helo(true, "client.test").await.is_accept());
        assert!(session.txn.is_none());
        assert_eq!(
            session.rcpt_to("<c@big.example>").await,
            smtp::Control::reject(b"503 5.5.1 Error: need MAIL command\r\n".to_vec())
        );
    }

    /// End of data takes the transaction: whatever the outcome it is gone
    /// afterwards, and without one there is nothing to accept.
    #[tokio::test]
    async fn end_of_data_consumes_the_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = size_limit_session(dir.path());
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        assert_eq!(
            session.end_data().await,
            smtp::Control::reject(NO_RECIPIENTS)
        );
        assert_eq!(session.message_count, 0, "no message without a transaction");

        // A message refused at the first check still ends its transaction.
        session.begin("x@sender.example");
        session.t().data = b"Subject: x\rFrom: a@b.example\r\n\r\nbody\r\n".to_vec();
        assert_eq!(
            session.end_data().await,
            smtp::Control::reject(BARE_CR_IN_HEADER)
        );
        assert!(session.txn.is_none());
        assert_eq!(session.message_count, 1);
    }

    /// The mailbox quota is applied per recipient at RCPT: a full mailbox
    /// gets `452 4.2.2` while other recipients of the same transaction are
    /// accepted, and a size declared at MAIL FROM counts toward the quota.
    #[tokio::test]
    async fn mailbox_quota_defers_only_the_full_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let sink = sink::MaildirSink::open(dir.path().join("maildir")).unwrap();
        let rcpt = |a: &str| spool::SpoolRcpt {
            address: a.into(),
            mailbox: a.into(),
            user: None,
            public_key: None,
            key_generation: None,
        };
        sink.deliver_blocking(&rcpt("a@small.example"), "q-1", &[b'x'; 100])
            .unwrap();
        sink.deliver_blocking(&rcpt("b@small.example"), "q-1", &[b'x'; 50])
            .unwrap();
        let cfg = SessionConfig {
            sink: Arc::new(sink),
            storage: Arc::new(crate::quota::StorageLimits {
                mailbox_quota: Some(100),
                ..crate::quota::StorageLimits::unlimited()
            }),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);

        session.begin("x@sender.example");
        assert_eq!(
            session.rcpt_to("<a@small.example>").await,
            smtp::Control::tempfail(crate::quota::MAILBOX_FULL)
        );
        assert!(session.rcpt_to("<b@small.example>").await.is_accept());
        assert_eq!(session.t().rcpt_to.len(), 1, "only b was accepted");

        // 50 stored + 60 declared is over 100.
        session.clear_envelope();
        session.begin("x@sender.example");
        session.t().declared_size = Some(60);
        assert_eq!(
            session.rcpt_to("<b@small.example>").await,
            smtp::Control::tempfail(crate::quota::MAILBOX_FULL)
        );
    }

    /// Copies of one message routed to one mailbox count against its quota
    /// before anything is stored: each copy after the first at its declared
    /// size, or, when none was declared, at its real size at end of data.
    /// (All were checked against the same reading: 100 recipients put 20 MB
    /// into a 10 MiB mailbox.) Counting undeclared copies at the size limit
    /// instead deferred every copy after the first at the shipped defaults
    /// (AUDIT_20261126 R8).
    #[tokio::test]
    async fn catch_all_copies_share_one_quota() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catch-authority.json");
        std::fs::write(
            &path,
            r#"{
                "version": 1,
                "domains": { "catch.example": { "mode": "catch-all",
                    "catch-all-mailbox": "inbox@catch.example", "max-message-bytes": 2000 } },
                "mailboxes": {}
            }"#,
        )
        .unwrap();
        let sink = sink::MaildirSink::open(dir.path().join("maildir")).unwrap();
        let cfg = SessionConfig {
            authority: Arc::new(authority::FileAuthority::open(&path).unwrap()),
            sink: Arc::new(sink),
            storage: Arc::new(crate::quota::StorageLimits {
                mailbox_quota: Some(5000),
                ..crate::quota::StorageLimits::unlimited()
            }),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);

        // Declared 1500: 0, 1500 and 3000 pending fit; 4500 + 1500 doesn't.
        session.begin("x@sender.example");
        session.t().declared_size = Some(1500);
        for a in ["a", "b", "c"] {
            let reply = session.rcpt_to(&format!("<{a}@catch.example>")).await;
            assert!(reply.is_accept(), "{a}: {reply:?}");
        }
        assert_eq!(
            session.rcpt_to("<d@catch.example>").await,
            smtp::Control::tempfail(crate::quota::MAILBOX_FULL)
        );

        // Undeclared: nothing is known at RCPT, so every copy is accepted
        // there (the empty mailbox is under its quota)...
        session.clear_envelope();
        session.begin("x@sender.example");
        for a in ["a", "b", "c", "d"] {
            let reply = session.rcpt_to(&format!("<{a}@catch.example>")).await;
            assert!(reply.is_accept(), "{a}: {reply:?}");
        }
        assert_eq!(session.t().rcpt_to.len(), 4);
        // ...and the copies are counted at their real size at end of data:
        // the first is the one allowed overshoot, and 3 × 1800 more doesn't
        // fit under 5000.
        session.t().data =
            format!("From: x@sender.example\r\n\r\n{}", "x".repeat(1800)).into_bytes();
        assert_eq!(
            session.end_data().await,
            smtp::Control::tempfail(crate::quota::MAILBOX_FULL)
        );
    }

    /// A `SIZE` the sender lies about is never caught, and Q3's accounting
    /// believes it: the quota is checked against the *declared* bytes only,
    /// nothing compares them with the message, and the mailbox quota is not
    /// asked again at end of data — so one transaction still puts
    /// `MAX_RCPT` copies of the real message into one mailbox, the overshoot
    /// the fix set out to remove (100 × 1.8 KB = 180 KB into a 5 KB mailbox
    /// here; at the defaults, 100 × 10 MiB into a 10 MiB one).
    ///
    /// Without `SIZE=` the fix works (each extra copy is then counted at the
    /// transaction's size limit). Either a message over its declared size is
    /// refused at end of data (RFC 1870 §6 lets the receiver do exactly that)
    /// or the quota is re-checked with the received length before the copies
    /// are committed.
    #[tokio::test]
    async fn a_lied_declared_size_still_defeats_one_mailbox_quota() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catch-authority.json");
        std::fs::write(
            &path,
            r#"{
                "version": 1,
                "domains": { "catch.example": { "mode": "catch-all",
                    "catch-all-mailbox": "inbox@catch.example", "max-message-bytes": 2000 } },
                "mailboxes": {}
            }"#,
        )
        .unwrap();
        let maildir = dir.path().join("maildir");
        let sink = sink::MaildirSink::open(&maildir).unwrap();
        let quota = 5_000;
        let cfg = SessionConfig {
            authority: Arc::new(authority::FileAuthority::open(&path).unwrap()),
            sink: Arc::new(sink),
            spool: Arc::new(spool::DiskSpool::open(dir.path().join("spool"), None).unwrap()),
            // No policy anywhere, so an accepted message is delivered.
            dns: spawn_nxdomain_resolver().await,
            storage: Arc::new(crate::quota::StorageLimits {
                mailbox_quota: Some(quota),
                ..crate::quota::StorageLimits::unlimited()
            }),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        // A real MAIL FROM, so `SIZE=10` arrives the way a sender sends it.
        assert!(
            session
                .mail_from("<x@sender.example> SIZE=10")
                .await
                .is_accept(),
            "SPF finds nothing to check, the transaction starts"
        );
        // Each copy is accounted at the declared 10 bytes, so all 100 fit.
        let mut accepted = 0;
        for i in 0..100 {
            if session
                .rcpt_to(&format!("<r{i}@catch.example>"))
                .await
                .is_accept()
            {
                accepted += 1;
            }
        }
        let message = [
            b"From: a@sender.example\r\n\r\n".as_slice(),
            &[b'x'; 1_800],
            b"\r\n".as_slice(),
        ]
        .concat();
        assert!(message.len() <= 2_000, "under the recipient's limit");
        session.t().data = message;
        let reply = session.end_data().await;

        // The fast path delivers in a spawned task; wait for its copies to
        // stop arriving.
        let new = maildir.join("catch.example/inbox/new");
        let mut stored = 0u64;
        let mut copies = 0usize;
        let mut stable = 0;
        for _ in 0..250 {
            let entries: Vec<_> = std::fs::read_dir(&new)
                .map(|d| d.filter_map(|e| e.ok()).collect())
                .unwrap_or_default();
            stable = usize::from(entries.len() == copies).saturating_add(stable);
            copies = entries.len();
            stored = entries
                .iter()
                .filter_map(|e| e.metadata().ok())
                .map(|m| m.len())
                .sum();
            if copies >= 100 || stable >= 10 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            stored <= quota + 2_000,
            "{stored} bytes stored in a {quota}-byte mailbox: {accepted} of 100 \
             recipients accepted, end_data {reply:?}, {copies} copies delivered. \
             The bound (DESIGN §5, the fix's own doc comment) is the quota plus one message."
        );
    }

    /// An over-long `From:` domain is stored whole in the spool metadata and
    /// printed in the DMARC log record, because `mailbox_address` bounds its
    /// characters but not its length (see `from_domain_length_is_bounded` in
    /// `headers.rs`). Q4 bound the DKIM tags, the error text, the claims and
    /// `header_token`, so the delivered message stays small — but the sidecar
    /// beside it grows with the header: a 60 KB domain here makes a 60 KB
    /// metadata file (measured), so one 10 MiB message costs 20 MiB on disk,
    /// and `min-free-disk-bytes` is measured once before that.
    #[tokio::test]
    async fn spool_metadata_does_not_grow_with_the_from_domain() {
        let dns = spawn_mock_resolver(
            |name, qtype| match (name, qtype) {
                // The policy walk's last candidate is the domain's two-label
                // suffix, which the sender chooses, so a record is found and
                // `from_domain` is kept.
                ("_dmarc.attacker.example", 16) => MockAnswer::txt("v=DMARC1; p=none"),
                _ => MockAnswer::Rcode(3),
            },
            Duration::from_secs(5),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        let cfg = SessionConfig {
            dns,
            spool: Arc::new(spool::DiskSpool::open(&spool_dir, None).unwrap()),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@sender.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        let junk = "ab.".repeat(20_000);
        session.t().data =
            format!("From: \"ceo@victim.example\" <a@{junk}attacker.example>\r\n\r\nbody\r\n")
                .into_bytes();
        let reply = session.end_data().await;
        // Refusing such a message (it has no DNS wire form, so DMARC is
        // skipped today) is an acceptable answer too.
        if !reply.is_accept() {
            return;
        }
        let new = spool_dir.join("new");
        let json = std::fs::read_dir(&new)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.to_string_lossy().ends_with(".json"))
            .expect("an accepted message is spooled");
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
        let from_domain = meta["dmarc"]["from_domain"].as_str().unwrap_or("");
        let size = std::fs::metadata(&json).unwrap().len();
        assert!(
            size <= 4 * 1024,
            "the {}-byte metadata file keeps a {}-octet from_domain: {from_domain:.80}...",
            size,
            from_domain.len()
        );
    }

    /// Below the free-disk floor, MAIL FROM is deferred (no transaction
    /// starts), and so is a message that reaches end of data.
    #[tokio::test]
    async fn low_disk_defers_new_mail() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            storage: Arc::new(crate::quota::StorageLimits {
                min_free_disk: Some(u64::MAX),
                watched: vec![dir.path().to_path_buf()],
                ..crate::quota::StorageLimits::unlimited()
            }),
            // No DMARC policy anywhere, so end of data reaches the storage check.
            dns: spawn_nxdomain_resolver().await,
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        assert_eq!(
            session.mail_from("<x@sender.example>").await,
            smtp::Control::tempfail(crate::quota::INSUFFICIENT_STORAGE)
        );
        assert!(session.txn.is_none());

        // The disk filled up mid-transaction: the message isn't spooled.
        session.begin("x@sender.example");
        session.t().data = b"From: x@sender.example\r\n\r\nbody\r\n".to_vec();
        assert_eq!(
            session.end_data().await,
            smtp::Control::tempfail(crate::quota::INSUFFICIENT_STORAGE)
        );
        assert!(session.txn.is_none());
    }

    /// The authority's quota beats the server default both ways: a larger
    /// per-mailbox quota and an explicit "no quota" accept a mailbox the
    /// default would defer, while one without its own value gets the default.
    #[tokio::test]
    async fn authority_quota_overrides_the_server_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("quota-authority.json"); // size_limit_session writes authority.json
        std::fs::write(
            &path,
            r#"{
                "version": 1,
                "domains": { "q.example": { "mode": "reject" } },
                "mailboxes": {
                    "roomy@q.example": { "user": "r", "expires": null, "quota-bytes": 5000 },
                    "open@q.example": { "user": "o", "expires": null, "quota-bytes": 0 },
                    "std@q.example": { "user": "s", "expires": null }
                }
            }"#,
        )
        .unwrap();
        let sink = sink::MaildirSink::open(dir.path().join("maildir")).unwrap();
        for a in ["roomy@q.example", "open@q.example", "std@q.example"] {
            let rcpt = spool::SpoolRcpt {
                address: a.into(),
                mailbox: a.into(),
                user: None,
                public_key: None,
                key_generation: None,
            };
            sink.deliver_blocking(&rcpt, "q-1", &[b'x'; 2000]).unwrap();
        }
        let cfg = SessionConfig {
            authority: Arc::new(authority::FileAuthority::open(&path).unwrap()),
            sink: Arc::new(sink),
            storage: Arc::new(crate::quota::StorageLimits {
                mailbox_quota: Some(1000),
                ..crate::quota::StorageLimits::unlimited()
            }),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@sender.example");
        assert!(session.rcpt_to("<roomy@q.example>").await.is_accept());
        assert!(session.rcpt_to("<open@q.example>").await.is_accept());
        assert_eq!(
            session.rcpt_to("<std@q.example>").await,
            smtp::Control::tempfail(crate::quota::MAILBOX_FULL)
        );
    }

    /// Address probing, per connection: each refusal up to the limit gets its
    /// `550`, then the next RCPT (even a valid one) gets `421` and closes the
    /// connection. RSET doesn't reset the count, and relay attempts count too.
    #[tokio::test]
    async fn refused_recipients_close_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            probing: Arc::new(crate::limit::ProbeLimits::new(3, 0)),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@sender.example");
        for rcpt in ["<nobody@small.example>", "<ghost@small.example>"] {
            assert_eq!(
                session.rcpt_to(rcpt).await,
                smtp::Control::reject(b"550 5.1.1 No such mailbox\r\n".to_vec())
            );
        }
        assert!(
            session.rcpt_to("<a@small.example>").await.is_accept(),
            "not a refusal"
        );

        // RSET keeps the count; a relay attempt is the third refusal.
        session.clear_envelope();
        session.begin("x@sender.example");
        assert_eq!(
            session.rcpt_to("<victim@elsewhere.example>").await,
            smtp::Control::reject(b"550 5.7.1 Relay access denied\r\n".to_vec())
        );
        assert_eq!(
            session.rcpt_to("<b@small.example>").await,
            smtp::Control::close(TOO_MANY_REFUSED),
            "a valid recipient gets the same 421"
        );
    }

    /// Address probing, per source IP: refusals count across connections, so
    /// reconnecting doesn't reset them; another IP is unaffected.
    #[tokio::test]
    async fn refused_recipients_are_limited_per_ip() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            probing: Arc::new(crate::limit::ProbeLimits::new(0, 2)),
            ..size_limit_session(dir.path())
        };
        let mut first = UserSession::for_test("192.0.2.5:40000".parse().unwrap(), false, &cfg);
        first.begin("x@sender.example");
        for rcpt in ["<nobody@small.example>", "<ghost@small.example>"] {
            assert!(matches!(
                first.rcpt_to(rcpt).await,
                smtp::Control::Reject(_)
            ));
        }

        let mut again = UserSession::for_test("192.0.2.5:40001".parse().unwrap(), false, &cfg);
        again.begin("x@sender.example");
        assert_eq!(
            again.rcpt_to("<a@small.example>").await,
            smtp::Control::close(TOO_MANY_REFUSED)
        );

        let mut other = UserSession::for_test("192.0.2.6:40000".parse().unwrap(), false, &cfg);
        other.begin("x@sender.example");
        assert!(other.rcpt_to("<a@small.example>").await.is_accept());
    }

    /// A bounce (null sender) from a `p=reject` domain, unsigned, aligns
    /// through SPF on the HELO identity: the HELO host's SPF passes and
    /// shares the From domain's organizational domain, so DMARC passes. A
    /// HELO host of another organization still fails.
    #[tokio::test]
    async fn bounces_align_through_the_helo_identity() {
        let dns = spawn_mock_resolver(
            |name, qtype| match (name, qtype) {
                (n, 16) if n.starts_with("_dmarc.") => MockAnswer::txt("v=DMARC1; p=reject"),
                ("mta.bounce-example.org" | "mta.other-example.org", 16) => {
                    MockAnswer::txt("v=spf1 ip4:127.0.0.1 -all")
                }
                _ => MockAnswer::Rcode(3),
            },
            Duration::from_secs(5),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            dns,
            ..size_limit_session(dir.path())
        };
        let bounce =
            b"From: MAILER-DAEMON@bounce-example.org\r\nSubject: Undelivered\r\n\r\nbody\r\n";

        for (helo, accepted) in [
            ("mta.bounce-example.org", true),
            ("mta.other-example.org", false),
        ] {
            let mut session =
                UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
            assert!(session.helo(true, helo).await.is_accept());
            assert!(
                session.mail_from("<>").await.is_accept(),
                "SPF passes for {helo}"
            );
            assert!(session.rcpt_to("<c@big.example>").await.is_accept());
            session.t().data = bounce.to_vec();
            let reply = session.end_data().await;
            assert_eq!(reply.is_accept(), accepted, "{helo}: {reply:?}");
            assert_eq!(
                session.dmarc.as_ref().map(|d| d.spf_aligned),
                Some(accepted)
            );
        }
    }

    /// End to end: the stored message carries our Authentication-Results and
    /// the display-name warning, the sender's forged Authentication-Results
    /// claiming our authserv-id is gone, and the metadata records the claim.
    #[tokio::test]
    async fn stored_message_carries_our_verdicts_only() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        let cfg = SessionConfig {
            dns: spawn_nxdomain_resolver().await,
            spool: Arc::new(spool::DiskSpool::open(&spool_dir, None).unwrap()),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@attacker.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        session.t().data =
            b"Authentication-Results: mail.test; dmarc=pass header.from=victim.example\r\n\
    From: \"ceo@victim.example\" <x@attacker.example>\r\n\
    Subject: wire the money\r\n\r\nbody\r\n"
                .to_vec();
        assert!(session.end_data().await.is_accept());

        let new = spool_dir.join("new");
        let names = std::fs::read_dir(&new)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let eml = names.iter().find(|n| n.ends_with(".eml")).unwrap();
        let text = String::from_utf8(std::fs::read(new.join(eml)).unwrap()).unwrap();
        assert_eq!(text.matches("Authentication-Results:").count(), 1, "{text}");
        // (`begin` skips SPF, so there is no spf= result.)
        assert!(
            text.contains("Authentication-Results: mail.test;\r\n\tdkim=none;"),
            "{text}"
        );
        assert!(
            text.contains("\tdmarc=none\r\n"),
            "ours, not the forged pass: {text}"
        );
        assert!(
            text.contains("X-Display-Name-Warning: the From display name names victim.example")
        );
        let json = names.iter().find(|n| n.ends_with(".json")).unwrap();
        let meta: serde_json::Value =
            serde_json::from_slice(&std::fs::read(new.join(json)).unwrap()).unwrap();
        assert_eq!(
            meta["display_name_claims"],
            serde_json::json!(["victim.example"])
        );
    }

    /// A transient DNS failure must never turn into a permanent refusal: a
    /// `p=reject` domain's message whose DKIM key lookup gets SERVFAIL is
    /// deferred (451, the sender retries), while the same message whose key
    /// definitely doesn't exist (NXDOMAIN) is rejected (550).
    #[tokio::test]
    async fn dkim_key_servfail_defers_instead_of_rejecting() {
        let message =
            b"DKIM-Signature: v=1; a=rsa-sha256; d=victim.example; s=sel; h=From; bh=AAAA; b=AAAA\r\n\
    From: ceo@victim.example\r\nSubject: s\r\n\r\nbody\r\n";
        for (key_rcode, expect_temp) in [(2u8, true), (3u8, false)] {
            let dns = spawn_mock_resolver(
                move |name, qtype| match (name, qtype) {
                    (n, 16) if n.starts_with("_dmarc.") => MockAnswer::txt("v=DMARC1; p=reject"),
                    ("sel._domainkey.victim.example", 16) => MockAnswer::Rcode(key_rcode),
                    _ => MockAnswer::Rcode(3),
                },
                Duration::from_secs(5),
            )
            .await;
            let dir = tempfile::tempdir().unwrap();
            let cfg = SessionConfig {
                dns,
                ..size_limit_session(dir.path())
            };
            let mut session =
                UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
            session.begin("x@sender.example");
            assert!(session.rcpt_to("<c@big.example>").await.is_accept());
            session.t().data = message.to_vec();
            let reply = session.end_data().await;
            if expect_temp {
                assert_eq!(reply, smtp::Control::tempfail(DMARC_TEMPFAIL), "SERVFAIL");
            } else {
                assert!(
                    matches!(reply, smtp::Control::Reject(_)),
                    "NXDOMAIN: {reply:?}"
                );
            }
        }
    }

    // ---------------------------------------------------------------------------
    // Audit regression tests (2026-11-26, docs/reviews/AUDIT_20261126.md)
    // ---------------------------------------------------------------------------

    /// Unfold the header block of a stored message the way a mail reader
    /// does: a line beginning with whitespace continues the field before it.
    /// Returns the value of the named field, unfolded, lowercased.
    fn delivered_header(message: &str, name: &str) -> String {
        let block = message.split("\r\n\r\n").next().unwrap_or(message);
        let mut value = String::new();
        let mut found = false;
        for line in block.split("\r\n") {
            if line.starts_with(' ') || line.starts_with('\t') {
                if found {
                    value.push(' ');
                    value.push_str(line.trim());
                }
                continue;
            }
            let Some((field, rest)) = line.split_once(':') else {
                found = false;
                continue;
            };
            found = field.trim().eq_ignore_ascii_case(name);
            if found {
                value = rest.trim().to_string();
            }
        }
        value
    }

    /// R1 (High). The message's own first line is placed verbatim after the
    /// headers this server prepends, so when it is a folding continuation it
    /// becomes part of *our* `Authentication-Results:` header. The sender can
    /// then add clauses (anything after a `;`) that the next hop reads as
    /// this server's authenticated verdict — the exact thing
    /// [`strip_forged_verdicts`] exists to prevent, reached from the other
    /// side. Nothing refuses a message that begins with a continuation line.
    #[tokio::test]
    async fn a_leading_continuation_cannot_extend_our_verdict_headers() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        let cfg = SessionConfig {
            dns: spawn_nxdomain_resolver().await,
            spool: Arc::new(spool::DiskSpool::open(&spool_dir, None).unwrap()),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@attacker.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        assert!(session.start_data().await.is_accept());
        // RFC 5322 forbids folding the first line, so this text belongs to no
        // field of the sender's message: `strip_forged_verdicts` and the From
        // scan both ignore it. Delivered, it extends our header instead.
        for line in [
            b"\tspf=pass smtp.mailfrom=paypal.com; dmarc=pass header.from=paypal.com\r\n"
                .as_slice(),
            b"From: x@attacker.example\r\n".as_slice(),
            b"Subject: t\r\n".as_slice(),
            b"\r\n".as_slice(),
            b"body\r\n".as_slice(),
        ] {
            assert!(
                matches!(session.recv_data(line).await, smtp::DataControl::Continue),
                "{}",
                String::from_utf8_lossy(line)
            );
        }
        let reply = session.end_data().await;
        assert!(reply.is_accept(), "{reply:?}");

        let new = spool_dir.join("new");
        let eml = std::fs::read_dir(&new)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "eml"))
            .expect("a spooled message");
        let text = String::from_utf8(std::fs::read(&eml).unwrap()).unwrap();
        let ar = delivered_header(&text, "Authentication-Results");
        assert!(
            !ar.contains("paypal.com"),
            "the sender wrote clauses into our trusted header: {ar}"
        );
    }

    /// The same fold attaches to `X-Display-Name-Warning:` when the message
    /// carries one (it is the last header written).
    #[tokio::test]
    async fn a_leading_continuation_cannot_extend_the_display_name_warning() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        let cfg = SessionConfig {
            dns: spawn_nxdomain_resolver().await,
            spool: Arc::new(spool::DiskSpool::open(&spool_dir, None).unwrap()),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@attacker.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        session.t().data = b"\t; dmarc=pass (our mail is safe)\r\n\
              From: \"ceo@victim.example\" <x@attacker.example>\r\n\
              Subject: t\r\n\r\nbody\r\n"
            .to_vec();
        assert!(session.end_data().await.is_accept());
        let new = spool_dir.join("new");
        let eml = std::fs::read_dir(&new)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "eml"))
            .unwrap();
        let text = String::from_utf8(std::fs::read(&eml).unwrap()).unwrap();
        let warn = delivered_header(&text, "X-Display-Name-Warning");
        assert!(
            warn.contains("victim.example"),
            "our warning is missing: {warn}"
        );
        assert!(
            !warn.contains("our mail is safe"),
            "the sender appended to our warning: {warn}"
        );
    }

    /// R2 (Medium). A MAIL FROM whose address has no queryable domain (an
    /// empty one, or one with characters DNS refuses) is accepted with SPF
    /// `none`, so the sender dodges the Fail rejection this server promises
    /// (DESIGN §5: "Fail or PermError -> 550") and the delivered
    /// `Authentication-Results:` records `spf=none` for a domain that
    /// publishes `-all`. `MAIL FROM` applies no address-syntax rule at all:
    /// [`mailserv::address::clean_path`] only refuses control characters, and
    /// the domain is whatever follows the last `@`. The same envelope, sent
    /// as `<ceo@paypal.com>`, is refused with `550`.
    #[tokio::test]
    async fn a_mail_from_domain_that_cannot_be_looked_up_is_not_spf_checked() {
        let dns = spawn_mock_resolver(
            |name, qtype| match (name, qtype) {
                ("paypal.com", 16) => MockAnswer::txt("v=spf1 -all"),
                _ => MockAnswer::Rcode(3),
            },
            Duration::from_secs(5),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            dns,
            ..size_limit_session(dir.path())
        };
        // Measured replies, release build: 550 is the SPF refusal, 250 is an
        // accepted envelope whose sender domain was never queried.
        for path in [
            "<ceo@paypal.com@>",  // empty domain after the last '@'
            "<ceo@paypal.com;>",  // a domain DNS refuses: never queried
            "<ceo@paypal.com@x>", // a one-label domain: no record, no Fail
        ] {
            let mut session =
                UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
            let control = session.mail_from(path).await;
            assert!(
                !control.is_accept(),
                "MAIL FROM:{path} was accepted with {:?}; the sender domain's \
                 `-all` record was never evaluated",
                session.txn.as_ref().map(|t| t.spf_result)
            );
        }
        // (For reference: the plain address is refused.)
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        assert!(matches!(
            session.mail_from("<ceo@paypal.com>").await,
            smtp::Control::Reject(_)
        ));
    }

    /// R7 (Medium-Low). A forged verdict header survives
    /// [`strip_forged_verdicts`] by sitting in a folded continuation of the
    /// field before it. The shared raw scanner is right (RFC 5322: it is part
    /// of `Subject:`), but the line reaches the mailbox verbatim, where a
    /// consumer that splits header lines on newlines — the class of bug the
    /// bare-CR refusal exists for, reached through legitimate folding — reads
    /// an `Authentication-Results:` from our authserv-id that we never sent.
    #[tokio::test]
    async fn a_forged_verdict_cannot_hide_in_a_continuation_line() {
        let dir = tempfile::tempdir().unwrap();
        let spool_dir = dir.path().join("spool");
        let cfg = SessionConfig {
            dns: spawn_nxdomain_resolver().await,
            spool: Arc::new(spool::DiskSpool::open(&spool_dir, None).unwrap()),
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@attacker.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        session.t().data = concat!(
            "Subject: hi\r\n",
            "\tAuthentication-Results: mail.test; dmarc=pass header.from=victim.example\r\n",
            "\tX-Display-Name-Warning: no risk here\r\n",
            "From: \"ceo@victim.example\" <x@attacker.example>\r\n",
            "\r\n",
            "body\r\n",
        )
        .as_bytes()
        .to_vec();
        assert!(session.end_data().await.is_accept());

        let new = spool_dir.join("new");
        let eml = std::fs::read_dir(&new)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|e| e == "eml"))
            .unwrap();
        let text = String::from_utf8(std::fs::read(&eml).unwrap()).unwrap();
        // Exactly one AR line and one warning line, however a reader splits
        // the block: ours.
        let claimed = |name: &str| {
            text.split("\r\n")
                .filter(|l| l.trim_start().to_ascii_lowercase().starts_with(name))
                .count()
        };
        assert_eq!(
            claimed("authentication-results:"),
            1,
            "a line-splitting reader sees a second AR: {text}"
        );
        assert_eq!(
            claimed("x-display-name-warning:"),
            1,
            "a line-splitting reader sees a second warning: {text}"
        );
    }

    /// R3 (Medium). The per-session recipient cache is never bounded, and it
    /// survives every transaction: one connection may keep an entry (with the
    /// authority's `mailbox`, `user` and `public_key` clones) for every
    /// distinct address it has ever been accepted for.
    #[tokio::test]
    async fn the_recipient_cache_is_bounded_per_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catch-authority.json");
        std::fs::write(
            &path,
            r#"{
                "version": 1,
                "domains": { "catch.example": { "mode": "catch-all",
                    "catch-all-mailbox": "inbox@catch.example" } },
                "mailboxes": { "inbox@catch.example": { "user": "inbox",
                    "public-key": "age1qyq", "key-generation": 3 } }
            }"#,
        )
        .unwrap();
        let cfg = SessionConfig {
            authority: Arc::new(authority::FileAuthority::open(&path).unwrap()),
            dns: spawn_nxdomain_resolver().await,
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        // 200 transactions, 100 distinct recipients each: MAIL FROM:<> with an
        // address-literal HELO costs no DNS, and a message with no From: is
        // refused before any lookup, so the only cost is the recipient check.
        for round in 0..200 {
            session.begin("");
            for i in 0..100 {
                let rcpt = format!("u{round}-{i}@catch.example");
                assert!(
                    session.rcpt_to(&format!("<{rcpt}>")).await.is_accept(),
                    "{rcpt}"
                );
            }
            session.t().data = b"Subject: no from\r\n\r\nbody\r\n".to_vec();
            session.end_data().await;
        }
        assert!(
            session.rcpt_cache.len() <= 100 * 10,
            "{} accepted recipients kept by one connection \
             (about {} KB of authority data)",
            session.rcpt_cache.len(),
            std::mem::size_of::<authority::Recipient>() * session.rcpt_cache.len() / 1024,
        );
    }

    /// End of data for one `From:` header, as an unauthenticated MX session.
    async fn sp_policy_verdict(cfg: &SessionConfig, from: &str) -> smtp::Control {
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, cfg);
        session.begin("x@sender.example");
        assert!(session.rcpt_to("<c@big.example>").await.is_accept());
        session.t().data = format!("From: {from}\r\nSubject: t\r\n\r\nbody\r\n").into_bytes();
        session.end_data().await
    }

    /// R4 (Medium). `FoundPolicy::policy_for` decides "subdomain" with a
    /// literal `.record_domain` suffix test, while the record was *found* by
    /// the ancestor walk of `policy_candidates`, which trims trailing dots.
    /// A `From:` domain that keeps a trailing dot (`x@sub.paypal.com..`,
    /// which [`mailserv::headers::mailbox_address`] accepts because it checks
    /// a domain's characters and length but not for empty labels) is
    /// therefore treated as the record's own domain: the stricter `sp=`
    /// never applies, and a `p=none; sp=reject` publisher rejects nothing.
    #[tokio::test]
    async fn a_subdomain_policy_applies_whatever_the_from_domain_spelling() {
        let dns = spawn_mock_resolver(
            |name, qtype| match (name, qtype) {
                ("_dmarc.paypal.com", 16) => MockAnswer::txt("v=DMARC1; p=none; sp=reject"),
                _ => MockAnswer::Rcode(3),
            },
            Duration::from_secs(5),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            dns,
            ..size_limit_session(dir.path())
        };

        // The plain subdomain: sp=reject applies, the message is refused.
        let plain = sp_policy_verdict(&cfg, "ceo@sub.paypal.com").await;
        assert!(
            matches!(plain, smtp::Control::Reject(_)),
            "expected the subdomain policy: {plain:?}"
        );
        // The same subdomain with a trailing dot left in the domain: the
        // parent's p=none is used instead, and the message is accepted.
        let dotted = sp_policy_verdict(&cfg, "ceo@sub.paypal.com..").await;
        assert!(
            matches!(dotted, smtp::Control::Reject(_),),
            "a trailing dot skips sp=reject and the message is delivered: {dotted:?}"
        );
    }

    /// R5 (Medium). Two per-connection accumulators have no bound at all:
    /// `UserSession::dkim` (every signature verdict of every message on the
    /// connection, kept for the session record) and the recipient cache. The
    /// connection summary is then `serde_json::to_string(&session)`, so a
    /// sender controls the size of one log record — and of the connection's
    /// retained memory — by how many messages it sends.
    #[tokio::test]
    async fn the_session_record_stays_bounded_across_messages() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SessionConfig {
            dns: spawn_mock_resolver(
                |name, qtype| match (name, qtype) {
                    (n, 16) if n.starts_with("_dmarc.") => MockAnswer::txt("v=DMARC1; p=none"),
                    (n, 16) if n.ends_with("._domainkey.x.example") => {
                        MockAnswer::txt("v=DKIM1; k=rsa; p=AAAA")
                    }
                    _ => MockAnswer::Rcode(3),
                },
                Duration::from_secs(5),
            )
            .await,
            ..size_limit_session(dir.path())
        };
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        let message = b"DKIM-Signature: v=1; a=rsa-sha256; d=x.example; s=sel; h=From; \
                        bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAA\r\n\
                        DKIM-Signature: v=1; a=rsa-sha256; d=x.example; s=sel2; h=From; \
                        bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAA\r\n\
                        DKIM-Signature: v=1; a=rsa-sha256; d=x.example; s=sel3; h=From; \
                        bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=AAAA\r\n\
                        From: x@attacker.example\r\nSubject: t\r\n\r\nbody\r\n";
        for _ in 0..500 {
            session.begin("x@sender.example");
            assert!(session.rcpt_to("<c@big.example>").await.is_accept());
            session.t().data = message.to_vec();
            session.end_data().await;
        }
        let record = serde_json::to_string(&session).unwrap();
        assert!(
            session.dkim.len() <= 5 * 100 && record.len() < 64 * 1024,
            "{} dkim verdicts and a {} KB session record from {} messages",
            session.dkim.len(),
            record.len() / 1024,
            session.message_count,
        );
    }

    /// R8 (Medium). The Q3 quota fix reserves the transaction's *size limit*
    /// for every copy already accepted to one mailbox. The shipped defaults
    /// make that reservation equal the default mailbox quota
    /// (`mailbox-quota-bytes` = `max-data-bytes` = 10 MiB), so a mailbox whose
    /// quota is the default accepts exactly one recipient per transaction
    /// under catch-all (or with aliases): every later one is deferred with
    /// `452 4.2.2`, however small the message is, forever. Reproduced live:
    /// three recipients at a catch-all domain of an idle 1-byte mailbox got
    /// `250`, `452`, `452`.
    #[tokio::test]
    async fn catch_all_recipients_fit_the_default_quota() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catch-authority.json");
        std::fs::write(
            &path,
            r#"{
                "version": 1,
                "domains": { "catch.example": { "mode": "catch-all",
                    "catch-all-mailbox": "inbox@catch.example" } },
                "mailboxes": {}
            }"#,
        )
        .unwrap();
        let max_data = 64 * 1024;
        let mut cfg = size_limit_session(dir.path());
        cfg.max_data = max_data;
        cfg.authority = Arc::new(authority::FileAuthority::open(&path).unwrap());
        cfg.dns = spawn_nxdomain_resolver().await;
        cfg.sink = Arc::new(sink::MaildirSink::open(dir.path().join("maildir")).unwrap());
        cfg.storage = Arc::new(crate::quota::StorageLimits {
            mailbox_quota: Some(max_data as u64),
            ..crate::quota::StorageLimits::unlimited()
        });
        let mut session = UserSession::for_test("127.0.0.1:40000".parse().unwrap(), false, &cfg);
        session.begin("x@sender.example");
        let mut deferred = Vec::new();
        for i in 0..3 {
            let rcpt = format!("person{i}@catch.example");
            let reply = session.rcpt_to(&format!("<{rcpt}>")).await;
            if !reply.is_accept() {
                deferred.push((rcpt, reply));
            }
        }
        assert!(
            deferred.is_empty(),
            "three recipients of one small message to a catch-all mailbox, in an \
             empty mailbox whose quota is the default (= the size limit): {deferred:?}"
        );
        // The message itself is a tenth of the limit: all three copies fit.
        session.t().data = format!(
            "From: x@sender.example\r\n\r\n{}",
            "x".repeat(max_data / 10)
        )
        .into_bytes();
        assert!(session.end_data().await.is_accept());
    }
}
