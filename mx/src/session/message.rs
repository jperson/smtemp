//! End of data: the checks a complete message goes through before it is
//! accepted (bare CR, the From: header and its grants, DKIM, DMARC), then
//! the spool write, the 250, and the fast-path delivery that follows it.
//!
//! [`UserSession::end_of_data`] runs the steps in order; each returns the
//! refusal that ends the transaction as its `Err`.

use std::str;
use std::sync::Arc;
use tokio::time::{Instant, timeout_at};
use tracing::{error, info, warn};

use smtp::SmtpSession;
use spf::SpfResult;

use super::{
    BARE_CR_IN_HEADER, DMARC_TEMPFAIL, DNS_BUSY, EOD_DNS_TIMEOUT, FROM_NOT_OWNED, NO_RECIPIENTS,
    TOO_MANY_HEADER_FIELDS, Transaction, UserSession, log_dns_busy,
};
use crate::address::path_domain;
use crate::headers::{
    Claims, FromHeader, MAX_HEADER_FIELDS, display_name_claims_counted, from_header_domain,
    header_has_bare_cr, sender_identities, single_from_value, strip_forged_verdicts,
    too_many_header_fields,
};
use crate::quota::INSUFFICIENT_STORAGE;
use crate::verdict::{DkimSummary, DmarcSummary};
use crate::{sink, spool, trace};

/// The spool write failed: refuse temporarily, so the sender retries.
const QUEUEING_FAILED: &[u8] = b"451 4.3.0 Error: queueing failed, try again later\r\n";

/// RFC 7489 §6.6.1: no `From:` header, several, or one whose domain can't
/// be read.
const FROM_MISSING: &[u8] = b"550 5.7.1 Message rejected: missing or malformed From header\r\n";

/// The From domain's DMARC policy is `reject` and the message failed it.
const DMARC_REJECTED: &[u8] =
    b"550 5.7.1 This message does not comply with the required DMARC policy\r\n";

/// A refusal that ends the transaction: the reply to send.
type Refusal = smtp::Control;

/// What the `From:` checks found: the domain DMARC evaluates, and the
/// display-name claims the message is tagged with.
struct FromCheck {
    /// The From domain, read from the raw header.
    domain: String,
    /// Other organizations' addresses named in the From display names.
    claims: Claims,
}

impl UserSession {
    /// Finish the transaction in progress: run the end-of-data checks,
    /// spool the message with its trace headers, and start the fast-path
    /// delivery. The transaction is taken out of the session first, so it
    /// ends (and the message is counted) whatever the outcome.
    ///
    /// Returns the reply: `250` once the message is durably queued, or the
    /// refusal of the first check that fails (`550`, or `451` for DNS
    /// trouble and a failed spool write); `503` without a transaction.
    pub(super) async fn end_of_data(&mut self) -> smtp::Control {
        let Some(txn) = self.end_transaction() else {
            return smtp::Control::reject(NO_RECIPIENTS);
        };
        self.message_count += 1;
        match self.check_and_spool(txn).await {
            Ok(()) => smtp::Control::accept(UserSession::OK),
            Err(refusal) => refusal,
        }
    }

    /// The end-of-data steps for the message of `txn`, in order: the
    /// header gates, the quota recheck, DKIM, the From checks, DMARC, the
    /// spool write, and the fast-path delivery.
    ///
    /// # Errors
    ///
    /// The refusal of the first step that fails.
    async fn check_and_spool(&mut self, txn: Transaction) -> Result<(), Refusal> {
        let Transaction {
            mail_from,
            spf_result,
            rcpt_to,
            data: raw,
            declared_size,
            quotas,
            ..
        } = txn;
        // `raw` is the message as received: the DATA lines, with line
        // endings exactly as the client sent them.
        check_header_block(&raw)?;
        // The quotas were checked at RCPT against the declared SIZE; a
        // message larger than declared is checked again at its real size.
        if let Some(reply) = self
            .recheck_quotas_for_size(declared_size, raw.len() as u64, &rcpt_to, &quotas)
            .await
        {
            return Err(reply);
        }

        // DKIM key lookups and the DMARC policy fetch hold one of this
        // source IP's DNS permits (DESIGN §9). If none frees up in
        // time, the message is refused *temporarily*: skipping the checks
        // instead would fail DMARC and permanently reject legitimate mail.
        let Ok(dns_permit) = self.cfg.dns_limit.acquire(self.peer.ip()).await else {
            log_dns_busy("end_of_data");
            return Err(smtp::Control::tempfail(DNS_BUSY));
        };
        // One deadline covers all of this message's DNS work: the DKIM key
        // lookups and the DMARC policy fetch.
        let dns_deadline = Instant::now() + self.cfg.eod_dns_deadline;
        let (raw, dkim) = self.verify_dkim(raw, dns_deadline).await?;
        let from = self.check_from(&raw)?;
        let dmarc = self
            .check_dmarc(&from.domain, &mail_from, spf_result, &dkim, dns_deadline)
            .await?;
        // DNS work for this message is done; the spool write and delivery
        // below must not hold the source IP's DNS share.
        drop(dns_permit);

        // The disk may have filled since MAIL FROM; spooling now could
        // take the space that delivering accepted mail needs.
        if self.storage_is_low() {
            return Err(smtp::Control::tempfail(INSUFFICIENT_STORAGE));
        }
        let meta = spool::SpoolMeta {
            // Assigned now, because the Received: header names it.
            queue_id: spool::new_queue_id(),
            session_id: self.session_id.to_string(),
            server_domain: self.domain.to_string(),
            received_at: jiff::Timestamp::now().to_string(),
            peer: self.peer.to_string(),
            helo: self.helo.clone(),
            mail_from: Some(mail_from),
            rcpt_to: rcpt_to.clone(),
            spf_result,
            spf_helo: self.spf_helo,
            dkim,
            dmarc,
            authenticated: self.authenticated.clone(),
            tls_active: self.tls_active,
            message_size: raw.len(),
            encryption: None, // set by the backend's encryptor, if any
            display_name_claims: from.claims.shown,
            display_name_claims_truncated: from.claims.truncated,
        };
        let queue_id = meta.queue_id.clone();
        let stored = self.spool_message(meta, raw).await?;
        self.start_fast_path(rcpt_to, queue_id, stored);
        Ok(())
    }

    /// Fetch the DKIM keys for the signatures on `raw` (within
    /// `dns_deadline`), verify them, log each verdict, and keep them as the
    /// session record's DKIM verdicts.
    ///
    /// Returns the message, moved through the verification task and back,
    /// with this message's verdicts.
    ///
    /// # Errors
    ///
    /// `451` when the key lookups run past the deadline, or the
    /// verification task fails.
    async fn verify_dkim(
        &mut self,
        raw: Vec<u8>,
        dns_deadline: Instant,
    ) -> Result<(Vec<u8>, Vec<DkimSummary>), Refusal> {
        let keys = match timeout_at(dns_deadline, dkim::fetch_keys(&raw, &self.cfg.dns)).await {
            Ok(keys) => keys,
            Err(_) => return Err(self.eod_dns_timed_out("dkim")),
        };
        // Verification is attacker-controlled CPU work (canonicalization
        // and hashing of the whole message, a public-key operation per
        // signature), so it runs on the blocking pool, not on an async
        // worker. The message goes there and comes back, uncopied.
        let verified = tokio::task::spawn_blocking(move || {
            let now = crate::clock::unix_now();
            let summaries = dkim::verify_with_keys(&raw, &keys, now)
                .iter()
                .map(DkimSummary::from)
                .collect::<Vec<_>>();
            (raw, summaries)
        })
        .await;
        let Ok((raw, summaries)) = verified else {
            error!("DKIM verification task panicked; refusing with a temporary error");
            return Err(smtp::Control::tempfail(EOD_DNS_TIMEOUT));
        };
        for summary in &summaries {
            info!(
                domain = %summary.domain,
                selector = %summary.selector,
                dkim_verified = summary.verified,
                body_hash_ok = summary.body_hash_ok,
                signature_ok = summary.signature_ok,
                dkim_error = ?summary.error,
                "dkim verification"
            );
        }
        // The session record keeps the last message's verdicts only: kept
        // for every message, they would grow with the connection, and the
        // record is one log line (AUDIT_20261126 R5).
        self.dkim.clone_from(&summaries);
        Ok((raw, summaries))
    }

    /// Read the From domain DMARC evaluates and the From display-name
    /// claims from `raw`, and on an authenticated session check the
    /// sender headers against the login's grants.
    ///
    /// The From domain is extracted from the raw header bytes, never
    /// from the typed parser: a duplicate `From:`, an 8-bit byte in any
    /// header, or a grammar failure makes the whole parse fail, and DMARC
    /// must still run.
    ///
    /// # Errors
    ///
    /// `550` when there is no single readable `From:` (RFC 7489 §6.6.1: a
    /// message with no `From:` or with several is rejected, never let
    /// through), or an authenticated message names a sender its login may
    /// not use.
    fn check_from(&self, raw: &[u8]) -> Result<FromCheck, Refusal> {
        let domain = match from_header_domain(raw) {
            FromHeader::Parsed(domain) => domain,
            problem => {
                warn!(
                    problem = ?problem,
                    "message has no unambiguous From header; rejecting (RFC 7489 Section 6.6.1)"
                );
                return Err(smtp::Control::reject(FROM_MISSING));
            }
        };
        // The From authors, on the same tolerant raw scan DMARC uses, so
        // they are the ones a mail client displays.
        let from_value = single_from_value(raw).ok();
        let authors = from_value.as_deref().and_then(mailparse::mailbox_list);
        // A display name naming another organization's address is tagged
        // (a warning header and the spool metadata), never refused: list
        // software does it legitimately.
        let claims = match (&from_value, &authors) {
            (Some(value), Some(authors)) => display_name_claims_counted(value, authors),
            _ => Claims::default(),
        };
        if !claims.shown.is_empty() {
            info!(
                claims = ?claims.shown,
                claims_truncated = ?claims.truncated,
                from_authors = ?authors,
                "From display name names another domain; message tagged"
            );
        }
        self.check_sender_grants(raw, authors.as_deref())?;
        Ok(FromCheck { domain, claims })
    }

    /// On an authenticated session, check that the login may use every
    /// `From:` author (`authors`, `None` when the header is unreadable)
    /// and every `Sender:`, `Resent-Sender:` and `Resent-From:` identity in
    /// `raw`. An unauthenticated session passes.
    ///
    /// An authenticated session is exempt from DMARC rejection, which is
    /// only safe because every author must be an address the login owns
    /// (`--auth-senders`). The sender headers also name who sent the
    /// message, and are delivered under our `auth=pass` verdict, so they
    /// are held to the same grants (AUDIT_20261126C G1). `Reply-To:` stays
    /// free. An unreadable header fails closed.
    ///
    /// # Errors
    ///
    /// `550 5.7.1` for the first header with an identity not granted.
    fn check_sender_grants(
        &self,
        raw: &[u8],
        authors: Option<&[(String, String)]>,
    ) -> Result<(), Refusal> {
        let Some(user) = self.authenticated.as_deref() else {
            return Ok(());
        };
        if !self.all_granted(user, authors) {
            warn!(
                auth_user = %user,
                from_authors = ?authors,
                "authenticated message refused: From author not granted to this user"
            );
            return Err(smtp::Control::reject(FROM_NOT_OWNED));
        }
        let senders = sender_identities(raw);
        if !self.all_granted(user, senders.as_deref()) {
            warn!(
                auth_user = %user,
                sender_identities = ?senders,
                "authenticated message refused: Sender/Resent-* identity not granted to this user"
            );
            return Err(smtp::Control::reject(FROM_NOT_OWNED));
        }
        Ok(())
    }

    /// Whether the login `user` may use every one of `identities` (local
    /// part, domain). `None` (a header that couldn't be read) and a
    /// server without AUTH configured fail closed.
    fn all_granted(&self, user: &str, identities: Option<&[(String, String)]>) -> bool {
        match (identities, self.cfg.auth.as_deref()) {
            (Some(identities), Some(auth)) => identities
                .iter()
                .all(|(local, domain)| auth.permits(user, local, domain)),
            _ => false,
        }
    }

    /// DMARC (RFC 7489): fetch the policy of `from_domain` (within
    /// `dns_deadline`), evaluate the message's SPF result (`spf_result`
    /// for `mail_from`) and DKIM verdicts (`dkim`) against it, log the
    /// verdict and keep it as the session record's.
    ///
    /// Authenticated submissions (our own MSA users) are exempt from
    /// rejection: an MSA that rejected its own users' mail on DMARC would
    /// reject legitimate submissions from networks no SPF record covers.
    /// The exemption is conditional by construction: an authenticated
    /// message only gets here once its MAIL FROM and every From author
    /// passed the login's `--auth-senders` grants.
    ///
    /// Returns the verdict, `None` when the domain publishes no usable
    /// policy.
    ///
    /// # Errors
    ///
    /// `451` when the policy fetch runs past the deadline or fails, or the
    /// policy would reject while an aligned DKIM key lookup got no
    /// definite answer; `550` when the policy rejects the message.
    async fn check_dmarc(
        &mut self,
        from_domain: &str,
        mail_from: &str,
        spf_result: Option<SpfResult>,
        dkim: &[DkimSummary],
        dns_deadline: Instant,
    ) -> Result<Option<DmarcSummary>, Refusal> {
        let resolver = spf::DotResolver::shared(self.cfg.dns.clone());
        let found =
            match timeout_at(dns_deadline, dmarc::fetch_policy(&resolver, from_domain)).await {
                Err(_) => return Err(self.eod_dns_timed_out("dmarc")),
                Ok(Ok(found)) => found,
                // RFC 7489 §6.6.3: several records at one name means DMARC
                // is not applied. The domain owner's misconfiguration, so
                // loud, but not a reason to defer.
                Ok(Err(dmarc::DmarcError::MultipleRecords)) => {
                    warn!(from_domain = %from_domain, "multiple DMARC records; DMARC not applied");
                    None
                }
                // A failed lookup (SERVFAIL, query timeout) must not count
                // as "no policy": a spoof of a p=reject domain would be
                // delivered whenever its policy couldn't be fetched, which
                // an attacker can provoke by loading the shared resolver.
                // Fail closed: defer, the sender retries.
                Ok(Err(e)) => {
                    warn!(
                        from_domain = %from_domain,
                        error = %e,
                        "dmarc policy lookup failed; temporary failure"
                    );
                    return Err(smtp::Control::tempfail(DMARC_TEMPFAIL));
                }
            };
        let Some(found) = found else {
            return Ok(None);
        };

        let spf_passed = matches!(spf_result, Some(SpfResult::Pass));
        // The SPF-authenticated domain: the MAIL FROM domain, or for the
        // null sender (a bounce) the HELO domain, which is the identity SPF
        // evaluated (RFC 7208 section 2.4). Address-literal HELOs
        // authenticate no domain.
        let spf_domain = if mail_from.is_empty() {
            self.helo.as_deref().filter(|h| !h.starts_with('['))
        } else {
            path_domain(mail_from)
        };
        // DMARC consumes ONLY this message's DKIM results. `self.dkim` is
        // for the session log; nothing from an earlier message may be used
        // here, or a replayed genuine signature could make a later
        // unsigned spoof pass DMARC.
        let dkim_results: Vec<(String, bool)> = dkim
            .iter()
            .map(|d| (d.domain.clone(), d.verified))
            .collect();
        let evaluation = dmarc::evaluate(
            &found.record,
            spf_domain.map(|d| (d, spf_passed)),
            &dkim_results,
            from_domain,
        );
        // `sp=` governs a subdomain whose record was inherited from an
        // ancestor (RFC 7489 §6.3).
        let policy = found.policy_for(from_domain);
        let action = dmarc::apply(&evaluation, policy);
        let summary = DmarcSummary {
            from_domain: from_domain.to_string(),
            policy,
            spf_aligned: evaluation.spf_aligned,
            dkim_aligned: evaluation.dkim_aligned,
            pass: evaluation.pass,
            action,
        };
        info!(
            from_domain = %summary.from_domain,
            dmarc_policy = summary.policy.as_str(),
            spf_aligned = summary.spf_aligned,
            dkim_aligned = summary.dkim_aligned,
            dmarc_pass = summary.pass,
            dmarc_action = summary.action.as_str(),
            "dmarc evaluation"
        );
        self.dmarc = Some(summary.clone());

        let exempt = self.authenticated.is_some();
        if action == dmarc::Action::Reject && !exempt {
            // A signature that could have aligned but whose key lookup got
            // no definite answer might have verified: refusing for good
            // would reject legitimate mail over a DNS hiccup. Defer
            // instead; the sender retries.
            let unresolved = dkim
                .iter()
                .any(|d| d.temporary && dmarc::aligned_relaxed(&d.domain, from_domain));
            if unresolved {
                warn!(
                    from_domain = %from_domain,
                    "dmarc would reject, but a DKIM key lookup failed temporarily; deferring"
                );
                return Err(smtp::Control::tempfail(DMARC_TEMPFAIL));
            }
            // Rejected mail is not spooled.
            return Err(smtp::Control::reject(DMARC_REJECTED));
        }
        Ok(Some(summary))
    }

    /// Spool the message `raw` described by `meta`: our verdict headers go
    /// on top (a sender's forged copies of them, claiming this server's
    /// authserv-id, are removed first), then the trace headers, and the
    /// result is written durably before the 250. The stored payload is
    /// the final message for every recipient, so it can be sealed and is
    /// delivered verbatim (fast path and drain alike).
    ///
    /// The backend is blocking (fsync, and object storage later), so the
    /// write runs on the blocking pool.
    ///
    /// Returns what the spool stored (sealed, with an encryptor): the
    /// bytes every recipient gets.
    ///
    /// # Errors
    ///
    /// `451` when the write fails: the client is invited to retry, nothing
    /// is lost.
    async fn spool_message(
        &self,
        meta: spool::SpoolMeta,
        raw: Vec<u8>,
    ) -> Result<Arc<[u8]>, Refusal> {
        let message = trace::with_trace_headers(&meta, &strip_forged_verdicts(&raw, &self.domain));
        // Only the final message is needed from here on: holding the
        // received copy too would double this session's memory while the
        // spool writes.
        drop(raw);
        let (queue_id, recipients) = (meta.queue_id.clone(), meta.rcpt_to.len());
        let spool = Arc::clone(&self.cfg.spool);
        match tokio::task::spawn_blocking(move || spool.write(meta, message)).await {
            Ok(Ok(stored)) => {
                info!(queue_id = %queue_id, recipients, "message spooled");
                Ok(Arc::from(stored.payload))
            }
            Ok(Err(e)) => {
                error!(error = %e, "spool write failed; refusing with a temporary error");
                Err(smtp::Control::tempfail(QUEUEING_FAILED))
            }
            Err(e) => {
                error!(error = %e, "spool task panicked; refusing with a temporary error");
                Err(smtp::Control::tempfail(QUEUEING_FAILED))
            }
        }
    }

    /// Delivery fast path, for low latency: deliver each of `rcpt_to`'s
    /// copies of the spooled message `stored` (queue ID `queue_id`) now,
    /// in the background, so the 250 goes out without waiting for it.
    ///
    /// Nothing depends on it: the message is durably queued, the drain
    /// retries what fails, and delivery is idempotent per (envelope
    /// address, queue_id), so a race with the drain never duplicates mail.
    /// With every fast-path slot busy, the drain delivers instead.
    fn start_fast_path(&self, rcpt_to: Vec<spool::SpoolRcpt>, queue_id: String, stored: Arc<[u8]>) {
        let (sink, spool) = (Arc::clone(&self.cfg.sink), Arc::clone(&self.cfg.spool));
        match Arc::clone(&self.cfg.fast_path).try_acquire_owned() {
            Ok(slot) => {
                tokio::spawn(async move {
                    fast_path_deliver(&*sink, spool, &rcpt_to, queue_id, &stored).await;
                    drop(slot);
                });
            }
            Err(_) => {
                info!(queue_id = %queue_id, "fast path busy; left for the drain");
            }
        }
    }

    /// End the transaction with a temporary failure because the
    /// end-of-data DNS work ran past [`SessionConfig::eod_dns_deadline`]
    /// (`stage`: dkim or dmarc). Logged at `warn`, like an SPF deadline.
    ///
    /// Returns the `451` reply.
    ///
    /// [`SessionConfig::eod_dns_deadline`]: super::SessionConfig::eod_dns_deadline
    fn eod_dns_timed_out(&self, stage: &str) -> smtp::Control {
        warn!(
            stage,
            limit_ms = u64::try_from(self.cfg.eod_dns_deadline.as_millis()).unwrap_or(u64::MAX),
            "end-of-data DNS checks exceeded their time limit; temporary failure"
        );
        smtp::Control::tempfail(EOD_DNS_TIMEOUT)
    }
}

/// The gates on the header block of `raw` that run before any other work:
/// no bare CR, and a bounded number of fields.
///
/// A CR not followed by LF is never valid in an RFC 5322 header block, and
/// readers disagree on it. This server's scanner treats it as ordinary
/// text, while others (Python's `email`, many webmail pipelines) treat it
/// as a line break, so `Subject: x\rFrom: ceo@victim` would hide a second
/// From from the DMARC check while a mail reader shows it. The body is not
/// checked.
///
/// Every header scan after this (DKIM, the From checks, verdict
/// stripping) holds an entry per field, so their number is bounded before
/// any of them runs.
///
/// # Errors
///
/// `550` for a bare CR, `552` for more than [`MAX_HEADER_FIELDS`] fields.
fn check_header_block(raw: &[u8]) -> Result<(), Refusal> {
    if header_has_bare_cr(raw) {
        warn!("message refused: bare CR in the header block");
        return Err(smtp::Control::reject(BARE_CR_IN_HEADER));
    }
    if too_many_header_fields(raw, MAX_HEADER_FIELDS) {
        warn!(
            max = MAX_HEADER_FIELDS,
            "message refused: too many header fields"
        );
        return Err(smtp::Control::reject(TOO_MANY_HEADER_FIELDS));
    }
    Ok(())
}

/// Fast-path delivery of the stored message `stored` (queue ID
/// `queue_id`) to `recipients` through `sink`, then its removal from
/// `spool` if every copy was delivered. Failures are logged and left
/// queued for the drain.
async fn fast_path_deliver(
    sink: &dyn sink::DeliverySink,
    spool: Arc<dyn spool::SpoolWriter>,
    recipients: &[spool::SpoolRcpt],
    queue_id: String,
    stored: &Arc<[u8]>,
) {
    if !sink::deliver_all(sink, recipients, &queue_id, stored).await {
        return;
    }
    let removed = tokio::task::spawn_blocking({
        let queue_id = queue_id.clone();
        move || spool.remove(&queue_id)
    })
    .await;
    match removed {
        Ok(Ok(())) => info!(queue_id = %queue_id, "all recipients delivered; dequeued"),
        // Still queued: the drain finds every copy already delivered
        // (idempotent) and dequeues it then.
        Ok(Err(e)) => warn!(queue_id = %queue_id, error = %e, "dequeue after delivery failed"),
        Err(e) => warn!(queue_id = %queue_id, error = %e, "dequeue task panicked"),
    }
}
