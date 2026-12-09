//! AUTH (RFC 4954) on submission listeners: the PLAIN and LOGIN SASL
//! exchanges, and the credential check that ends them.
//!
//! An exchange that needs more than the AUTH command line is held in one
//! [`AuthExchange`] value between its challenges, so a step can only
//! follow the step before it (a LOGIN password never arrives without its
//! user name).

use std::sync::Arc;
use tracing::{info, warn};

use super::UserSession;
use crate::auth;

/// AUTH refused without checking: this session or its source IP has used
/// up its failure budget (RFC 4954 §6: temporary authentication failure).
pub(crate) const AUTH_TOO_MANY_FAILURES: &[u8] =
    b"454 4.7.0 Too many failed authentication attempts, try again later\r\n";

/// AUTH refused without checking: every password-check slot stayed busy
/// for [`auth::AUTH_CHECK_WAIT`] (AUDIT P9). Temporary, and counted as no
/// failure: the client should retry.
pub(crate) const AUTH_BUSY: &[u8] = b"454 4.7.0 Authentication service busy, try again later\r\n";

/// AUTH on a listener or server that doesn't offer it.
const AUTH_NOT_SUPPORTED: &[u8] = b"502 5.5.1 Authentication not supported\r\n";

/// A client response that isn't valid base64.
const INVALID_BASE64: &[u8] = b"501 5.5.2 Invalid base64 data\r\n";

/// The LOGIN prompt for the user name (base64 of `Username:`).
const USERNAME_PROMPT: &[u8] = b"334 VXNlcm5hbWU6\r\n";

/// The LOGIN prompt for the password (base64 of `Password:`).
const PASSWORD_PROMPT: &[u8] = b"334 UGFzc3dvcmQ6\r\n";

/// Where an AUTH exchange stands while it waits for the client's next
/// line (RFC 4954 §4).
#[derive(Debug)]
pub(crate) enum AuthExchange {
    /// PLAIN sent without an initial response: waiting for
    /// `authzid\0user\0password`.
    Plain,
    /// LOGIN: waiting for the user name.
    LoginUser,
    /// LOGIN: the user name received, waiting for the password.
    LoginPassword(String),
}

impl UserSession {
    /// Start the AUTH exchange for `mechanism` (case-insensitive),
    /// with the client's `initial` response (base64) if it sent one.
    ///
    /// Returns a `334` challenge while the exchange needs another line,
    /// the credential check's verdict once it has them, or a refusal:
    /// `502` on the MX or without AUTH configured, `538` before TLS, `503`
    /// once authenticated, `501` for bad base64, `504` for an unknown
    /// mechanism.
    pub(super) async fn start_auth(
        &mut self,
        mechanism: &str,
        initial: Option<&[u8]>,
    ) -> smtp::Control {
        // A new exchange starts clean, however the last one ended (a `*`
        // abort or RSET mid-exchange never reaches the policy), so a stale
        // LOGIN user name can never pair with this exchange's password.
        self.auth_exchange = None;
        // The MX never takes credentials: AUTH is a submission feature.
        if !self.mode.is_submission() {
            return smtp::Control::reject(AUTH_NOT_SUPPORTED);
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
            return smtp::Control::reject(AUTH_NOT_SUPPORTED);
        };

        // RFC 4954 §4: SASL mechanism names are case-insensitive.
        match (mechanism.to_ascii_uppercase().as_str(), initial) {
            ("PLAIN", None) => {
                self.auth_exchange = Some(AuthExchange::Plain);
                smtp::Control::challenge(b"334 \r\n")
            }
            ("PLAIN", Some(initial)) => match smtp::decode_b64(initial)
                .as_deref()
                .and_then(smtp::decode_plain)
            {
                Some((user, pass)) => self.verify_credentials(&users, &user, &pass).await,
                None => smtp::Control::reject(INVALID_BASE64),
            },
            ("LOGIN", None) => {
                self.auth_exchange = Some(AuthExchange::LoginUser);
                smtp::Control::challenge(USERNAME_PROMPT)
            }
            ("LOGIN", Some(initial)) => match smtp::decode_b64(initial) {
                Some(user) => {
                    let user = String::from_utf8_lossy(&user).into_owned();
                    self.auth_exchange = Some(AuthExchange::LoginPassword(user));
                    smtp::Control::challenge(PASSWORD_PROMPT)
                }
                None => smtp::Control::reject(INVALID_BASE64),
            },
            _ => smtp::Control::reject(b"504 5.5.4 Unrecognized authentication type\r\n"),
        }
    }

    /// Take the client's next AUTH line `line` (base64) for the exchange
    /// in progress. The exchange ends here unless another challenge is
    /// returned.
    ///
    /// Returns the next `334` challenge, the credential check's verdict,
    /// or a refusal: `501` for bad base64, a bad PLAIN response or no
    /// exchange in progress, `502` without AUTH configured.
    pub(super) async fn continue_auth(&mut self, line: &[u8]) -> smtp::Control {
        let exchange = self.auth_exchange.take();
        let Some(data) = smtp::decode_b64(line) else {
            return smtp::Control::reject(INVALID_BASE64);
        };
        let Some(users) = self.cfg.auth.clone() else {
            return smtp::Control::reject(AUTH_NOT_SUPPORTED);
        };
        match exchange {
            Some(AuthExchange::Plain) => match smtp::decode_plain(&data) {
                Some((user, pass)) => self.verify_credentials(&users, &user, &pass).await,
                None => smtp::Control::reject(b"501 5.5.2 Invalid PLAIN response\r\n"),
            },
            Some(AuthExchange::LoginUser) => {
                let user = String::from_utf8_lossy(&data).into_owned();
                self.auth_exchange = Some(AuthExchange::LoginPassword(user));
                smtp::Control::challenge(PASSWORD_PROMPT)
            }
            Some(AuthExchange::LoginPassword(user)) => {
                let pass = String::from_utf8_lossy(&data);
                self.verify_credentials(&users, &user, &pass).await
            }
            None => smtp::Control::reject(b"501 5.5.2 No authentication in progress\r\n"),
        }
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
