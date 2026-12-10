//! The session's SMTP replies, by the stage that sends them. A reply
//! names its reason, so a test or a log reader can tell two refusals with
//! the same code apart. The storage replies are in [`crate::quota`].

use smtp::Reply;

// HELO and STARTTLS.

/// RFC 5321 §4.1.1.1: the HELO/EHLO argument is not a domain or address
/// literal (it would be copied into `Received:`).
pub(crate) const BAD_HELO: Reply = Reply::new(501, "5.5.2 Invalid HELO/EHLO domain");

/// STARTTLS on a connection that is already TLS.
pub(crate) const TLS_ALREADY_ACTIVE: Reply = Reply::new(503, "5.5.1 TLS already active");

/// STARTTLS without a TLS acceptor configured (RFC 3207 §4: 454).
pub(crate) const TLS_UNAVAILABLE: Reply =
    Reply::new(454, "4.7.0 TLS not available due to local problem");

/// STARTTLS accepted: the handshake follows.
pub(crate) const TLS_READY: Reply = Reply::new(220, "2.0.0 Ready to start TLS");

// AUTH.

/// AUTH on a listener or server that doesn't offer it.
pub(crate) const AUTH_NOT_SUPPORTED: Reply = Reply::new(502, "5.5.1 Authentication not supported");

/// RFC 8310 §2: AUTH before TLS.
pub(crate) const AUTH_NEEDS_TLS: Reply = Reply::new(
    538,
    "5.7.11 Encryption required for requested authentication mechanism",
);

/// AUTH on a session that is already authenticated.
pub(crate) const ALREADY_AUTHENTICATED: Reply = Reply::new(503, "5.5.1 Already authenticated");

/// AUTH with a mechanism other than PLAIN and LOGIN.
pub(crate) const UNKNOWN_MECHANISM: Reply =
    Reply::new(504, "5.5.4 Unrecognized authentication type");

/// A client response that isn't valid base64.
pub(crate) const INVALID_BASE64: Reply = Reply::new(501, "5.5.2 Invalid base64 data");

/// A PLAIN response that isn't `authzid\0user\0password`.
pub(crate) const INVALID_PLAIN: Reply = Reply::new(501, "5.5.2 Invalid PLAIN response");

/// An AUTH continuation line with no exchange in progress.
pub(crate) const NO_AUTH_IN_PROGRESS: Reply =
    Reply::new(501, "5.5.2 No authentication in progress");

/// The PLAIN challenge: empty, for the response without an initial one.
pub(crate) const PLAIN_PROMPT: Reply = Reply::new(334, "");

/// The LOGIN prompt for the user name (base64 of `Username:`).
pub(crate) const USERNAME_PROMPT: Reply = Reply::new(334, "VXNlcm5hbWU6");

/// The LOGIN prompt for the password (base64 of `Password:`).
pub(crate) const PASSWORD_PROMPT: Reply = Reply::new(334, "UGFzc3dvcmQ6");

/// The credentials matched.
pub(crate) const AUTH_SUCCEEDED: Reply = Reply::new(235, "2.7.0 Authentication successful");

/// The credentials didn't match (RFC 4954 §6).
pub(crate) const AUTH_FAILED: Reply = Reply::new(535, "5.7.8 Authentication credentials invalid");

/// AUTH refused without checking: this session or its source IP has used
/// up its failure budget (RFC 4954 §6: temporary authentication failure).
pub(crate) const AUTH_TOO_MANY_FAILURES: Reply = Reply::new(
    454,
    "4.7.0 Too many failed authentication attempts, try again later",
);

/// AUTH refused without checking: every password-check slot stayed busy
/// for [`crate::auth::AUTH_CHECK_WAIT`] (AUDIT P9). Temporary, and counted
/// as no failure: the client should retry.
pub(crate) const AUTH_BUSY: Reply =
    Reply::new(454, "4.7.0 Authentication service busy, try again later");

// MAIL FROM.

/// `530`: a submission listener requires AUTH before MAIL FROM (RFC 4954
/// §6).
pub(crate) const AUTH_REQUIRED: Reply = Reply::new(530, "5.7.0 Authentication required");

/// Malformed address in a MAIL FROM path.
pub(crate) const BAD_ADDRESS: Reply = Reply::new(501, "5.1.7 Bad sender address syntax");

/// An authenticated user's MAIL FROM is not one their login may use
/// (`--auth-senders`; RFC 3463 5.7.1, delivery not authorized).
pub(crate) const SENDER_NOT_OWNED: Reply =
    Reply::new(553, "5.7.1 Sender address not owned by authenticated user");

/// RFC 5321 Section 4.2.3.4 / 6.2: the message exceeds the advertised size
/// limit; the rest of the transfer is discarded. Also sent at MAIL FROM
/// for a declared SIZE over it (RFC 1870).
pub(crate) const MESSAGE_TOO_BIG: Reply =
    Reply::new(552, "5.3.4 Message size exceeds fixed maximum message size");

/// RFC 7208 Section 8: the sender is not authorized to use the domain.
pub(crate) const SPF_FAILED: Reply = Reply::new(550, "5.7.23 SPF validation failed");

/// RFC 7208 Section 8: transient failure while evaluating SPF; the client
/// may retry.
pub(crate) const SPF_TEMPFAIL: Reply = Reply::new(451, "4.4.3 Temporary SPF failure");

/// RFC 7208 Section 8: the domain's SPF record is unusable.
pub(crate) const SPF_PERMERROR: Reply = Reply::new(550, "5.7.7 SPF policy error");

/// The source IP's share of DNS-backed checks stayed exhausted for the
/// whole wait ([`crate::limit::DNS_LIMIT_WAIT`]); retryable. Sent at MAIL
/// FROM and at end of data.
pub(crate) const DNS_BUSY: Reply = Reply::new(
    451,
    "4.7.0 Too many concurrent DNS checks from your address, try again later",
);

// RCPT TO.

/// RFC 5321 Section 3.3: RCPT before an accepted MAIL FROM.
pub(crate) const NEED_MAIL: Reply = Reply::new(503, "5.5.1 Error: need MAIL command");

/// `421` for a connection, or source IP, that has had too many recipients
/// refused (address probing): the session ends and the sender retries
/// later.
pub(crate) const TOO_MANY_REFUSED: Reply =
    Reply::new(421, "4.7.0 Too many refused recipients, closing connection");

/// RFC 5321 Section 4.5.3.1.8: the transaction has its
/// [`MAX_RCPT`](super::MAX_RCPT) recipients.
pub(crate) const TOO_MANY_RECIPIENTS: Reply = Reply::new(452, "4.5.3 Too many recipients");

/// Malformed or unacceptable address in a RCPT TO path (RFC 3463: 5.1.3
/// bad destination mailbox address syntax).
pub(crate) const BAD_RCPT: Reply = Reply::new(553, "5.1.3 Bad recipient address syntax");

/// The recipient's domain is not hosted here.
pub(crate) const RELAY_DENIED: Reply = Reply::new(550, "5.7.1 Relay access denied");

/// The authority refused the address. One reply for every reason, so a
/// sender can't tell an expired address from one that never existed.
pub(crate) const NO_SUCH_MAILBOX: Reply = Reply::new(550, "5.1.1 No such mailbox");

/// The authority couldn't be consulted (fail closed).
pub(crate) const AUTHORITY_UNAVAILABLE: Reply = Reply::new(
    451,
    "4.3.0 Recipient resolution unavailable, try again later",
);

/// RFC 1870 §6.1: the declared SIZE is over the recipient domain's limit.
pub(crate) const OVER_RECIPIENT_LIMIT: Reply =
    Reply::new(552, "5.3.4 Message size exceeds the recipient's limit");

/// The recipient's size limit differs from the transaction's (RFC 5321
/// §4.5.3.1.10: the sender retries it in a transaction of its own).
pub(crate) const DIFFERENT_SIZE_LIMIT: Reply = Reply::new(
    452,
    "4.5.3 Recipient has a different size limit; send it in a separate transaction",
);

/// A recipient's mailbox usage couldn't be measured for its quota check
/// (fail closed: the sender retries).
pub(crate) const MAILBOX_CHECK_FAILED: Reply =
    Reply::new(451, "4.3.0 Mailbox check failed, try again later");

// DATA and end of data.

/// RFC 5321 Section 3.3: DATA with no accepted recipients.
pub(crate) const NO_RECIPIENTS: Reply = Reply::new(503, "5.5.1 No valid recipients");

/// The header block has a bare CR (RFC 5322 §2.2: CR only occurs in
/// CRLF). Refused because parsers disagree on where such a line ends.
pub(crate) const BARE_CR_IN_HEADER: Reply =
    Reply::new(550, "5.6.0 Message header contains a bare CR");

/// The header block has more than
/// [`MAX_HEADER_FIELDS`](crate::headers::MAX_HEADER_FIELDS) fields.
/// Refused before any header is parsed, since the parsers hold an entry
/// per field.
pub(crate) const TOO_MANY_HEADER_FIELDS: Reply =
    Reply::new(552, "5.3.4 Message header has too many fields");

/// The end-of-data DNS work (DKIM key lookups plus the DMARC policy
/// fetch) didn't finish within
/// [`END_OF_DATA_DNS_DEADLINE`](super::END_OF_DATA_DNS_DEADLINE);
/// retryable.
pub(crate) const EOD_DNS_TIMEOUT: Reply = Reply::new(
    451,
    "4.4.3 Message checks timed out waiting for DNS, try again later",
);

/// The DKIM verification task failed (it panicked): nothing was decided,
/// so the sender retries.
pub(crate) const DKIM_CHECK_FAILED: Reply =
    Reply::new(451, "4.3.0 Message checks failed, try again later");

/// RFC 7489 §6.6.1: no `From:` header, several, or one whose domain can't
/// be read.
pub(crate) const FROM_MISSING: Reply = Reply::new(
    550,
    "5.7.1 Message rejected: missing or malformed From header",
);

/// An authenticated user's message has a `From:` author (or `Sender:`,
/// `Resent-*` identity) their login may not use (RFC 3463 5.7.1).
pub(crate) const FROM_NOT_OWNED: Reply =
    Reply::new(550, "5.7.1 From address not owned by authenticated user");

/// The DMARC policy lookup failed (SERVFAIL, query timeout): deferred,
/// never treated as "no policy".
pub(crate) const DMARC_TEMPFAIL: Reply = Reply::new(
    451,
    "4.4.3 Temporary failure looking up the sender's DMARC policy, try again later",
);

/// The From domain's DMARC policy is `reject` and the message failed it.
pub(crate) const DMARC_REJECTED: Reply = Reply::new(
    550,
    "5.7.1 This message does not comply with the required DMARC policy",
);

/// The spool write failed: refuse temporarily, so the sender retries.
pub(crate) const QUEUEING_FAILED: Reply =
    Reply::new(451, "4.3.0 Error: queueing failed, try again later");
