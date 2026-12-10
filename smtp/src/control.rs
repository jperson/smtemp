//! The policy's verdicts: [`Control`] for a command, [`DataControl`] for
//! a line of message data.

use crate::reply::{Reply, ReplyClass};
use crate::server::SmtpState;

/// What the session policy decided about a command: the reply to send to
/// the client, and whether the protocol state machine is allowed to
/// advance.
///
/// This is what makes rejections binding rather than advisory: a refused
/// HELO leaves the session in [`SmtpState::Idle`], a refused DATA leaves
/// it in [`SmtpState::Ready`], and so on — a client cannot proceed past a
/// refused command even if it ignores the reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The command succeeded (a 2xx or 3xx reply). The state machine
    /// advances where the protocol defines a transition (HELO:
    /// Idle→Ready, DATA: Ready→Data).
    Accept(Reply),
    /// Refused (a 4xx or 5xx reply; whether the client may retry is the
    /// reply's [class](Reply::class)). The state does not advance.
    Refuse(Reply),
    /// Pause the session for a transport upgrade (STARTTLS, RFC 3207): the
    /// reply is written, the read loop returns
    /// [`EndReason::TlsHandshake`](crate::EndReason::TlsHandshake), and the caller performs the TLS
    /// handshake before resuming with a fresh `run` call.
    Upgrade(Reply),
    /// Continue an interactive exchange (the AUTH PLAIN/LOGIN continuation
    /// dance, RFC 4954): the reply (a `334` challenge) is sent, the machine
    /// enters [`SmtpState::Auth`], and further lines go to
    /// [`SmtpSession::auth_line`](crate::SmtpSession::auth_line) until it returns a final verdict.
    Challenge(Reply),
    /// Refuse and end the session (a `421`, RFC 5321 §3.8): the reply is
    /// written and the connection is closed, as after QUIT. Honoured for
    /// MAIL and RCPT; elsewhere it is an ordinary refusal.
    Close(Reply),
}

impl Control {
    /// Build a [`Control::Accept`]. The reply must be a 2xx or 3xx reply
    /// (checked in debug builds).
    pub fn accept(reply: Reply) -> Self {
        debug_assert!(
            matches!(
                reply.class(),
                ReplyClass::Completed | ReplyClass::Intermediate
            ),
            "Control::accept needs a 2xx or 3xx reply, got {reply:?}"
        );
        Control::Accept(reply)
    }

    /// Build a [`Control::Refuse`]. The reply must be a 4xx or 5xx reply
    /// (checked in debug builds).
    pub fn refuse(reply: Reply) -> Self {
        debug_assert!(
            matches!(reply.class(), ReplyClass::Transient | ReplyClass::Permanent),
            "Control::refuse needs a 4xx or 5xx reply, got {reply:?}"
        );
        Control::Refuse(reply)
    }

    /// Build a [`Control::Upgrade`] (STARTTLS pause).
    pub fn upgrade(reply: Reply) -> Self {
        Control::Upgrade(reply)
    }

    /// Build a [`Control::Close`] (refuse and end the session).
    pub fn close(reply: Reply) -> Self {
        Control::Close(reply)
    }

    /// Build a [`Control::Challenge`] (AUTH continuation).
    pub fn challenge(reply: Reply) -> Self {
        Control::Challenge(reply)
    }

    /// Returns the reply to send to the client.
    pub fn reply(&self) -> &Reply {
        match self {
            Control::Accept(r)
            | Control::Refuse(r)
            | Control::Upgrade(r)
            | Control::Challenge(r)
            | Control::Close(r) => r,
        }
    }

    /// Returns the reply, consuming the control.
    pub fn into_reply(self) -> Reply {
        match self {
            Control::Accept(r)
            | Control::Refuse(r)
            | Control::Upgrade(r)
            | Control::Challenge(r)
            | Control::Close(r) => r,
        }
    }

    /// Returns the state after a MAIL or RCPT answered with this control
    /// in `Ready`: [`SmtpState::Quit`] for [`Control::Close`], otherwise
    /// `Ready`.
    pub(crate) fn next_after_envelope(&self) -> SmtpState {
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
    Abort(Reply),
}
