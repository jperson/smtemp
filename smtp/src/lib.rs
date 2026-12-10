//! SMTP wire protocol: state machine, framing, and DATA transparency.
//!
//! This crate owns *what SMTP is* (verbs, states, sequencing, line caps,
//! dot-unstuffing): [`Conversation`] drives one connection, and nothing a
//! policy implements can change how. The [`SmtpSession`] implementor owns
//! *what this server is* (policy: every reply and every accept/reject
//! decision, expressed as [`Control`] verdicts that bind the state
//! machine).
//!
//! - [`server`]: [`Conversation`], [`Limits`], the state machine
//!   ([`server::step`]) and the framing;
//! - [`reply`]: the replies the protocol sends itself, and the common
//!   positive ones;
//! - the policy side: [`SmtpSession`], [`Control`], [`DataControl`], and
//!   what a session is told about its connection ([`Connection`],
//!   [`ListenerMode`]);
//! - [`decode_b64`] and [`decode_plain`] for AUTH.

mod control;
pub mod reply;
mod sasl;
pub mod server;
mod session;

pub use control::{Control, DataControl};
pub use reply::{Reply, ReplyClass};
pub use sasl::{decode_b64, decode_plain};
pub use server::{Conversation, EndReason, Limits, SmtpState};
pub use session::{Connection, ListenerMode, SmtpSession};
