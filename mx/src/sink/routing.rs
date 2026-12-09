//! [`RoutingSink`]: a sink per mailbox domain, so different hosted
//! domains can store their mail in different places.

use std::collections::HashMap;
use std::sync::Arc;

use super::{DeliverySink, SinkFuture};
use crate::address::split_address;
use crate::spool::SpoolRcpt;

/// Delivers each copy through the sink set up for its routing mailbox's
/// domain, and through `default` for every other domain. The domain is
/// the routing mailbox's (`rcpt.mailbox`, after the authority's mapping),
/// not the envelope address's, so a copy and its quota check
/// ([`DeliverySink::usage`]) always go to the same sink. Domains match
/// case-insensitively and exactly: a route for `example.org` doesn't
/// cover `sub.example.org`.
///
/// ```
/// # use std::sync::Arc;
/// # use mx::sink::{DeliverySink, MaildirSink, RoutingSink};
/// # let dir = std::env::temp_dir();
/// let local: Arc<dyn DeliverySink> = Arc::new(MaildirSink::open(dir.join("maildir"))?);
/// let archive: Arc<dyn DeliverySink> = Arc::new(MaildirSink::open(dir.join("archive"))?);
/// let sink = RoutingSink::new(local).route("archive.example", archive);
/// # Ok::<(), anyhow::Error>(())
/// ```
pub struct RoutingSink {
    /// Lowercased mailbox domain → its sink.
    routes: HashMap<String, Arc<dyn DeliverySink>>,
    /// The sink for every domain without a route.
    default: Arc<dyn DeliverySink>,
}

impl RoutingSink {
    /// A sink that sends every domain to `default` until routes are added.
    pub fn new(default: Arc<dyn DeliverySink>) -> Self {
        RoutingSink {
            routes: HashMap::new(),
            default,
        }
    }

    /// Send the mail of mailboxes in `domain` to `sink`. A later route for
    /// the same domain replaces the earlier one.
    #[must_use]
    pub fn route(mut self, domain: impl Into<String>, sink: Arc<dyn DeliverySink>) -> Self {
        self.routes.insert(domain.into().to_ascii_lowercase(), sink);
        self
    }

    /// The sink for the routing mailbox `mailbox` (`local@domain`): its
    /// domain's route, or the default. A mailbox without an `@` goes to
    /// the default, which reports it as malformed.
    fn sink_for(&self, mailbox: &str) -> &dyn DeliverySink {
        split_address(mailbox)
            .and_then(|(_, domain)| self.routes.get(&domain.to_ascii_lowercase()))
            .unwrap_or(&self.default)
            .as_ref()
    }
}

impl DeliverySink for RoutingSink {
    fn name(&self) -> &str {
        "routing"
    }

    fn deliver<'a>(
        &'a self,
        rcpt: &'a SpoolRcpt,
        queue_id: &'a str,
        message: Arc<[u8]>,
    ) -> SinkFuture<'a, ()> {
        self.sink_for(&rcpt.mailbox)
            .deliver(rcpt, queue_id, message)
    }

    fn usage<'a>(&'a self, mailbox: &'a str) -> SinkFuture<'a, u64> {
        self.sink_for(mailbox).usage(mailbox)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A sink that records the mailboxes it was asked about and reports
    /// `usage` as its fixed size.
    struct Recording {
        /// Mailboxes delivered to or measured, in order.
        seen: Mutex<Vec<String>>,
        /// What `usage` returns.
        size: u64,
    }

    impl Recording {
        fn new(size: u64) -> Arc<Self> {
            Arc::new(Recording {
                seen: Mutex::new(Vec::new()),
                size,
            })
        }

        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    impl DeliverySink for Recording {
        fn name(&self) -> &str {
            "recording"
        }

        fn deliver<'a>(
            &'a self,
            rcpt: &'a SpoolRcpt,
            _queue_id: &'a str,
            _message: Arc<[u8]>,
        ) -> SinkFuture<'a, ()> {
            self.seen.lock().unwrap().push(rcpt.mailbox.clone());
            Box::pin(async { Ok(()) })
        }

        fn usage<'a>(&'a self, mailbox: &'a str) -> SinkFuture<'a, u64> {
            self.seen.lock().unwrap().push(mailbox.to_owned());
            let size = self.size;
            Box::pin(async move { Ok(size) })
        }
    }

    fn rcpt(address: &str, mailbox: &str) -> SpoolRcpt {
        SpoolRcpt {
            address: address.into(),
            mailbox: mailbox.into(),
            user: None,
            public_key: None,
            key_generation: None,
        }
    }

    /// Copies and quota checks go to the routing mailbox's domain's sink
    /// (matched without regard to case), everything else to the default;
    /// the envelope address plays no part.
    #[tokio::test]
    async fn routes_by_the_mailbox_domain() {
        let (default, archive) = (Recording::new(1), Recording::new(2));
        let sink = RoutingSink::new(default.clone()).route("Archive.Example", archive.clone());
        let message: Arc<[u8]> = Arc::from(&b"msg"[..]);

        for (address, mailbox) in [
            ("a@archive.example", "a@archive.example"),
            ("b@other.example", "b@ARCHIVE.example"),
            ("c@archive.example", "c@other.example"),
            ("d@sub.archive.example", "d@sub.archive.example"),
        ] {
            sink.deliver(&rcpt(address, mailbox), "q-1", Arc::clone(&message))
                .await
                .unwrap();
        }
        assert_eq!(archive.seen(), ["a@archive.example", "b@ARCHIVE.example"]);
        assert_eq!(default.seen(), ["c@other.example", "d@sub.archive.example"]);

        assert_eq!(sink.usage("x@archive.example").await.unwrap(), 2);
        assert_eq!(sink.usage("x@other.example").await.unwrap(), 1);
        assert_eq!(
            sink.usage("no-domain").await.unwrap(),
            1,
            "the default decides"
        );
    }
}
