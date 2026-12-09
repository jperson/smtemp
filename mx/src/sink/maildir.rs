//! [`MaildirSink`]: delivery into one maildir per routing mailbox, and
//! the hourly sweep of its crash debris.

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{DeliverySink, SinkFuture, on_blocking_pool};
use crate::address::split_address;
use crate::fsutil::DEBRIS_MIN_AGE;
use crate::spool::SpoolRcpt;

/// How long a measured mailbox size is trusted before the maildir is
/// scanned again. Deliveries through the sink update the cached value, so
/// the lag only affects mail removed from (or added to) the maildir by
/// something else.
const USAGE_CACHE_TTL: Duration = Duration::from_secs(60);

/// The most mailboxes whose sizes are cached; past this, expired entries
/// are dropped (and, if still full, all of them).
const USAGE_CACHE_ENTRIES: usize = 10_000;

/// Maildir delivery: one maildir per routing mailbox, under
/// `{root}/{domain}/{local}/` (both lowercased). Each copy is written to
/// `tmp/`, fsynced, and hard-linked into `new/` as
/// `{queue_id}.{envelope-address tag}.eml` (see `address_tag`), so the file name
/// records which address the copy was for; the sink creates `tmp/` and
/// `new/` on first delivery.
#[derive(Debug, Clone)]
pub struct MaildirSink {
    /// Directory holding the per-domain maildir trees.
    root: PathBuf,
    /// Measured mailbox sizes: maildir path → (when measured, bytes).
    usage: Arc<Mutex<HashMap<PathBuf, (Instant, u64)>>>,
}

impl MaildirSink {
    /// Open (creating if needed) the maildir root directory `root`.
    ///
    /// Returns the ready-to-use sink.
    ///
    /// # Errors
    ///
    /// The root cannot be created; the server should refuse to start
    /// rather than accept mail it cannot deliver.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        crate::fsutil::create_private_dir_all(&root)
            .with_context(|| format!("cannot create maildir root {}", root.display()))?;
        Ok(MaildirSink {
            root,
            usage: Arc::default(),
        })
    }

    /// Returns the bytes in the `new/` and `cur/` files of `maildir`
    /// (0 for a maildir that doesn't exist yet).
    ///
    /// # Errors
    ///
    /// A directory or file can't be read.
    fn scan(maildir: &Path) -> Result<u64> {
        let mut total = 0u64;
        for sub in ["new", "cur"] {
            let dir = maildir.join(sub);
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e).with_context(|| format!("cannot read {}", dir.display())),
            };
            for entry in entries {
                let meta = entry
                    .and_then(|e| e.metadata())
                    .with_context(|| format!("cannot measure {}", dir.display()))?;
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        Ok(total)
    }
}

impl DeliverySink for MaildirSink {
    fn name(&self) -> &str {
        "maildir"
    }

    fn deliver<'a>(
        &'a self,
        rcpt: &'a SpoolRcpt,
        queue_id: &'a str,
        message: Arc<[u8]>,
    ) -> SinkFuture<'a, ()> {
        let (sink, rcpt, queue_id) = (self.clone(), rcpt.clone(), queue_id.to_owned());
        Box::pin(on_blocking_pool(move || {
            sink.deliver_blocking(&rcpt, &queue_id, &message)
        }))
    }

    fn usage<'a>(&'a self, mailbox: &'a str) -> SinkFuture<'a, u64> {
        let (sink, mailbox) = (self.clone(), mailbox.to_owned());
        Box::pin(on_blocking_pool(move || sink.usage_blocking(&mailbox)))
    }
}

impl MaildirSink {
    /// [`DeliverySink::deliver`], blocking: write the copy and commit it
    /// (see the type's documentation). Idempotent per (envelope address,
    /// `queue_id`).
    ///
    /// # Errors
    ///
    /// The mailbox is malformed, or a write, link or sync fails.
    pub fn deliver_blocking(&self, rcpt: &SpoolRcpt, queue_id: &str, message: &[u8]) -> Result<()> {
        let mailbox = &rcpt.mailbox;
        let (local, domain) = split_recipient(mailbox)
            .with_context(|| format!("cannot deliver to malformed mailbox {mailbox:?}"))?;
        let maildir = self.root.join(&domain).join(&local);
        let tmp = maildir.join("tmp");
        let new = maildir.join("new");
        crate::fsutil::create_private_dir_all(&tmp)
            .with_context(|| format!("cannot create maildir {}", maildir.display()))?;
        crate::fsutil::create_private_dir_all(&new)
            .with_context(|| format!("cannot create maildir {}", maildir.display()))?;

        // Idempotency is per (envelope address, queue_id), case-insensitive
        // like recipient lookup, so the tag is the lowercased envelope
        // address. Under catch-all that differs from the mailbox, and each
        // address gets its own copy: the tag is injective, so two
        // addresses never share a file name.
        let filename = format!(
            "{queue_id}.{}.eml",
            address_tag(&rcpt.address.to_ascii_lowercase())
        );
        let target = new.join(&filename);

        // An existing delivery of this pair is success, not an error — the
        // drain loop and the inline fast path may both attempt the same
        // copy.
        if target.exists() {
            return Ok(());
        }

        // A staging name of this attempt's own, so two attempts racing
        // past the check above never write the same `tmp/` file. The
        // commit is a hard link (the maildir convention), which fails
        // with `EEXIST` instead of replacing: exactly one attempt creates
        // the target, and only that one counts the copy in the cached
        // size. The other found the copy already delivered (identical
        // bytes), which is success, as above.
        let staged = tmp.join(format!("{filename}.{}", uuid::Uuid::new_v4().simple()));
        if let Err(e) = crate::fsutil::write_durable(&staged, message) {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
        let created = match std::fs::hard_link(&staged, &target) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => {
                let _ = std::fs::remove_file(&staged);
                return Err(e)
                    .with_context(|| format!("cannot commit delivery to {}", target.display()));
            }
        };
        // The staged name is only a second link to the delivered file (or
        // an unused copy); a leftover is swept as debris.
        let _ = std::fs::remove_file(&staged);
        // Make the link itself durable: without this a power cut can lose
        // the new directory entry after the message was dequeued. Done on
        // both paths, so an attempt that lost the race doesn't report
        // success before the winner's entry is durable. A failure is a
        // failed delivery: the message stays queued, and the retry finds
        // the file if it did survive (idempotent).
        std::fs::File::open(&new)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("cannot sync maildir {}", new.display()))?;
        // Keep a cached size current, so a burst of deliveries is counted
        // before the next scan; only by the attempt that created the copy.
        if created {
            let mut cache = crate::locks::lock(&self.usage);
            if let Some((_, bytes)) = cache.get_mut(&maildir) {
                *bytes = bytes.saturating_add(message.len() as u64);
            }
        }
        Ok(())
    }

    /// Remove crash debris: files in a maildir's `tmp/` (copies a
    /// delivery started but never linked into `new/`) older than
    /// `min_age` at `now` (Unix seconds). Blocking, and possibly slow (it
    /// walks every mailbox), so it runs hourly ([`spawn_debris_sweep`]).
    ///
    /// Returns the files removed, for the log.
    ///
    /// # Errors
    ///
    /// A directory can't be listed or a file can't be removed.
    pub fn sweep_debris(&self, now: u64, min_age: Duration) -> Result<Vec<String>> {
        // {root}/{domain}/{local}/tmp/*: a file there is a copy whose
        // link into new/ never happened (or a staged name left beside a
        // delivered copy, which removing leaves in place). Live deliveries are seconds
        // old; `min_age` keeps them safe.
        let mut removed = Vec::new();
        let list = |dir: &Path| -> Result<Vec<PathBuf>> {
            match std::fs::read_dir(dir) {
                Ok(entries) => entries
                    .map(|e| e.map(|e| e.path()))
                    .collect::<std::io::Result<Vec<_>>>()
                    .with_context(|| format!("cannot list {}", dir.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(e).with_context(|| format!("cannot list {}", dir.display())),
            }
        };
        for domain in list(&self.root)?.into_iter().filter(|p| p.is_dir()) {
            for mailbox in list(&domain)?.into_iter().filter(|p| p.is_dir()) {
                for file in list(&mailbox.join("tmp"))? {
                    let old = crate::fsutil::changed_at(&file)
                        .is_some_and(|at| now.saturating_sub(at) >= min_age.as_secs());
                    if !old || !file.is_file() {
                        continue;
                    }
                    match std::fs::remove_file(&file) {
                        Ok(()) => removed.push(file.display().to_string()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => {
                            return Err(e)
                                .with_context(|| format!("cannot remove {}", file.display()));
                        }
                    }
                }
            }
        }
        Ok(removed)
    }

    /// [`DeliverySink::usage`], blocking: the cached size, or a scan of
    /// the mailbox's maildir.
    ///
    /// # Errors
    ///
    /// The mailbox is malformed, or its maildir can't be scanned.
    pub fn usage_blocking(&self, mailbox: &str) -> Result<u64> {
        let (local, domain) = split_recipient(mailbox)
            .with_context(|| format!("cannot measure malformed mailbox {mailbox:?}"))?;
        let maildir = self.root.join(&domain).join(&local);
        let now = Instant::now();
        {
            let cache = crate::locks::lock(&self.usage);
            if let Some(&(at, bytes)) = cache.get(&maildir)
                && now.duration_since(at) < USAGE_CACHE_TTL
            {
                return Ok(bytes);
            }
        }
        // Scan without holding the lock; a delivery racing the scan is
        // counted by the next one.
        let bytes = Self::scan(&maildir)?;
        let mut cache = crate::locks::lock(&self.usage);
        if cache.len() >= USAGE_CACHE_ENTRIES {
            cache.retain(|_, (at, _)| now.duration_since(*at) < USAGE_CACHE_TTL);
            if cache.len() >= USAGE_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(maildir, (now, bytes));
        Ok(bytes)
    }
}

/// Split `recipient` at its last `@` into `(local-part, domain)`, both
/// ASCII-lowercased, and validate both as filesystem-safe path
/// components.
///
/// The components become maildir directory names under the sink root,
/// so each must be a single safe component: non-empty, at most 128
/// bytes, no leading dot, no `..` run, and only dot-atom characters
/// other than `/`.
///
/// # Errors
///
/// No `@`, or a component that fails the checks above (anything that
/// could escape the maildir root). The caller treats that as a failed
/// delivery (the message stays queued), never as a path to honor.
fn split_recipient(recipient: &str) -> Result<(String, String)> {
    let (local, domain) = split_address(recipient)
        .ok_or_else(|| anyhow::anyhow!("no '@' in recipient {recipient:?}"))?;
    let local = local.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    // Both components must be a single path segment: never empty, no
    // leading dot (so never `.` or `..`), no `..` run, and only the
    // mailbox-safe set the session enforces for local-parts at RCPT time
    // (`address::is_mailbox_safe`, the one definition of it).
    let safe = crate::address::is_mailbox_safe;
    for component in [&local, &domain] {
        if component.is_empty()
            || component.len() > 128
            || component.starts_with('.')
            || component.contains("..")
            || !component.bytes().all(safe)
        {
            return Err(anyhow::anyhow!(
                "unsafe mailbox path component in {recipient:?}"
            ));
        }
    }
    Ok((local, domain))
}

/// The longest [`address_tag`] before it falls back to a hash, so that
/// `{queue id}.{tag}.eml` stays well under a file name's 255 bytes.
const MAX_TAG_LEN: usize = 160;

/// Returns a filesystem-safe tag for the (lowercased) envelope address
/// `recipient` in maildir file names. It is injective: distinct addresses
/// always get distinct tags, or two copies of a message would share one
/// file and all but one would be lost.
///
/// ASCII letters, digits, `.` and `-` are kept, the `@` becomes `_`, and
/// every other byte (`_` and `%` included) becomes `%XX`. So
/// `user@example.org` is `user_example.org`, as it always was, while
/// `a+b@x` (`a%2bb_x`) and `a_b@x` (`a%5fb_x`) no longer collide. A tag
/// that would be longer than [`MAX_TAG_LEN`] is cut and ends in `~` and
/// a SHA-256 prefix of the whole address instead (`~` is always escaped
/// otherwise, so the two forms can't meet).
fn address_tag(recipient: &str) -> String {
    use std::fmt::Write as _;
    let (local, domain) = split_address(recipient).unwrap_or((recipient, ""));
    let mut tag = String::with_capacity(recipient.len());
    let escape = |part: &str, tag: &mut String| {
        for b in part.bytes() {
            if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' {
                tag.push(b as char);
            } else {
                let _ = write!(tag, "%{b:02x}");
            }
        }
    };
    escape(local, &mut tag);
    if recipient.contains('@') {
        tag.push('_');
        escape(domain, &mut tag);
    }
    if tag.len() <= MAX_TAG_LEN {
        return tag;
    }
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(recipient.as_bytes());
    let mut cut = MAX_TAG_LEN - 33;
    while !tag.is_char_boundary(cut) {
        cut -= 1;
    }
    tag.truncate(cut);
    tag.push('~');
    for b in &digest[..16] {
        let _ = write!(tag, "{b:02x}");
    }
    tag
}

/// Sweep crash debris older than [`DEBRIS_MIN_AGE`] from the maildirs of
/// `sink` at `now` (Unix seconds; see [`MaildirSink::sweep_debris`]),
/// logging each removal at `warn` and a failure without propagating it.
/// Blocking.
///
/// Returns how many files were removed.
fn sweep_sink_debris(sink: &MaildirSink, now: u64) -> usize {
    match sink.sweep_debris(now, DEBRIS_MIN_AGE) {
        Ok(removed) => {
            for item in &removed {
                tracing::warn!(file = %item, "removed uncommitted delivery file (crash debris)");
            }
            removed.len()
        }
        Err(e) => {
            tracing::warn!(error = %format!("{e:#}"), "delivery debris sweep failed");
            0
        }
    }
}

/// How often [`spawn_debris_sweep`] sweeps the maildirs: hourly (it walks
/// every mailbox).
const SINK_SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Sweep the crash debris from `sink`'s maildirs at startup and then
/// hourly (see [`MaildirSink::sweep_debris`]; each removal is logged at
/// `warn`), on the blocking pool, as a task on the current runtime.
pub fn spawn_debris_sweep(sink: Arc<MaildirSink>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(SINK_SWEEP_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let sink = Arc::clone(&sink);
            let swept = tokio::task::spawn_blocking(move || {
                sweep_sink_debris(&sink, crate::clock::unix_now())
            })
            .await;
            if let Err(e) = swept {
                tracing::warn!(error = %e, "delivery debris sweep panicked");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An envelope recipient `address` routed to `mailbox`.
    fn rcpt(address: &str, mailbox: &str) -> SpoolRcpt {
        SpoolRcpt {
            address: address.into(),
            mailbox: mailbox.into(),
            user: None,
            public_key: None,
            key_generation: None,
        }
    }

    /// The maildir sink writes one copy per envelope address into the
    /// routing mailbox's {root}/{domain}/{local}/new, named after the
    /// address; redelivery of the same (address, queue_id) is idempotent,
    /// case-insensitively, and the bytes are stored verbatim.
    #[tokio::test]
    async fn maildir_delivery_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();

        let message = b"Return-Path: <s@x.test>\r\nReceived: ...\r\nSubject: hi\r\n".to_vec();
        let user = rcpt("User@Example.ORG", "User@Example.ORG");
        sink.deliver_blocking(&user, "q-1", &message).unwrap();

        let delivered = dir
            .path()
            .join("example.org/user/new/q-1.user_example.org.eml");
        assert_eq!(std::fs::read(&delivered).unwrap(), message);

        // Redelivery (crash recovery, drain race) does not duplicate.
        let lower = rcpt("user@example.org", "user@example.org");
        sink.deliver_blocking(&lower, "q-1", &message).unwrap();
        let mut names = Vec::new();
        let mut rd = tokio::fs::read_dir(delivered.parent().unwrap())
            .await
            .unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        assert_eq!(names, vec!["q-1.user_example.org.eml"]);
    }

    /// Two catch-all addresses routed to one inbox get one copy each,
    /// told apart by the envelope address in the file name.
    #[tokio::test]
    async fn catch_all_addresses_get_separate_copies() {
        catch_all_copies().await;
    }

    /// `usage` measures a mailbox's `new/` and `cur/` files (0 before the
    /// first delivery), serves the cached value while fresh, counts
    /// deliveries through the sink right away, and refuses a malformed
    /// mailbox name.
    #[test]
    fn maildir_usage_is_measured_and_tracked() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();
        let mailbox = "user@example.org";
        assert_eq!(sink.usage_blocking(mailbox).unwrap(), 0);

        sink.deliver_blocking(&rcpt(mailbox, mailbox), "q-1", &[b'x'; 100])
            .unwrap();
        assert_eq!(
            sink.usage_blocking(mailbox).unwrap(),
            100,
            "counted through the cache"
        );

        // A file added behind the sink's back (another tool, cur/) is
        // seen once the cached value expires, not before.
        let cur = dir.path().join("example.org/user/cur");
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(cur.join("read.eml"), [b'y'; 50]).unwrap();
        assert_eq!(sink.usage_blocking(mailbox).unwrap(), 100, "cached");
        let fresh = MaildirSink::open(dir.path()).unwrap();
        assert_eq!(
            fresh.usage_blocking(mailbox).unwrap(),
            150,
            "a scan sees new/ and cur/"
        );

        assert!(sink.usage_blocking("../etc@example.org").is_err());
    }

    /// The maildir sweep removes `tmp/` files old enough to be crash
    /// leftovers, and nothing else: not a fresh `tmp/` file (a delivery in
    /// progress), not delivered mail in `new/`.
    #[test]
    fn maildir_sweep_removes_only_old_tmp_files() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();
        sink.deliver_blocking(
            &rcpt("user@example.org", "user@example.org"),
            "q-1",
            b"mail",
        )
        .unwrap();
        let tmp = dir.path().join("example.org/user/tmp");
        std::fs::write(tmp.join("q-2.partial.eml"), b"half").unwrap();
        let now = crate::clock::unix_now();

        assert!(
            sink.sweep_debris(now, DEBRIS_MIN_AGE).unwrap().is_empty(),
            "too fresh"
        );
        let removed = sink.sweep_debris(now + 2 * 3600, DEBRIS_MIN_AGE).unwrap();
        assert_eq!(removed.len(), 1, "{removed:?}");
        assert!(removed[0].ends_with("q-2.partial.eml"));
        assert!(
            dir.path()
                .join("example.org/user/new/q-1.user_example.org.eml")
                .exists()
        );

        let empty = MaildirSink::open(dir.path().join("nothing-yet")).unwrap();
        assert!(empty.sweep_debris(now, DEBRIS_MIN_AGE).unwrap().is_empty());
    }

    /// Envelope addresses that differ only in punctuation get their own
    /// copies in one catch-all inbox (a lossy tag mapped `a+b`, `a_b`,
    /// `a*b`, `a=b` and `a~b` to one file, and four copies were lost).
    #[test]
    fn punctuation_variants_get_separate_copies() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();
        let addresses = [
            "a+b@catch.example",
            "a_b@catch.example",
            "a*b@catch.example",
            "a=b@catch.example",
            "a~b@catch.example",
            "a%5fb@catch.example",
            "a%b@catch.example",
        ];
        for address in addresses {
            sink.deliver_blocking(
                &rcpt(address, "inbox@catch.example"),
                "q-1",
                address.as_bytes(),
            )
            .unwrap();
        }
        let new = dir.path().join("catch.example/inbox/new");
        let names: Vec<_> = std::fs::read_dir(&new).unwrap().collect();
        assert_eq!(names.len(), addresses.len());
        for address in addresses {
            let file = new.join(format!("q-1.{}.eml", address_tag(address)));
            assert_eq!(std::fs::read(file).unwrap(), address.as_bytes());
        }
    }

    /// The tag keeps plain addresses as they always were, escapes the
    /// rest injectively, and stays short for the longest addresses.
    #[test]
    fn address_tags() {
        assert_eq!(address_tag("user@example.org"), "user_example.org");
        assert_eq!(address_tag("a+b@x"), "a%2bb_x");
        assert_eq!(address_tag("a_b@x"), "a%5fb_x");
        assert_eq!(address_tag("a%5fb@x"), "a%255fb_x");
        assert_eq!(address_tag("a~b@x"), "a%7eb_x");
        let long_a = format!("{}@{}.example", "a".repeat(64), "d".repeat(200));
        let long_b = format!("{}@{}.example", "a".repeat(64), "d".repeat(201));
        let (ta, tb) = (address_tag(&long_a), address_tag(&long_b));
        assert!(ta.len() <= MAX_TAG_LEN && tb.len() <= MAX_TAG_LEN);
        assert_ne!(ta, tb);
        assert!(ta.contains('~'));
        // The escaped form is at its longest for a 64-octet local-part of
        // escaped bytes; it still fits a file name with the queue ID.
        let escaped = format!("{}@x.example", "+".repeat(64));
        assert!(address_tag(&escaped).len() <= MAX_TAG_LEN);
    }

    /// The fast path and the drain delivering the same copy at once both
    /// succeed and leave exactly one file, with nothing left in `tmp/`.
    #[test]
    fn racing_deliveries_of_one_copy() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();
        let message = vec![b'm'; 256 * 1024];
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        sink.deliver_blocking(
                            &rcpt("u@example.org", "u@example.org"),
                            "q-1",
                            &message,
                        )
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap().unwrap();
            }
        });
        let mailbox = dir.path().join("example.org/u");
        assert_eq!(std::fs::read_dir(mailbox.join("new")).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(mailbox.join("tmp")).unwrap().count(), 0);
        assert_eq!(
            std::fs::read(mailbox.join("new/q-1.u_example.org.eml")).unwrap(),
            message
        );
    }

    /// Racing attempts of one copy both succeed (see above), but the cached
    /// mailbox size must count the copy once: every attempt that renamed its
    /// staging file adds `message.len()` to the cache, so a burst inflates
    /// the reading and the next quota check can defer a message that fits.
    #[test]
    fn racing_deliveries_count_the_copy_once() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();
        let mailbox = "u@example.org";
        let message = vec![b'm'; 256 * 1024];
        // A quota check populates the cache; deliveries keep it current.
        let before = sink.usage_blocking(mailbox).unwrap();
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        sink.deliver_blocking(&rcpt("u@example.org", mailbox), "q-1", &message)
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap().unwrap();
            }
        });
        let new = dir.path().join("example.org/u/new");
        let on_disk: u64 = std::fs::read_dir(&new)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum();
        assert_eq!(on_disk, message.len() as u64);
        assert_eq!(
            sink.usage_blocking(mailbox).unwrap(),
            before + on_disk,
            "the cached size counts the copy once, not once per attempt"
        );
    }

    async fn catch_all_copies() {
        let dir = tempfile::tempdir().unwrap();
        let sink = MaildirSink::open(dir.path()).unwrap();
        for address in ["a@catch.example", "b@catch.example"] {
            sink.deliver_blocking(&rcpt(address, "inbox@catch.example"), "q-1", b"msg")
                .unwrap();
        }
        let mut names: Vec<String> = std::fs::read_dir(dir.path().join("catch.example/inbox/new"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["q-1.a_catch.example.eml", "q-1.b_catch.example.eml"]
        );
    }
}
