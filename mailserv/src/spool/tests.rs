use super::*;

/// A metadata record with plausible values; tests override the
/// fields they care about via struct update syntax.
/// Metadata written by an older version (verdicts as Rust variant
/// names, no `display_name_claims`, DKIM without `temporary`) still
/// loads, and is written back under the stable names.
#[test]
fn metadata_from_older_versions_loads() {
    let old = r#"{
        "queue_id": "0000000064f1.0123456789abcdef", "session_id": "s",
        "server_domain": "mail.test", "received_at": "2026-11-20T00:00:00Z",
        "peer": "192.0.2.1:25", "helo": "h.example", "mail_from": "a@b.example",
        "rcpt_to": [], "spf_result": "SoftFail", "spf_helo": "Pass",
        "dkim": [{"domain": "b.example", "selector": "s", "body_hash_ok": true,
                  "signature_ok": false, "verified": false, "error": "x"}],
        "dmarc": {"from_domain": "b.example", "policy": "Reject", "spf_aligned": false,
                  "dkim_aligned": false, "pass": false, "action": "Quarantine"},
        "authenticated": null, "tls_active": true, "message_size": 10, "encryption": null
    }"#;
    let meta: SpoolMeta = serde_json::from_str(old).unwrap();
    assert_eq!(meta.spf_result, Some(spf::SpfResult::SoftFail));
    assert_eq!(meta.spf_helo, Some(spf::SpfResult::Pass));
    assert!(!meta.dkim[0].temporary);
    assert!(meta.display_name_claims.is_empty());
    let dmarc = meta.dmarc.as_ref().unwrap();
    assert_eq!(
        (dmarc.policy, dmarc.action),
        (dmarc::DmarcPolicy::Reject, dmarc::Action::Quarantine)
    );

    let new = serde_json::to_value(&meta).unwrap();
    assert_eq!(new["spf_result"], "softfail");
    assert_eq!(new["dmarc"]["policy"], "reject");
    assert_eq!(new["dmarc"]["action"], "quarantine");
}

fn sample_meta() -> SpoolMeta {
    SpoolMeta {
        queue_id: String::new(),
        session_id: "session-1".into(),
        server_domain: "mail.test".into(),
        received_at: jiff::Timestamp::now().to_string(),
        peer: "127.0.0.1:40000".into(),
        helo: Some("client.test".into()),
        mail_from: Some("sender@example.test".into()),
        rcpt_to: vec![SpoolRcpt {
            address: "user@example.org".into(),
            mailbox: "user@example.org".into(),
            user: Some("alice".into()),
            public_key: None,
            key_generation: None,
        }],
        spf_result: Some(spf::SpfResult::Pass),
        spf_helo: None,
        dkim: Vec::new(),
        dmarc: None,
        authenticated: None,
        tls_active: false,
        message_size: 0,
        encryption: None,
        display_name_claims: Vec::new(),
        display_name_claims_truncated: None,
    }
}

/// XOR "encryption": deterministic, invertible, and obviously not
/// real — just enough to prove the spool stores ciphertext and
/// records the provider identity.
struct XorEncryptor(u8);

impl PayloadEncryptor for XorEncryptor {
    fn id(&self) -> String {
        format!("xor-{}", self.0)
    }

    fn encrypt(&self, payload: &[u8]) -> Result<Vec<u8>> {
        Ok(payload.iter().map(|b| b ^ self.0).collect())
    }
}

/// Always fails: models an unavailable key. The spool must refuse
/// the message without writing anything.
struct FailingEncryptor;

impl PayloadEncryptor for FailingEncryptor {
    fn id(&self) -> String {
        "failing".into()
    }

    fn encrypt(&self, _payload: &[u8]) -> Result<Vec<u8>> {
        Err(anyhow::anyhow!("key unavailable"))
    }
}

/// Write one record and verify the maildir-style contract: both
/// files committed under `new/`, `tmp/` empty, payload byte-exact,
/// and metadata that parses and carries the queue identity.
#[tokio::test]
async fn write_is_durable_and_complete() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), None).unwrap();

    let raw = b"Subject: test\r\n\r\nbody\r\n".to_vec();
    let StoredMessage { queue_id, payload } = spool
        .write(
            SpoolMeta {
                message_size: raw.len(),
                ..sample_meta()
            },
            raw.clone(),
        )
        .unwrap();
    assert_eq!(payload, raw, "write returns the stored bytes");

    // Both files committed under new/, nothing left in tmp/.
    let new = dir.path().join("new");
    let mut names: Vec<String> = Vec::new();
    let mut rd = tokio::fs::read_dir(&new).await.unwrap();
    while let Some(e) = rd.next_entry().await.unwrap() {
        names.push(e.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    assert_eq!(
        names,
        vec![format!("{queue_id}.eml"), format!("{queue_id}.json")]
    );
    let mut tmp_names = Vec::new();
    let mut rd = tokio::fs::read_dir(dir.path().join("tmp")).await.unwrap();
    while let Some(e) = rd.next_entry().await.unwrap() {
        tmp_names.push(e.file_name().to_string_lossy().into_owned());
    }
    assert!(tmp_names.is_empty(), "tmp/ must be empty: {tmp_names:?}");

    // Payload is byte-exact.
    let stored = tokio::fs::read(new.join(format!("{queue_id}.eml")))
        .await
        .unwrap();
    assert_eq!(stored, raw);

    // Metadata parses and carries the queue identity.
    let meta: serde_json::Value = serde_json::from_slice(
        &tokio::fs::read(new.join(format!("{queue_id}.json")))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(meta["queue_id"], queue_id.as_str());
    assert_eq!(meta["rcpt_to"][0]["address"], "user@example.org");
    assert_eq!(meta["spf_result"], "pass", "the stable name");
    assert_eq!(meta["message_size"], raw.len());
    assert!(meta["encryption"].is_null());
}

/// With an encryptor configured, the stored payload is ciphertext
/// (not the plaintext), and the metadata records the provider id
/// while `message_size` keeps the plaintext length.
#[tokio::test]
async fn payload_is_encrypted_before_write() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), Some(Arc::new(XorEncryptor(0x5a)))).unwrap();

    let raw = b"Subject: secret\r\n\r\nbody\r\n".to_vec();
    let StoredMessage { queue_id, payload } = spool
        .write(
            SpoolMeta {
                message_size: raw.len(),
                ..sample_meta()
            },
            raw.clone(),
        )
        .unwrap();

    let stored = tokio::fs::read(dir.path().join("new").join(format!("{queue_id}.eml")))
        .await
        .unwrap();
    let expected: Vec<u8> = raw.iter().map(|b| b ^ 0x5a).collect();
    assert_eq!(stored, expected, "stored bytes must be ciphertext");
    assert_ne!(stored, raw);
    assert_eq!(payload, stored, "write returns the sealed bytes it stored");

    let meta: serde_json::Value = serde_json::from_slice(
        &tokio::fs::read(dir.path().join("new").join(format!("{queue_id}.json")))
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(meta["encryption"], "xor-90");
    assert_eq!(meta["message_size"], raw.len());
}

/// A failing encryptor aborts the write before any bytes reach
/// disk: `Err` is returned and `new/` stays empty.
#[tokio::test]
async fn encryption_failure_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), Some(Arc::new(FailingEncryptor))).unwrap();

    let result = spool.write(sample_meta(), b"payload".to_vec());
    assert!(result.is_err());

    for sub in ["new", "tmp"] {
        let mut names = Vec::new();
        let mut rd = tokio::fs::read_dir(dir.path().join(sub)).await.unwrap();
        while let Some(e) = rd.next_entry().await.unwrap() {
            names.push(e.file_name().to_string_lossy().into_owned());
        }
        assert!(names.is_empty(), "{sub}/ must be empty: {names:?}");
    }
}

/// Queue IDs must never collide: they are the storage key for the
/// message pair and part of the delivery idempotency key.
#[tokio::test]
async fn queue_ids_are_unique() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), None).unwrap();
    let raw: Vec<u8> = b"payload".to_vec();
    let a = spool.write(sample_meta(), raw.clone()).unwrap().queue_id;
    let b = spool.write(sample_meta(), raw.clone()).unwrap().queue_id;
    assert_ne!(a, b);
}

/// A failure after the payload rename must not leave an orphan
/// committed payload: `rollback` removes it, so `new/` stays empty.
#[tokio::test]
async fn rollback_removes_committed_payload() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), None).unwrap();

    // Simulate the post-rename failure state directly.
    let id = "deadbeef.test".to_string();
    tokio::fs::write(dir.path().join("new").join(format!("{id}.eml")), b"x")
        .await
        .unwrap();
    spool.rollback(&id);

    let mut names = Vec::new();
    let mut rd = tokio::fs::read_dir(dir.path().join("new")).await.unwrap();
    while let Some(e) = rd.next_entry().await.unwrap() {
        names.push(e.file_name().to_string_lossy().into_owned());
    }
    assert!(names.is_empty(), "orphan payload left behind: {names:?}");
}

/// The debris sweep removes old uncommitted files (anything in tmp/,
/// `.eml`/`.attempts` without `.json` in new/), keeps committed
/// messages and dead letters, and never touches young files.
#[test]
fn sweep_removes_only_old_uncommitted_files() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), None).unwrap();
    let committed = spool
        .write(sample_meta(), b"payload".to_vec())
        .unwrap()
        .queue_id;
    let (tmp, new) = (dir.path().join("tmp"), dir.path().join("new"));
    let dead = dir.path().join("dead-letter");
    std::fs::create_dir(&dead).unwrap();
    for path in [
        tmp.join("crashed.eml"),
        tmp.join("crashed.json"),
        new.join("orphan.eml"),
        new.join("gone.attempts"),
        dead.join("kept.eml"),
    ] {
        std::fs::write(path, b"x").unwrap();
    }
    let hour = std::time::Duration::from_secs(3600);
    let now = crate::clock::unix_now();

    // Everything was just written: too young to sweep.
    assert!(spool.sweep_debris(now, hour).unwrap().is_empty());

    // Two hours later, only the debris goes.
    let mut removed: Vec<String> = spool
        .sweep_debris(now + 2 * 3600, hour)
        .unwrap()
        .iter()
        .map(|p| {
            Path::new(p)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    removed.sort();
    assert_eq!(
        removed,
        ["crashed.eml", "crashed.json", "gone.attempts", "orphan.eml"]
    );
    assert!(new.join(format!("{committed}.eml")).exists());
    assert!(new.join(format!("{committed}.json")).exists());
    assert!(dead.join("kept.eml").exists());
    assert_eq!(spool.list().unwrap().len(), 1);
}

/// `remove` (the [`SpoolWriter`] contract) tolerates unknown and
/// already-removed queue IDs: the inline fast path and the drain
/// race, and either may remove first.
#[tokio::test]
async fn remove_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let spool = DiskSpool::open(dir.path(), None).unwrap();

    // Unknown queue ID: fine.
    SpoolWriter::remove(&spool, "no-such-message").unwrap();

    // Removing twice: the second call finds nothing and still succeeds.
    let raw = b"payload".to_vec();
    let id = spool.write(sample_meta(), raw.clone()).unwrap().queue_id;
    SpoolWriter::remove(&spool, &id).unwrap();
    assert!(spool.list().unwrap().is_empty());
    SpoolWriter::remove(&spool, &id).unwrap();
}
