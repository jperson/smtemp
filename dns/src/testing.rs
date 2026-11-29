//! Test support: a local DNS-over-TLS resolver, so tests that need DNS
//! never touch the network.
//!
//! Enabled by the `test-util` feature (other crates' dev-dependencies)
//! and always in this crate's own tests. Not for production use: the
//! server trusts any query and panics on setup failure.
//!
//! ```text
//! let mock = MockDot::spawn(|q| match q.record_type {
//!     16 => MockAnswer::txt("v=spf1 -all"),
//!     _ => MockAnswer::Rcode(3),
//! })
//! .await;
//! let client = mock.client(Duration::from_secs(5));
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};

use crate::DnsClient;
use crate::proto::{DnsMessage, DnsQuestion, DnsResourceRecord, QType};

/// A TLS acceptor for a fresh self-signed certificate valid for
/// `127.0.0.1`, and that certificate (for the client's trust store).
///
/// # Panics
///
/// If certificate generation or the rustls configuration fails.
pub fn self_signed_acceptor() -> (TlsAcceptor, CertificateDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
        .expect("generate a self-signed certificate");
    let cert_der = cert.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key)
        .expect("a valid server certificate");
    (TlsAcceptor::from(Arc::new(config)), cert_der)
}

/// A client configuration that trusts only `cert`.
///
/// # Panics
///
/// If `cert` can't be added to a root store.
pub fn client_config_trusting(cert: &CertificateDer<'static>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(cert.clone())
        .expect("a valid self-signed certificate");
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// How a [`MockDot`] answers one query.
#[derive(Debug, Clone)]
pub enum MockAnswer {
    /// A reply with this rcode and no records (0: an empty NOERROR,
    /// 2: SERVFAIL, 3: NXDOMAIN).
    Rcode(u8),
    /// A NOERROR reply with these answer records, each `(type, data)`.
    Records(Vec<(u16, QType)>),
    /// No reply at all (an upstream that never responds).
    Silent,
}

impl MockAnswer {
    /// A NOERROR reply with one TXT record holding `text`.
    pub fn txt(text: impl Into<String>) -> Self {
        MockAnswer::Records(vec![(16, QType::TXT(text.into()))])
    }

    /// A NOERROR reply with one A record for `ip`.
    pub fn a(ip: Ipv4Addr) -> Self {
        MockAnswer::Records(vec![(1, QType::A(ip))])
    }
}

/// A running local DNS-over-TLS resolver. It lives until the runtime
/// shuts down.
pub struct MockDot {
    /// The address it listens on.
    pub addr: SocketAddr,
    /// Its self-signed certificate.
    pub cert: CertificateDer<'static>,
    /// Connections accepted so far.
    pub connections: Arc<AtomicU32>,
    /// Queries received so far (answered or not).
    pub queries: Arc<AtomicU32>,
}

impl MockDot {
    /// Start a resolver that answers each query with `answer(question)`.
    pub async fn spawn(
        answer: impl Fn(&DnsQuestion) -> MockAnswer + Send + Sync + 'static,
    ) -> Self {
        Self::spawn_with(answer, None).await
    }

    /// Like [`MockDot::spawn`], but each connection is closed after
    /// answering `close_after` queries (as an idle timeout or a restart
    /// would), so tests can check that the client reconnects.
    ///
    /// # Panics
    ///
    /// If the local listener can't be bound.
    pub async fn spawn_with(
        answer: impl Fn(&DnsQuestion) -> MockAnswer + Send + Sync + 'static,
        close_after: Option<u32>,
    ) -> Self {
        let (acceptor, cert) = self_signed_acceptor();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a local port");
        let addr = listener.local_addr().expect("a bound address");
        let connections = Arc::new(AtomicU32::new(0));
        let queries = Arc::new(AtomicU32::new(0));
        let answer = Arc::new(answer);

        let (conns, served) = (Arc::clone(&connections), Arc::clone(&queries));
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                conns.fetch_add(1, Ordering::SeqCst);
                let (acceptor, answer, served) =
                    (acceptor.clone(), Arc::clone(&answer), Arc::clone(&served));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(sock).await else {
                        return;
                    };
                    let mut on_this_connection = 0u32;
                    while let Ok(len) = tls.read_u16().await {
                        if len == 0 {
                            return;
                        }
                        let mut buf = vec![0; usize::from(len)];
                        if tls.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        let Ok((_, query)) = DnsMessage::from_bytes(&buf) else {
                            return;
                        };
                        let Some(question) = query.questions.first().cloned() else {
                            return;
                        };
                        served.fetch_add(1, Ordering::SeqCst);
                        let mut resp =
                            DnsMessage::new(query.header.transaction_id, query.questions.clone());
                        resp.header.qr = 1;
                        match answer(&question) {
                            MockAnswer::Silent => continue,
                            MockAnswer::Rcode(rcode) => resp.header.rcode = rcode,
                            MockAnswer::Records(records) => {
                                for (record_type, rdata) in records {
                                    resp.answers.push(DnsResourceRecord {
                                        name: question.name.clone(),
                                        record_type,
                                        record_class: 1,
                                        ttl: 60,
                                        rdlength: 0,
                                        rdata,
                                    });
                                }
                            }
                        }
                        let Ok(bytes) = resp.to_vec() else { return };
                        let Ok(frame_len) = u16::try_from(bytes.len()) else {
                            return;
                        };
                        if tls.write_u16(frame_len).await.is_err()
                            || tls.write_all(&bytes).await.is_err()
                        {
                            return;
                        }
                        on_this_connection += 1;
                        if close_after.is_some_and(|n| on_this_connection >= n) {
                            return;
                        }
                    }
                });
            }
        });

        MockDot {
            addr,
            cert,
            connections,
            queries,
        }
    }

    /// The `host:port` endpoint to point a client at.
    pub fn endpoint(&self) -> String {
        format!("127.0.0.1:{}", self.addr.port())
    }

    /// A client for this resolver (trusting only its certificate) with
    /// the per-query timeout `timeout`.
    pub fn client(&self, timeout: Duration) -> DnsClient {
        DnsClient::with_config(
            Ipv4Addr::LOCALHOST,
            client_config_trusting(&self.cert),
            timeout,
            Some(self.endpoint()),
        )
    }
}
