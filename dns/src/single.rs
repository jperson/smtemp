//! Single queries: a fresh TCP or TLS connection per query, for tools
//! (`dnsq`) and tests. The server uses the pooled [`DnsClient`].

use super::*;

/// Verify that `resp` actually answers `query` (RFC 5452 hardening
/// against resolver confusion and spoofed datagrams): the transaction ID
/// matches, it is marked as a response, and the question section echoes
/// the question.
///
/// Returns `Ok(())` when the response is trustworthy enough to parse
/// further.
///
/// # Errors
///
/// Names the violated check.
pub(crate) fn validate_response(query: &DnsMessage, resp: &DnsMessage) -> Result<()> {
    if resp.header.transaction_id != query.header.transaction_id {
        return Err(anyhow!(
            "DNS response transaction ID mismatch ({} != {})",
            resp.header.transaction_id,
            query.header.transaction_id
        ));
    }
    if resp.header.qr != 1 {
        return Err(anyhow!("DNS response is not marked as a response"));
    }
    if resp.questions.first() != query.questions.first() {
        return Err(anyhow!("DNS response question mismatch"));
    }
    Ok(())
}

/// Send one query for `domain` (`record_type`, `record_class`) to the
/// resolver `dest` over DNS-over-TLS (port 853): the authenticated,
/// preferred transport. A one-shot connection verified against the
/// public webpki roots (long-running callers use [`DnsClient`]).
/// `timeout` bounds the whole exchange: connect, TLS handshake, query
/// and response.
///
/// Returns the response, validated (ID, QR, question echo, EDNS0
/// conformance).
///
/// # Errors
///
/// An invalid name ([`proto::InvalidName`]), the `timeout` elapsing, a
/// connection, TLS or I/O failure, or a malformed or invalid response.
pub async fn query_tls(
    dest: &Ipv4Addr,
    domain: &str,
    record_type: u16,
    record_class: u16,
    timeout: Duration,
) -> Result<DnsMessage> {
    let mut root_cert_store = tokio_rustls::rustls::RootCertStore::empty();
    root_cert_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_cert_store)
        .with_no_client_auth();
    let endpoint = std::net::SocketAddr::from((*dest, 853));
    query_tls_at(
        endpoint,
        Arc::new(config),
        domain,
        record_type,
        record_class,
        timeout,
    )
    .await
}

/// Send one query for `domain` (`record_type`, `record_class`) to the
/// resolver `dest` over plain TCP (port 53). Unauthenticated; prefer
/// [`query_tls`]. `timeout` bounds the whole exchange: connect, query and
/// response.
///
/// Returns the response, validated (ID, QR, question echo, EDNS0
/// conformance).
///
/// # Errors
///
/// An invalid name ([`proto::InvalidName`]), the `timeout` elapsing, a
/// connection or I/O failure, or a malformed or invalid response.
pub async fn query_tcp(
    dest: &Ipv4Addr,
    domain: &str,
    record_type: u16,
    record_class: u16,
    timeout: Duration,
) -> Result<DnsMessage> {
    let endpoint = std::net::SocketAddr::from((*dest, 53));
    query_tcp_at(endpoint, domain, record_type, record_class, timeout).await
}

/// Build the one-shot query for `domain` (`record_type`,
/// `record_class`) with a random transaction ID.
///
/// Returns the message (for validating the response) and its wire bytes.
///
/// # Errors
///
/// An invalid name ([`proto::InvalidName`]).
fn one_shot_query(
    domain: &str,
    record_type: u16,
    record_class: u16,
) -> Result<(DnsMessage, Vec<u8>)> {
    let id: u16 = rand::random();
    let question = DnsQuestion {
        name: Label::new(proto::normalize_name(domain)?.to_string()),
        record_type,
        record_class,
    };
    let msg = DnsMessage::new(id, vec![question]);
    let bytes = msg.to_vec()?;
    Ok((msg, bytes))
}

/// Write the length-prefixed `query` to `stream`, read one
/// length-prefixed response, and check that it answers `msg`.
///
/// # Errors
///
/// I/O failures, or a malformed or invalid response.
async fn exchange_framed<S>(stream: &mut S, msg: &DnsMessage, query: &[u8]) -> Result<DnsMessage>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let len = u16::try_from(query.len()).context("DNS query too large")?;
    stream.write_u16(len).await?;
    stream.write_all(query).await?;

    let len: u16 = stream.read_u16().await?;
    let mut buf = vec![0; len.into()];
    stream.read_exact(&mut buf).await?;

    let (_, resp) = DnsMessage::from_bytes(&buf)?;
    validate_response(msg, &resp)?;
    resp.edns0()?;
    Ok(resp)
}

/// [`query_tls`] against an explicit `endpoint` with TLS configuration
/// `config`; the certificate must name the endpoint's IP address. Test
/// seam for a local resolver on an ephemeral port.
///
/// # Errors
///
/// As for [`query_tls`].
pub(crate) async fn query_tls_at(
    endpoint: std::net::SocketAddr,
    config: Arc<ClientConfig>,
    domain: &str,
    record_type: u16,
    record_class: u16,
    timeout: Duration,
) -> Result<DnsMessage> {
    let (msg, query) = one_shot_query(domain, record_type, record_class)?;
    let exchange = async {
        let stream = TcpStream::connect(endpoint).await?;
        let server_name = ServerName::from(endpoint.ip());
        let mut stream = TlsConnector::from(config)
            .connect(server_name, stream)
            .await?;
        exchange_framed(&mut stream, &msg, &query).await
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow!("DNS query to {endpoint} timed out after {timeout:?}"))?
}

/// [`query_tcp`] against an explicit `endpoint`. Test seam for a local
/// resolver on an ephemeral port.
///
/// # Errors
///
/// As for [`query_tcp`].
pub(crate) async fn query_tcp_at(
    endpoint: std::net::SocketAddr,
    domain: &str,
    record_type: u16,
    record_class: u16,
    timeout: Duration,
) -> Result<DnsMessage> {
    let (msg, query) = one_shot_query(domain, record_type, record_class)?;
    let exchange = async {
        let mut stream = TcpStream::connect(endpoint).await?;
        exchange_framed(&mut stream, &msg, &query).await
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow!("DNS query to {endpoint} timed out after {timeout:?}"))?
}
#[cfg(test)]
mod tests {
    use crate::fixtures::mock_a;
    use crate::*;

    /// A listener that accepts connections and never sends a byte (a
    /// stalled resolver). Returns its address.
    async fn spawn_silent_listener() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock); // keep it open, never answer
            }
        });
        addr
    }

    /// The one-shot DoT query answers through a real TLS exchange.
    #[tokio::test]
    async fn one_shot_tls_query_answers() {
        let mock = mock_a(None).await;
        let config = testing::client_config_trusting(&mock.cert);
        let resp = query_tls_at(mock.addr, config, "a.test", 1, 1, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(resp.answers[0].rdata, QType::A(_)));
        assert_eq!(mock.queries.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Against a resolver that never answers, both one-shot transports
    /// give up at their timeout instead of hanging: the TLS one during
    /// the handshake, the TCP one waiting for the response.
    #[tokio::test]
    async fn one_shot_queries_time_out() {
        let addr = spawn_silent_listener().await;
        let timeout = Duration::from_millis(200);

        let started = Instant::now();
        let err = query_tcp_at(addr, "a.test", 1, 1, timeout)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(3));

        let started = Instant::now();
        let err = query_tls_at(addr, default_client_config(), "a.test", 1, 1, timeout)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
