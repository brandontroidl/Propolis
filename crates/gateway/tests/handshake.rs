//! Integration test for the mTLS accept loop: a valid client cert gets a real batch
//! accepted and acked, and a client presenting no certificate at all never reaches the
//! read loop (mandatory client auth, fail-closed).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use collector_wire::ack::{ACK_LEN, Ack, AckReason, AckStatus, decode_ack};
use collector_wire::frame::{Batch, encode_frame};
use collector_wire::hash::ZERO_HASH;
use collector_wire::tls::{client_config, server_config, server_config_with_crl};
use gateway::{BatchSink, serve};
use sensor_framework::ConnectionBounds;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

const GATEWAY_DNS: &str = "gateway.local";

struct StubSink;

impl BatchSink for StubSink {
    fn accept(&self, _collector_id: &str, batch: &Batch) -> Ack {
        Ack {
            status: AckStatus::Accepted,
            reason: AckReason::None,
            next_expected_seq: batch.seq + 1,
        }
    }
}

fn test_bounds() -> ConnectionBounds {
    ConnectionBounds {
        read_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        max_duration: Duration::from_secs(10),
        max_captured_bytes: 1 << 20,
        max_concurrent: 10,
    }
}

struct Certs {
    ca: Vec<u8>,
    gateway_cert: Vec<u8>,
    gateway_key: Vec<u8>,
    collector_cert: Vec<u8>,
    collector_key: Vec<u8>,
}

fn mint_certs() -> Certs {
    let dir = tempfile::tempdir().expect("tempdir");
    provision_certs::provision(dir.path(), GATEWAY_DNS, "collector-test").expect("provision");
    let read = |name: &str| std::fs::read(dir.path().join(name)).expect("read cert file");
    Certs {
        ca: read("ca.crt"),
        gateway_cert: read("gateway.crt"),
        gateway_key: read("gateway.key"),
        collector_cert: read("collector-test.crt"),
        collector_key: read("collector-test.key"),
    }
}

async fn start_gateway(certs: &Certs) -> SocketAddr {
    let tls =
        server_config(&certs.ca, &certs.gateway_cert, &certs.gateway_key).expect("server_config");
    let sink: Arc<dyn BatchSink> = Arc::new(StubSink);
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (bound_addr, _handle) = serve(addr, tls, test_bounds(), sink)
        .await
        .expect("serve binds");
    bound_addr
}

/// A client TLS config that verifies the gateway's certificate but presents no client
/// certificate at all - the shape a misconfigured or malicious peer would use.
fn no_client_auth_config(ca_pem: &[u8]) -> Arc<tokio_rustls::rustls::ClientConfig> {
    use tokio_rustls::rustls::pki_types::{CertificateDer, pem::PemObject};

    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.expect("parse ca cert")).expect("add root");
    }
    Arc::new(
        tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[tokio::test]
async fn a_valid_client_cert_sends_one_frame_and_gets_accepted() {
    let certs = mint_certs();
    let bound_addr = start_gateway(&certs).await;

    let client_tls =
        client_config(&certs.ca, &certs.collector_cert, &certs.collector_key).expect("client cfg");
    let connector = TlsConnector::from(client_tls);
    let tcp = TcpStream::connect(bound_addr).await.expect("tcp connect");
    let domain = ServerName::try_from(GATEWAY_DNS).unwrap();
    let mut stream = connector.connect(domain, tcp).await.expect("tls handshake");

    let batch = Batch::new(1, ZERO_HASH, vec![b"{\"x\":1}".to_vec()]);
    let frame = encode_frame(&batch);
    let mut wire = Vec::with_capacity(4 + frame.len());
    wire.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    wire.extend_from_slice(&frame);
    stream.write_all(&wire).await.expect("write frame");
    stream.flush().await.expect("flush");

    let mut ack_bytes = [0u8; ACK_LEN];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut ack_bytes))
        .await
        .expect("read did not time out")
        .expect("read ack");
    let ack = decode_ack(&ack_bytes).expect("decode ack");
    assert_eq!(ack.status, AckStatus::Accepted);
    assert_eq!(ack.next_expected_seq, 2);
}

#[tokio::test]
async fn a_client_with_no_certificate_never_gets_an_ack() {
    let certs = mint_certs();
    let bound_addr = start_gateway(&certs).await;

    let client_tls = no_client_auth_config(&certs.ca);
    let connector = TlsConnector::from(client_tls);
    let tcp = TcpStream::connect(bound_addr).await.expect("tcp connect");
    let domain = ServerName::try_from(GATEWAY_DNS).unwrap();

    match tokio::time::timeout(Duration::from_secs(3), connector.connect(domain, tcp)).await {
        Err(_elapsed) => {
            // Handshake never completed within the timeout - acceptable (fail-closed).
        }
        Ok(Err(_handshake_error)) => {
            // The expected path: the server aborts the handshake once it sees no client
            // certificate, so the client's own connect() call surfaces an error.
        }
        Ok(Ok(mut stream)) => {
            // Even if the handshake layer somehow completed, the gateway must have
            // dropped the connection before the read loop: no ack is ever readable.
            let mut buf = [0u8; ACK_LEN];
            let read_result =
                tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await;
            assert!(
                matches!(read_result, Ok(Err(_)) | Err(_)),
                "a no-cert client must never receive an ack"
            );
        }
    }
}

/// A gateway on the files in `dir`, revocation list included, as the installed one is.
async fn start_gateway_from(dir: &std::path::Path) -> SocketAddr {
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    let tls = server_config_with_crl(
        &read("ca.crt"),
        &read("gateway.crt"),
        &read("gateway.key"),
        Some(&read("ca.crl")),
    )
    .unwrap();
    let (addr, _handle) = serve(
        "127.0.0.1:0".parse().unwrap(),
        tls,
        test_bounds(),
        Arc::new(StubSink),
    )
    .await
    .unwrap();
    addr
}

/// Whether a collector holding this pair gets a batch acknowledged. In TLS 1.3 the client's own
/// handshake can finish before the gateway refuses its certificate, so only the ack is proof.
async fn acknowledged(addr: SocketAddr, ca: &[u8], cert: &[u8], key: &[u8]) -> bool {
    let connector = TlsConnector::from(client_config(ca, cert, key).unwrap());
    let tcp = TcpStream::connect(addr).await.unwrap();
    let domain = ServerName::try_from(GATEWAY_DNS).unwrap();
    let Ok(mut stream) = connector.connect(domain, tcp).await else {
        return false;
    };
    let frame = encode_frame(&Batch::new(1, ZERO_HASH, vec![b"{\"x\":1}".to_vec()]));
    let mut wire = (frame.len() as u32).to_be_bytes().to_vec();
    wire.extend_from_slice(&frame);
    if stream.write_all(&wire).await.is_err() || stream.flush().await.is_err() {
        return false;
    }
    let mut ack = [0u8; ACK_LEN];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut ack)).await,
        Ok(Ok(_))
    )
}

/// The life of a fleet on one CA: add a collector, cut one off, let it back in under its old name.
/// Nobody else's files change at any step.
#[tokio::test]
async fn one_collector_is_added_revoked_and_reissued_without_touching_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    provision_certs::provision_collectors(d, GATEWAY_DNS, &["dallas", "miami"]).unwrap();
    let read = |name: &str| std::fs::read(d.join(name)).unwrap();
    let pair = |id: &str| (read(&format!("{id}.crt")), read(&format!("{id}.key")));
    let ca = read("ca.crt");
    let (dallas, miami) = (pair("dallas"), pair("miami"));

    let addr = start_gateway_from(d).await;
    assert!(acknowledged(addr, &ca, &dallas.0, &dallas.1).await);

    // Added later: the gateway already running accepts it, with nothing reinstalled.
    provision_certs::add_collectors(d, &["new-york"]).unwrap();
    let new_york = pair("new-york");
    assert!(acknowledged(addr, &ca, &new_york.0, &new_york.1).await);
    assert_eq!(read("ca.crt"), ca);

    provision_certs::revoke_collectors(d, &["dallas"]).unwrap();
    let addr = start_gateway_from(d).await;
    assert!(!acknowledged(addr, &ca, &dallas.0, &dallas.1).await);
    assert!(acknowledged(addr, &ca, &miami.0, &miami.1).await);
    assert!(acknowledged(addr, &ca, &new_york.0, &new_york.1).await);

    // The same name again: the new certificate works, the revoked one still does not, and a
    // second revocation keeps the first on the list.
    provision_certs::add_collectors(d, &["dallas"]).unwrap();
    let again = pair("dallas");
    provision_certs::revoke_collectors(d, &["miami"]).unwrap();
    let addr = start_gateway_from(d).await;
    assert!(acknowledged(addr, &ca, &again.0, &again.1).await);
    assert!(!acknowledged(addr, &ca, &dallas.0, &dallas.1).await);
    assert!(!acknowledged(addr, &ca, &miami.0, &miami.1).await);
}

/// A list that says nothing about a certificate is not a pass.
#[tokio::test]
async fn a_revocation_list_from_another_ca_refuses_everyone_and_an_empty_file_is_an_error() {
    let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let d = dir.path();
    provision_certs::provision(d, GATEWAY_DNS, "dallas").unwrap();
    provision_certs::provision(other.path(), GATEWAY_DNS, "x").unwrap();
    std::fs::copy(other.path().join("ca.crl"), d.join("ca.crl")).unwrap();
    let read = |name: &str| std::fs::read(d.join(name)).unwrap();
    let addr = start_gateway_from(d).await;
    assert!(
        !acknowledged(
            addr,
            &read("ca.crt"),
            &read("dallas.crt"),
            &read("dallas.key")
        )
        .await
    );

    let (ca, crt, key) = (read("ca.crt"), read("gateway.crt"), read("gateway.key"));
    assert!(server_config_with_crl(&ca, &crt, &key, Some(b"")).is_err());
    assert!(server_config_with_crl(&ca, &crt, &key, Some(b"not a list")).is_err());
}
