//! Mutual-TLS config builders for the collector/gateway wire protocol.
//!
//! Both sides pin the same CA: the gateway (`server_config`) requires and verifies a
//! client certificate, and the shipper (`client_config`) presents its certificate and
//! verifies the gateway against the same CA. The gateway trusts the collector id read
//! from the verified client certificate's CommonName (`peer_common_name`), never from
//! anything in the payload.
//!
//! Rustls types are reached through `tokio_rustls::rustls` (rather than a direct
//! `rustls` dependency) so the resolved rustls version cannot skew between this crate
//! and its `tokio-rustls` transport.

use std::sync::Arc;

use rustls_pki_types::pem::PemObject;
use tokio_rustls::rustls::{
    self, ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer},
    server::{VerifierBuilderError, WebPkiClientVerifier},
};

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("failed to read PEM data: {0}")]
    Pem(#[from] rustls_pki_types::pem::Error),
    #[error("PEM data contained no certificate")]
    NoCertificate,
    #[error("PEM data contained no private key")]
    NoPrivateKey,
    #[error("PEM data contained no certificate revocation list")]
    NoCrl,
    #[error("certificate is not valid X.509")]
    Malformed,
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("failed to build client certificate verifier: {0}")]
    ClientVerifier(#[from] VerifierBuilderError),
}

fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificate);
    }
    Ok(certs)
}

fn parse_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::pem_slice_iter(pem)
        .next()
        .transpose()?
        .ok_or(TlsError::NoPrivateKey)
}

fn root_store(ca_pem: &[u8]) -> Result<RootCertStore, TlsError> {
    let mut roots = RootCertStore::empty();
    for cert in parse_certs(ca_pem)? {
        roots.add(cert)?;
    }
    Ok(roots)
}

/// Build a server-side TLS config that requires and verifies a client certificate
/// against `ca_pem` (mandatory mutual TLS; there is no anonymous-client fallback).
pub fn server_config(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, TlsError> {
    server_config_with_crl(ca_pem, cert_pem, key_pem, None)
}

/// [`server_config`] that also refuses every client certificate the CA's revocation list names.
///
/// Fails closed: PEM data holding no list is an error, and with a list from another CA every
/// client is refused, because the status of its certificate is then unknown. The list's own dates
/// are not enforced (rustls's default), so an old list keeps working and never locks a fleet out.
pub fn server_config_with_crl(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    crl_pem: Option<&[u8]>,
) -> Result<Arc<ServerConfig>, TlsError> {
    let roots = Arc::new(root_store(ca_pem)?);
    let mut builder = WebPkiClientVerifier::builder(roots);
    if let Some(pem) = crl_pem {
        let crls =
            CertificateRevocationListDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>()?;
        if crls.is_empty() {
            return Err(TlsError::NoCrl);
        }
        builder = builder.with_crls(crls);
    }
    let verifier = builder.build()?;
    let chain = parse_certs(cert_pem)?;
    let key = parse_key(key_pem)?;
    let config = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)?;
    Ok(Arc::new(config))
}

/// Build a client-side TLS config that presents `cert_pem`/`key_pem` for client
/// authentication and verifies the server certificate against `ca_pem`.
pub fn client_config(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ClientConfig>, TlsError> {
    let roots = Arc::new(root_store(ca_pem)?);
    let chain = parse_certs(cert_pem)?;
    let key = parse_key(key_pem)?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)?;
    Ok(Arc::new(config))
}

/// The serial number of the first certificate in `cert_pem`: what a revocation list names it by.
pub fn certificate_serial(cert_pem: &[u8]) -> Result<Vec<u8>, TlsError> {
    let certs = parse_certs(cert_pem)?;
    let (_, cert) =
        x509_parser::parse_x509_certificate(certs[0].as_ref()).map_err(|_| TlsError::Malformed)?;
    Ok(cert.raw_serial().to_vec())
}

/// Read the CommonName of the first (leaf) certificate, or `None` if the chain is
/// empty or the leaf cannot be parsed as X.509 or carries no CommonName.
///
/// Used by the gateway to read the verified client's collector id from its cert
/// rather than trusting anything the collector sends in the payload.
pub fn peer_common_name(certs: &[CertificateDer<'_>]) -> Option<String> {
    let leaf = certs.first()?;
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref()).ok()?;
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_owned)
}

#[cfg(test)]
pub(crate) mod testsupport {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    };

    use super::CertificateDer;

    pub(crate) struct TestCa {
        pub(crate) cert_pem: Vec<u8>,
        // Not read by this crate's own tests, kept for parity with TestLeaf and for later
        // tasks (gateway/shipper integration tests) that mint a CA and need its key material.
        #[allow(dead_code)]
        pub(crate) key_pem: Vec<u8>,
        key_pair: KeyPair,
        params: CertificateParams,
    }

    pub(crate) struct TestLeaf {
        pub(crate) cert_pem: Vec<u8>,
        pub(crate) key_pem: Vec<u8>,
        cert_der: Vec<u8>,
    }

    impl TestLeaf {
        pub(crate) fn cert_ders(&self) -> Vec<CertificateDer<'static>> {
            vec![CertificateDer::from(self.cert_der.clone())]
        }
    }

    pub(crate) fn mint_ca() -> TestCa {
        let key_pair = KeyPair::generate().expect("generate ca key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key_pair).expect("self-sign ca");
        TestCa {
            cert_pem: cert.pem().into_bytes(),
            key_pem: key_pair.serialize_pem().into_bytes(),
            key_pair,
            params,
        }
    }

    pub(crate) fn mint_leaf(ca: &TestCa, common_name: &str) -> TestLeaf {
        let key_pair = KeyPair::generate().expect("generate leaf key");
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("leaf params");
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        let issuer = Issuer::from_params(&ca.params, &ca.key_pair);
        let cert = params.signed_by(&key_pair, &issuer).expect("sign leaf");
        TestLeaf {
            cert_pem: cert.pem().into_bytes(),
            key_pem: key_pair.serialize_pem().into_bytes(),
            cert_der: cert.der().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Uses rcgen to mint a tiny CA + a server cert + a client cert whose CN is "collector-test",
    // then asserts server_config/client_config build and peer_common_name reads the CN back.
    #[test]
    fn builds_configs_and_reads_client_cn() {
        let ca = crate::tls::testsupport::mint_ca();
        let server = crate::tls::testsupport::mint_leaf(&ca, "gateway.local");
        let client = crate::tls::testsupport::mint_leaf(&ca, "collector-test");
        assert!(server_config(&ca.cert_pem, &server.cert_pem, &server.key_pem).is_ok());
        assert!(client_config(&ca.cert_pem, &client.cert_pem, &client.key_pem).is_ok());
        let cn = peer_common_name(&client.cert_ders()).unwrap();
        assert_eq!(cn, "collector-test");
    }
    #[test]
    fn a_leaf_from_a_different_ca_is_not_accepted_by_the_verifier() {
        // Build the same client-cert verifier server_config() uses, rooted at CA-1 only, and
        // call verify_client_cert directly: a CA-1-signed leaf must verify Ok, a CA-2-signed
        // leaf (never trusted by this verifier) must verify Err. This is the unit-level proof
        // that the verifier discriminates by CA; the full negotiated-handshake rejection is
        // exercised in the gateway integration test (Task 6).
        use tokio_rustls::rustls::pki_types::UnixTime;

        let ca1 = crate::tls::testsupport::mint_ca();
        let ca2 = crate::tls::testsupport::mint_ca();
        assert_ne!(ca1.cert_pem, ca2.cert_pem);

        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store(&ca1.cert_pem).unwrap()))
            .build()
            .unwrap();

        let good_leaf = crate::tls::testsupport::mint_leaf(&ca1, "collector-good");
        let good_der = good_leaf.cert_ders();
        assert!(
            verifier
                .verify_client_cert(&good_der[0], &[], UnixTime::now())
                .is_ok(),
            "a CA-1-signed leaf must be accepted by a CA-1-rooted verifier"
        );

        let bad_leaf = crate::tls::testsupport::mint_leaf(&ca2, "collector-bad");
        let bad_der = bad_leaf.cert_ders();
        assert!(
            verifier
                .verify_client_cert(&bad_der[0], &[], UnixTime::now())
                .is_err(),
            "a CA-2-signed leaf must be rejected by a CA-1-rooted verifier"
        );
    }
}
