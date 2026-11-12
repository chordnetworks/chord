//! Certificates presented in a real TLS handshake, at the two doors that
//! admit them: the control gateway's, where connectors and relays both
//! arrive, and the relay's own, where only connectors may. A relay is
//! accepted as the relay it names and as nothing else, and a connector's
//! certificate is never accepted as a relay's, even one its CA issued naming
//! a relay.
//!
//! The certificates come from a development PKI, made as `chord ca init`
//! and `chord ca issue relay` make them. The checks are
//! `chord_identity::verification`'s.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use boring::ssl::{SslAcceptor, SslAcceptorBuilder, SslConnector, SslFiletype, SslMethod};
use chord_ca::{DevPki, DevPkiOptions, IdentityShape, pki_files};
use chord_common::identity::identity_files;
use chord_common::{ConnectorId, RelayName, TrustDomain};
use chord_identity::{Caller, CallerTrust, CertificateRefusal, ConnectorTrust, RelayTrust};
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, SanType};
use tokio::net::{TcpListener, TcpStream};
use tokio_boring::SslStream;

const CONNECTOR: &str = "11111111-1111-4111-8111-111111111111";

fn development() -> TrustDomain {
    TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
}

fn lab_1() -> RelayName {
    RelayName::parse("lab-1").unwrap()
}

fn scratch_pki() -> DevPki {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "chord-relay-identity-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    DevPki::create(
        &dir,
        &DevPkiOptions {
            trust_domain: development(),
            server_names: vec!["localhost".to_owned()],
            server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
        },
    )
    .unwrap()
}

/// The certificate and key a client presents.
struct Presented {
    certificate: PathBuf,
    key: PathBuf,
}

fn relay_lab_1(pki: &DevPki) -> Presented {
    let issued = pki
        .issue_relay_certificate(&lab_1(), &[], &[Ipv4Addr::LOCALHOST.into()])
        .unwrap();
    Presented {
        certificate: issued.certificate,
        key: issued.key,
    }
}

fn connector(pki: &DevPki) -> Presented {
    let dir = pki.dir().join("identity");
    pki.issue_identity(
        &dir,
        ConnectorId::parse(CONNECTOR).unwrap(),
        &IdentityShape::Valid,
    )
    .unwrap();
    Presented {
        certificate: dir.join(identity_files::CERTIFICATE),
        key: dir.join(identity_files::PRIVATE_KEY),
    }
}

/// Why a server refused a client, in a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    UntrustedIssuer,
    Expired,
    InvalidIdentity,
}

impl From<&CertificateRefusal> for Refused {
    fn from(refusal: &CertificateRefusal) -> Self {
        match refusal {
            CertificateRefusal::UntrustedIssuer(_) => Self::UntrustedIssuer,
            CertificateRefusal::Expired(_) => Self::Expired,
            CertificateRefusal::InvalidIdentity(_) => Self::InvalidIdentity,
        }
    }
}

/// A server like the control gateway: its own certificate, from the root.
fn server(pki: &DevPki) -> SslAcceptorBuilder {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate_chain_file(pki.path(pki_files::CONTROL_CERT))
        .unwrap();
    acceptor
        .set_private_key_file(pki.path(pki_files::CONTROL_KEY), SslFiletype::PEM)
        .unwrap();
    acceptor
}

/// Somewhere a server's verify callback reports each refusal.
fn refusals() -> (
    Arc<Mutex<Vec<Refused>>>,
    impl Fn(&CertificateRefusal) + Send + Sync + 'static,
) {
    let heard = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&heard);
    (heard, move |refusal: &CertificateRefusal| {
        record.lock().unwrap().push(Refused::from(refusal));
    })
}

/// One handshake between `acceptor` and a client presenting `presented`,
/// which trusts the PKI's root. The server's side, if it completed.
async fn handshake(
    acceptor: SslAcceptor,
    pki: &DevPki,
    presented: &Presented,
) -> Option<SslStream<TcpStream>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();

    let mut client = SslConnector::builder(SslMethod::tls()).unwrap();
    client.set_ca_file(pki.path(pki_files::ROOT_CERT)).unwrap();
    client
        .set_certificate_chain_file(&presented.certificate)
        .unwrap();
    client
        .set_private_key_file(&presented.key, SslFiletype::PEM)
        .unwrap();
    let client = client.build();
    let dialling = tokio::spawn(async move {
        let stream = TcpStream::connect(address).await.unwrap();
        tokio_boring::connect(client.configure().unwrap(), "localhost", stream)
            .await
            .ok()
    });

    let (stream, _) = listener.accept().await.unwrap();
    let accepted = tokio_boring::accept(&acceptor, stream).await.ok();
    let _ = dialling.await;
    accepted
}

/// What the control gateway's door, which admits connectors and relays,
/// makes of `presented`.
async fn at_the_gateway(pki: &DevPki, presented: &Presented) -> Result<Caller, Vec<Refused>> {
    let trust = CallerTrust::new(
        ConnectorTrust::load(&pki.path(pki_files::CONNECTOR_CA_CERT), development()).unwrap(),
        RelayTrust::load(&pki.path(pki_files::RELAY_CA_CERT), development()).unwrap(),
    );
    let (heard, on_refusal) = refusals();
    let mut acceptor = server(pki);
    trust
        .require_caller_certificates(&mut acceptor, on_refusal)
        .unwrap();
    match handshake(acceptor.build(), pki, presented).await {
        Some(stream) => Ok(trust.verified_caller(stream.ssl()).unwrap()),
        None => Err(heard.lock().unwrap().clone()),
    }
}

/// A certificate issued by the CA in `ca_cert` and `ca_key` that names `uri`,
/// with every other field as the real ones have: what someone holding that
/// CA's key, or a mistake in issuing, could produce.
fn issued_by(pki: &DevPki, ca_cert: &str, ca_key: &str, uri: &str) -> Presented {
    let ca_key_pair =
        KeyPair::from_pem(&std::fs::read_to_string(pki.path(ca_key)).unwrap()).unwrap();
    let ca_pem = std::fs::read_to_string(pki.path(ca_cert)).unwrap();
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key_pair).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![SanType::URI(uri.try_into().unwrap())];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.use_authority_key_identifier_extension = true;
    let certificate = params.signed_by(&key, &issuer).unwrap();

    let dir = pki.dir().join("forged");
    std::fs::create_dir_all(&dir).unwrap();
    let presented = Presented {
        certificate: dir.join("forged.crt"),
        key: dir.join("forged.key"),
    };
    std::fs::write(
        &presented.certificate,
        format!("{}{ca_pem}", certificate.pem()),
    )
    .unwrap();
    std::fs::write(&presented.key, key.serialize_pem()).unwrap();
    presented
}

/// What the relay's door, which admits connectors alone, makes of
/// `presented`.
async fn as_connector(pki: &DevPki, presented: &Presented) -> Result<ConnectorId, Vec<Refused>> {
    let trust =
        ConnectorTrust::load(&pki.path(pki_files::CONNECTOR_CA_CERT), development()).unwrap();
    let (heard, on_refusal) = refusals();
    let mut acceptor = server(pki);
    trust
        .require_connector_certificates(&mut acceptor, on_refusal)
        .unwrap();
    match handshake(acceptor.build(), pki, presented).await {
        Some(stream) => Ok(trust.verified_connector(stream.ssl()).unwrap()),
        None => Err(heard.lock().unwrap().clone()),
    }
}

#[tokio::test]
async fn a_relay_is_accepted_at_the_gateway_as_the_relay_its_certificate_names() {
    let pki = scratch_pki();
    assert_eq!(
        at_the_gateway(&pki, &relay_lab_1(&pki)).await,
        Ok(Caller::Relay(lab_1()))
    );
}

#[tokio::test]
async fn a_connector_is_accepted_at_the_gateway_as_the_connector_its_certificate_names() {
    let pki = scratch_pki();
    assert_eq!(
        at_the_gateway(&pki, &connector(&pki)).await,
        Ok(Caller::Connector(ConnectorId::parse(CONNECTOR).unwrap()))
    );
}

#[tokio::test]
async fn a_connector_is_accepted_at_the_relay_as_the_connector_its_certificate_names() {
    let pki = scratch_pki();
    assert_eq!(
        as_connector(&pki, &connector(&pki)).await,
        Ok(ConnectorId::parse(CONNECTOR).unwrap())
    );
}

/// A machine's key, stolen or not, can never be used to pass as a relay and
/// be told about other machines: a certificate the connector CA issued is
/// read as a connector's or refused, whatever it names.
#[tokio::test]
async fn a_certificate_from_the_connector_ca_naming_a_relay_is_refused() {
    let pki = scratch_pki();
    let forged = issued_by(
        &pki,
        pki_files::CONNECTOR_CA_CERT,
        pki_files::CONNECTOR_CA_KEY,
        "spiffe://dev.chordnetworks.io/relay/lab-1",
    );
    assert_eq!(
        at_the_gateway(&pki, &forged).await,
        Err(vec![Refused::InvalidIdentity])
    );
}

/// The other way round: the relay CA can never vouch for a machine.
#[tokio::test]
async fn a_certificate_from_the_relay_ca_naming_a_connector_is_refused() {
    let pki = scratch_pki();
    let forged = issued_by(
        &pki,
        pki_files::RELAY_CA_CERT,
        pki_files::RELAY_CA_KEY,
        &format!("spiffe://dev.chordnetworks.io/connector/{CONNECTOR}"),
    );
    assert_eq!(
        at_the_gateway(&pki, &forged).await,
        Err(vec![Refused::InvalidIdentity])
    );
}

/// A relay's key can never be used to open a tunnel as a machine.
#[tokio::test]
async fn a_relay_is_never_accepted_at_the_relay_as_a_connector() {
    let pki = scratch_pki();
    assert_eq!(
        as_connector(&pki, &relay_lab_1(&pki)).await,
        Err(vec![Refused::UntrustedIssuer])
    );
}

#[tokio::test]
async fn a_relay_from_another_trust_domain_is_refused() {
    let pki = scratch_pki();
    let elsewhere = DevPki::open(pki.dir(), TrustDomain::parse("other.example").unwrap()).unwrap();
    assert_eq!(
        at_the_gateway(&pki, &relay_lab_1(&elsewhere)).await,
        Err(vec![Refused::InvalidIdentity])
    );
}
