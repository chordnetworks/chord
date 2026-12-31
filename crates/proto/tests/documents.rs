//! Signing and verifying desired-state documents with real certificates from
//! a throwaway development PKI.
//!
//! Most of these are refusals, because the property that matters is what a
//! verifier will *not* accept: a document signed by anything other than a
//! configuration signing certificate, meant for another connector, or altered
//! after signing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use boring::sha::sha256;
use chord_ca::{DevPki, DevPkiOptions, IdentityShape, pki_files};
use chord_common::identity::identity_files;
use chord_common::{ConnectorId, TrustDomain};
use chord_common::{ConnectorPolicy, Grant, GrantProtocol, Port, PortRange};
use chord_common::{HttpsUrl, OverlayAddress, OverlayNetwork};
use chord_identity::issuance::{common_name, random_serial};
use chord_identity::{
    ConfigurationSignerTrust, ConfigurationSigningAuthority, SignerRefusal, TrustAnchors,
};
use chord_proto::v1::AckResult;
use chord_proto::{
    ConnectorConfiguration, DocumentError, DocumentSigner, DocumentVerifier, RenewalOverrides,
    signer_expiry,
};
use coset::{CborSerializable, CoseSign1};
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose, SanType,
};

const A: &str = "00000000-0000-4000-8000-00000000000a";
const B: &str = "00000000-0000-4000-8000-00000000000b";
const AN_HOUR: Duration = Duration::from_secs(60 * 60);
const NETWORK: &str = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20";
const RANGE: &str = "100.96.0.0/20";

fn network() -> OverlayNetwork {
    OverlayNetwork::parse(NETWORK, RANGE).unwrap()
}

fn connector(id: &str) -> ConnectorId {
    ConnectorId::parse(id).unwrap()
}

fn development() -> TrustDomain {
    TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
}

fn fresh_pki() -> DevPki {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "chord-proto-{}-{}",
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

/// A signer holding a freshly issued configuration signing certificate.
fn signer(pki: &DevPki) -> DocumentSigner {
    let issued = ConfigurationSigningAuthority::load(pki.dir(), development())
        .unwrap()
        .issue(AN_HOUR)
        .unwrap();
    DocumentSigner::new(&issued).unwrap()
}

fn anchors(pki: &DevPki) -> TrustAnchors {
    TrustAnchors::from_pem(&std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap()).unwrap()
}

/// A verifier that trusts `pki`'s root and nothing else, as an agent does.
fn verifier(pki: &DevPki) -> DocumentVerifier {
    DocumentVerifier::new(ConfigurationSignerTrust::new(anchors(pki), development()))
}

/// What a control plane would tell connector A: one relay, its network and
/// its address there, and the root it already trusts.
fn configuration(pki: &DevPki) -> ConnectorConfiguration {
    ConnectorConfiguration::new(
        vec![HttpsUrl::parse("https://relay-a.example:4433").unwrap()],
        network(),
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
        policy(),
        anchors(pki),
        RenewalOverrides::none(),
        Vec::new(),
    )
    .unwrap()
}

/// Connector A's configuration once a binding lets it reach the addresses in
/// 10.0.5.0/24, behind connector 100.96.0.6.
fn configuration_reaching_behind(pki: &DevPki) -> ConnectorConfiguration {
    ConnectorConfiguration::new(
        vec![HttpsUrl::parse("https://relay-a.example:4433").unwrap()],
        network(),
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
        policy_reaching_behind(),
        anchors(pki),
        RenewalOverrides::none(),
        Vec::new(),
    )
    .unwrap()
}

fn policy_reaching_behind() -> ConnectorPolicy {
    let fronting = OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 6));
    let behind = Grant::behind(
        fronting,
        BEHIND.parse().unwrap(),
        GrantProtocol::Tcp,
        vec![PortRange::new(443, 443).unwrap()],
    )
    .unwrap();
    ConnectorPolicy::new(vec![behind], vec![])
}

const BEHIND: &str = "10.0.5.0/24";

/// The schema a signed document's header names.
fn schema_of(bytes: &[u8]) -> coset::cbor::Value {
    CoseSign1::from_slice(bytes)
        .unwrap()
        .protected
        .header
        .rest
        .into_iter()
        .find(|(label, _)| *label == coset::Label::Text("chord.schema".to_owned()))
        .unwrap()
        .1
}

/// What connector A may reach and who may reach it: one grant of each kind
/// of protocol, and TCP both narrowed to ports and on every port, so that a
/// document carries every shape a grant takes.
fn policy() -> ConnectorPolicy {
    let at = |last_octet| OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet));
    let ports = |first, last| PortRange::new(first, last).unwrap();
    ConnectorPolicy::new(
        vec![
            Grant::new(
                at(3),
                GrantProtocol::Tcp,
                vec![ports(5432, 5432), ports(8000, 8099)],
            )
            .unwrap(),
            Grant::new(at(4), GrantProtocol::Icmp, vec![]).unwrap(),
            Grant::new(at(5), GrantProtocol::Tcp, vec![]).unwrap(),
        ],
        vec![
            Grant::new(at(9), GrantProtocol::Udp, vec![ports(53, 53)]).unwrap(),
            Grant::new(at(9), GrantProtocol::Any, vec![]).unwrap(),
        ],
    )
}

/// Signs with an arbitrary key and certificate chain, as somebody holding
/// some *other* certificate would try to.
fn signer_from(key_pem: &str, chain_pem: &str) -> DocumentSigner {
    DocumentSigner::from_pem(key_pem.as_bytes(), chain_pem.as_bytes()).unwrap()
}

/// A certificate issued by `issuer_files` in `pki`, with the given identity
/// URI and extended key usage.
fn certificate_from(
    pki: &DevPki,
    issuer_cert: &str,
    issuer_key: &str,
    uri: &str,
    usage: ExtendedKeyUsagePurpose,
) -> (String, String) {
    let ca_pem = std::fs::read_to_string(pki.path(issuer_cert)).unwrap();
    let ca_key =
        KeyPair::from_pem(&std::fs::read_to_string(pki.path(issuer_key)).unwrap()).unwrap();
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name("test signer");
    params.subject_alt_names = vec![SanType::URI(uri.to_owned().try_into().unwrap())];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![usage];
    params.serial_number = Some(random_serial().unwrap());
    let certificate = params.signed_by(&key, &issuer).unwrap();
    (
        key.serialize_pem(),
        format!("{}{ca_pem}", certificate.pem()),
    )
}

fn refusal(result: Result<chord_proto::VerifiedDocument, DocumentError>) -> DocumentError {
    match result {
        Ok(document) => panic!("document must be refused, but verified: {document:?}"),
        Err(error) => error,
    }
}

#[test]
fn a_signed_document_verifies_and_says_what_was_signed() {
    let pki = fresh_pki();
    let bytes = signer(&pki)
        .sign(&configuration(&pki), connector(A), 7)
        .unwrap()
        .bytes;

    let verified = verifier(&pki).verify(&bytes, connector(A)).unwrap();
    assert_eq!(verified.target, connector(A));
    assert_eq!(verified.generation, 7);
    assert_eq!(verified.configuration, configuration(&pki));

    // The hash is over the exact payload bytes that were signed.
    let payload = CoseSign1::from_slice(&bytes).unwrap().payload.unwrap();
    assert_eq!(verified.config_hash, sha256(&payload));
}

/// A document verifies only while its signing certificate is valid, so it
/// says when that ends, and whoever keeps it knows when to sign it again.
#[test]
fn a_signed_document_says_when_its_signature_expires() {
    let pki = fresh_pki();
    let signed = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap();

    let left = signed
        .expires
        .duration_since(SystemTime::now())
        .expect("a fresh signature has not expired");
    assert!(
        left + Duration::from_secs(60) > AN_HOUR && left <= AN_HOUR,
        "the signing certificate's hour, less the moment taken: {left:?}"
    );
}

/// Reporting on a document says the same of its end as signing it did, and
/// needs no root to.
#[test]
fn a_document_says_when_its_signer_expires() {
    let pki = fresh_pki();
    let signer = signer(&pki);
    let bytes = signer
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    let expiry = signer_expiry(&bytes).unwrap();
    assert_eq!(expiry.at, signer.expires());
    assert!(expiry.is_near(SystemTime::now()));

    assert!(signer_expiry(b"not a document").is_err());
}

#[test]
fn a_document_for_another_connector_is_refused() {
    let pki = fresh_pki();
    let bytes = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    let error = refusal(verifier(&pki).verify(&bytes, connector(B)));
    assert!(
        matches!(error, DocumentError::WrongTarget { .. }),
        "{error}"
    );
    assert_eq!(error.ack_result(), AckResult::RejectedTarget);
}

#[test]
fn a_document_altered_after_signing_is_refused() {
    let pki = fresh_pki();
    let bytes = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    let mut document = CoseSign1::from_slice(&bytes).unwrap();
    let mut payload = document.payload.take().unwrap();
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    document.payload = Some(payload);
    let altered = document.to_vec().unwrap();

    let error = refusal(verifier(&pki).verify(&altered, connector(A)));
    assert!(matches!(error, DocumentError::BadSignature), "{error}");
    assert_eq!(error.ack_result(), AckResult::RejectedSignature);
}

/// The guard the whole scheme rests on. A connector's certificate chains to
/// the root too; if that were enough, stealing any connector's key would let
/// an attacker configure every connector.
#[test]
fn a_document_signed_by_a_connector_certificate_is_refused() {
    let pki = fresh_pki();
    let identity_dir = pki.dir().join("identity-a");
    pki.issue_identity(&identity_dir, connector(A), &IdentityShape::Valid)
        .unwrap();
    let key = std::fs::read_to_string(identity_dir.join(identity_files::PRIVATE_KEY)).unwrap();
    let chain = std::fs::read_to_string(identity_dir.join(identity_files::CERTIFICATE)).unwrap();

    let bytes = signer_from(&key, &chain)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;
    let error = refusal(verifier(&pki).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::WrongIssuer)),
        "{error}"
    );
}

/// A certificate that *claims* to be the configuration signer, code signing
/// and all, but was issued by the connector CA, is still refused: what
/// matters is the CA the chain actually passes through.
#[test]
fn a_signer_identity_issued_by_the_wrong_ca_is_refused() {
    let pki = fresh_pki();
    let (key, chain) = certificate_from(
        &pki,
        pki_files::CONNECTOR_CA_CERT,
        pki_files::CONNECTOR_CA_KEY,
        &development().configuration_signer_uri(),
        ExtendedKeyUsagePurpose::CodeSigning,
    );
    let bytes = signer_from(&key, &chain)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;
    let error = refusal(verifier(&pki).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::WrongIssuer)),
        "{error}"
    );
}

#[test]
fn a_signing_ca_certificate_without_the_signer_identity_is_refused() {
    let pki = fresh_pki();
    let (key, chain) = certificate_from(
        &pki,
        pki_files::CONFIG_SIGNING_CA_CERT,
        pki_files::CONFIG_SIGNING_CA_KEY,
        &connector(A).spiffe_uri(&development()),
        ExtendedKeyUsagePurpose::CodeSigning,
    );
    let bytes = signer_from(&key, &chain)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;
    let error = refusal(verifier(&pki).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::NotASigner)),
        "{error}"
    );
}

#[test]
fn a_signer_that_could_also_authenticate_tls_is_refused() {
    let pki = fresh_pki();
    let (key, chain) = certificate_from(
        &pki,
        pki_files::CONFIG_SIGNING_CA_CERT,
        pki_files::CONFIG_SIGNING_CA_KEY,
        &development().configuration_signer_uri(),
        ExtendedKeyUsagePurpose::ClientAuth,
    );
    let bytes = signer_from(&key, &chain)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;
    let error = refusal(verifier(&pki).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::WrongPurpose)),
        "{error}"
    );
}

#[test]
fn a_document_signed_under_another_root_is_refused() {
    let ours = fresh_pki();
    let theirs = fresh_pki();
    let bytes = signer(&theirs)
        .sign(&configuration(&ours), connector(A), 1)
        .unwrap()
        .bytes;

    let error = refusal(verifier(&ours).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::Untrusted(_))),
        "{error}"
    );
}

/// Rotation needs nothing delivered in advance: a signing certificate the
/// verifier has never seen is accepted because its chain is right.
#[test]
fn a_newly_issued_signing_certificate_is_accepted_without_being_announced() {
    let pki = fresh_pki();
    let mut agent = verifier(&pki);

    let first = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;
    agent.verify(&first, connector(A)).unwrap();

    let rotated = signer(&pki)
        .sign(&configuration(&pki), connector(A), 2)
        .unwrap()
        .bytes;
    let document = agent.verify(&rotated, connector(A)).unwrap();
    assert_eq!(document.generation, 2);
}

/// A key id names the certificate it was made from. A document cannot borrow
/// the id of a signer the verifier has already checked while carrying some
/// other certificate.
#[test]
fn a_key_id_that_does_not_match_the_certificate_is_refused() {
    let pki = fresh_pki();
    let mut verifier = verifier(&pki);
    let trusted = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;
    verifier.verify(&trusted, connector(A)).unwrap();
    let trusted_key_id = CoseSign1::from_slice(&trusted)
        .unwrap()
        .protected
        .header
        .key_id;

    // Signed by the connector CA's leaf, but claiming the trusted signer's id.
    let identity_dir = pki.dir().join("identity-borrow");
    pki.issue_identity(&identity_dir, connector(A), &IdentityShape::Valid)
        .unwrap();
    let key = std::fs::read_to_string(identity_dir.join(identity_files::PRIVATE_KEY)).unwrap();
    let chain = std::fs::read_to_string(identity_dir.join(identity_files::CERTIFICATE)).unwrap();
    let forged = signer_from(&key, &chain)
        .sign(&configuration(&pki), connector(A), 2)
        .unwrap()
        .bytes;
    let mut document = CoseSign1::from_slice(&forged).unwrap();
    document.protected.header.key_id = trusted_key_id;
    document.protected.original_data = None;
    let forged = document.to_vec().unwrap();

    let error = refusal(verifier.verify(&forged, connector(A)));
    assert!(matches!(error, DocumentError::Malformed(_)), "{error}");
}

/// Documents arrive from the network. Nothing in them may panic the agent.
#[test]
fn hostile_input_is_refused_without_panicking() {
    let pki = fresh_pki();
    let mut verifier = verifier(&pki);
    let valid = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    let mut inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0xff; 64],
        b"not cbor at all".to_vec(),
        vec![0u8; 300 * 1024],
    ];
    for cut in [1, 10, valid.len() / 2, valid.len() - 1] {
        inputs.push(valid[..cut].to_vec());
    }
    for input in inputs {
        assert!(verifier.verify(&input, connector(A)).is_err());
    }
}

#[test]
fn an_expired_signing_certificate_is_refused() {
    let pki = fresh_pki();
    let ca_pem = std::fs::read_to_string(pki.path(pki_files::CONFIG_SIGNING_CA_CERT)).unwrap();
    let ca_key = KeyPair::from_pem(
        &std::fs::read_to_string(pki.path(pki_files::CONFIG_SIGNING_CA_KEY)).unwrap(),
    )
    .unwrap();
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name("expired signer");
    params.subject_alt_names = vec![SanType::URI(
        development().configuration_signer_uri().try_into().unwrap(),
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    params.serial_number = Some(random_serial().unwrap());
    let an_hour_ago = time::OffsetDateTime::now_utc() - time::Duration::hours(1);
    params.not_before = an_hour_ago - time::Duration::days(1);
    params.not_after = an_hour_ago;
    let certificate = params.signed_by(&key, &issuer).unwrap();

    let bytes = signer_from(
        &key.serialize_pem(),
        &format!("{}{ca_pem}", certificate.pem()),
    )
    .sign(&configuration(&pki), connector(A), 1)
    .unwrap()
    .bytes;
    let error = refusal(verifier(&pki).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::Untrusted(_))),
        "{error}"
    );
}

/// A laptop's clock can run minutes behind after it wakes. A certificate
/// issued a moment ago is then "not yet valid", which the agent must be able
/// to tell apart from a bad signer: it waits for its clock, not for a fix.
#[test]
fn a_signing_certificate_not_yet_valid_is_a_clock_behind() {
    let pki = fresh_pki();
    let ca_pem = std::fs::read_to_string(pki.path(pki_files::CONFIG_SIGNING_CA_CERT)).unwrap();
    let ca_key = KeyPair::from_pem(
        &std::fs::read_to_string(pki.path(pki_files::CONFIG_SIGNING_CA_KEY)).unwrap(),
    )
    .unwrap();
    let issuer = Issuer::from_ca_cert_pem(&ca_pem, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name("future signer");
    params.subject_alt_names = vec![SanType::URI(
        development().configuration_signer_uri().try_into().unwrap(),
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    params.serial_number = Some(random_serial().unwrap());
    let in_an_hour = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    params.not_before = in_an_hour;
    params.not_after = in_an_hour + time::Duration::days(1);
    let certificate = params.signed_by(&key, &issuer).unwrap();

    let bytes = signer_from(
        &key.serialize_pem(),
        &format!("{}{ca_pem}", certificate.pem()),
    )
    .sign(&configuration(&pki), connector(A), 1)
    .unwrap()
    .bytes;
    let error = refusal(verifier(&pki).verify(&bytes, connector(A)));
    assert!(
        matches!(error, DocumentError::Signer(SignerRefusal::NotYetValid)),
        "{error}"
    );
}

/// Re-signs a document after `change` has altered it, as a control plane
/// holding a genuine signing key could. Lets a test produce a *correctly
/// signed* document with contents `DocumentSigner` would never produce.
fn resign(pki: &DevPki, change: impl FnOnce(&mut CoseSign1)) -> Vec<u8> {
    let issued = ConfigurationSigningAuthority::load(pki.dir(), development())
        .unwrap()
        .issue(AN_HOUR)
        .unwrap();
    let bytes = DocumentSigner::new(&issued)
        .unwrap()
        .sign(&configuration(pki), connector(A), 1)
        .unwrap()
        .bytes;
    let mut document = CoseSign1::from_slice(&bytes).unwrap();
    change(&mut document);
    document.protected.original_data = None;

    let key = boring::pkey::PKey::private_key_from_pem(issued.private_key_pem().as_bytes())
        .unwrap()
        .ec_key()
        .unwrap();
    let signature = boring::ecdsa::EcdsaSig::sign(&sha256(&document.tbs_data(b"")), &key).unwrap();
    let mut raw = signature.r().to_vec_padded(32).unwrap();
    raw.extend(signature.s().to_vec_padded(32).unwrap());
    document.signature = raw;
    document.to_vec().unwrap()
}

/// A correctly signed document in a schema this agent does not know is
/// refused as such — not as a bad signature — so the control plane can tell
/// "this agent is too old for this document" from "something forged it".
#[test]
fn a_document_in_an_unknown_schema_is_refused_as_such() {
    let pki = fresh_pki();
    let resigned = resign(&pki, |document| {
        for (label, value) in &mut document.protected.header.rest {
            if *label == coset::Label::Text("chord.schema".to_owned()) {
                *value = coset::cbor::Value::from(6_u64);
            }
        }
    });

    let error = refusal(verifier(&pki).verify(&resigned, connector(A)));
    assert!(
        matches!(error, DocumentError::UnsupportedSchema(6)),
        "{error}"
    );
    assert_eq!(error.ack_result(), AckResult::RejectedSchema);
}

/// A signature proves who wrote a document, not that its contents make
/// sense. One that verifies but cannot be acted on is refused as invalid, so
/// the control plane sees a compiler bug rather than a forgery.
#[test]
fn a_correctly_signed_document_with_unusable_contents_is_refused_as_invalid() {
    use prost::Message;

    let pki = fresh_pki();
    let unusable = [
        chord_proto::v1::DesiredState {
            relays: vec![],
            ..Default::default()
        },
        chord_proto::v1::DesiredState {
            relays: vec![chord_proto::v1::RelayEndpoint {
                url: "http://not-https.example".to_owned(),
            }],
            overlay_address: "100.96.0.2".to_owned(),
            ..Default::default()
        },
        chord_proto::v1::DesiredState {
            relays: vec![chord_proto::v1::RelayEndpoint {
                url: "https://relay.example".to_owned(),
            }],
            overlay_address: "not an address".to_owned(),
            ..Default::default()
        },
        // Valid relay and address, but no network to find the address in.
        chord_proto::v1::DesiredState {
            relays: vec![chord_proto::v1::RelayEndpoint {
                url: "https://relay.example".to_owned(),
            }],
            overlay_address: "100.96.0.2".to_owned(),
            trust_anchors: anchors(&pki).der().to_vec(),
            ..Default::default()
        },
        // A network, but no roots: an agent would trust nothing.
        chord_proto::v1::DesiredState {
            relays: vec![chord_proto::v1::RelayEndpoint {
                url: "https://relay.example".to_owned(),
            }],
            overlay_address: "100.96.0.2".to_owned(),
            overlay_network: Some(chord_proto::v1::OverlayNetwork {
                id: NETWORK.to_owned(),
                range: RANGE.to_owned(),
            }),
            ..Default::default()
        },
    ];
    for wire in unusable {
        let resigned = resign(&pki, |document| {
            document.payload = Some(wire.encode_to_vec());
        });
        let error = refusal(verifier(&pki).verify(&resigned, connector(A)));
        assert!(matches!(error, DocumentError::Invalid(_)), "{error}");
        assert_eq!(error.ack_result(), AckResult::RejectedInvalid);
    }
}

/// The policy is inside what was signed, so it arrives exactly as the control
/// plane compiled it, or the document does not verify at all.
#[test]
fn a_document_carries_the_connectors_policy() {
    let pki = fresh_pki();
    let bytes = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    let verified = verifier(&pki).verify(&bytes, connector(A)).unwrap();

    assert_eq!(verified.configuration.policy(), &policy());
}

/// A document that names no range stays schema 1, so an agent from before
/// ranges keeps accepting every document it accepted before.
#[test]
fn a_document_naming_no_range_is_schema_1() {
    let pki = fresh_pki();
    let bytes = signer(&pki)
        .sign(&configuration(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    assert_eq!(schema_of(&bytes), coset::cbor::Value::from(1_u64));
}

/// A range behind a connector needs schema 2, which an older agent refuses
/// whole rather than reading the grant as one for the connector itself.
#[test]
fn a_document_naming_a_range_is_schema_2_and_keeps_its_range() {
    let pki = fresh_pki();
    let bytes = signer(&pki)
        .sign(&configuration_reaching_behind(&pki), connector(A), 1)
        .unwrap()
        .bytes;

    assert_eq!(schema_of(&bytes), coset::cbor::Value::from(2_u64));
    let verified = verifier(&pki).verify(&bytes, connector(A)).unwrap();
    assert_eq!(verified.configuration.policy(), &policy_reaching_behind());
    let grant = &verified.configuration.policy().may_reach()[0];
    assert_eq!(grant.range_behind(), Some(BEHIND.parse().unwrap()));
}

/// Local ports need schema 5, which an older agent refuses whole rather than
/// running without the ports it was given. A configuration with none keeps
/// the schema it had.
#[test]
fn a_document_with_ports_is_schema_5_and_keeps_them() {
    let pki = fresh_pki();
    let port = |first, last, host: [u8; 4], on_host| {
        Port::new(
            PortRange::new(first, last).unwrap(),
            Ipv4Addr::from(host),
            on_host,
        )
        .unwrap()
    };
    let ports = vec![
        port(15432, 15432, [10, 0, 5, 20], 5432),
        port(9000, 9009, [10, 0, 5, 30], 9000),
    ];
    let without = configuration(&pki);
    let with = ConnectorConfiguration::new(
        without.relays().to_vec(),
        without.overlay_network(),
        without.overlay_address(),
        without.policy().clone(),
        without.trust_anchors().clone(),
        without.renewal(),
        ports.clone(),
    )
    .unwrap();

    let bytes = signer(&pki).sign(&with, connector(A), 1).unwrap().bytes;
    assert_eq!(schema_of(&bytes), coset::cbor::Value::from(5_u64));
    let verified = verifier(&pki).verify(&bytes, connector(A)).unwrap();
    assert_eq!(verified.configuration, with);
    assert_eq!(verified.configuration.ports(), ports);

    let bytes = signer(&pki).sign(&without, connector(A), 1).unwrap().bytes;
    assert_eq!(schema_of(&bytes), coset::cbor::Value::from(1_u64));
    assert_eq!(
        verifier(&pki)
            .verify(&bytes, connector(A))
            .unwrap()
            .configuration
            .ports(),
        []
    );
}

/// Globex's network, into which connector A may reach a range behind
/// connector 100.97.0.3.
fn globex() -> OverlayNetwork {
    OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.97.0.0/20").unwrap()
}

/// A grant into another network needs schema 4: an agent from before it
/// would read the grant as one into its own network.
#[test]
fn a_document_with_a_grant_into_another_network_is_schema_4_and_keeps_it() {
    let pki = fresh_pki();
    let across = Grant::behind(
        OverlayAddress::new(Ipv4Addr::new(100, 97, 0, 3)),
        "10.20.0.5/32".parse().unwrap(),
        GrantProtocol::Tcp,
        vec![PortRange::new(5432, 5432).unwrap()],
    )
    .unwrap()
    .elsewhere(globex());
    let policy = ConnectorPolicy::new(vec![across], vec![]);
    let configuration = ConnectorConfiguration::new(
        vec![HttpsUrl::parse("https://relay-a.example:4433").unwrap()],
        network(),
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
        policy.clone(),
        anchors(&pki),
        RenewalOverrides::none(),
        Vec::new(),
    )
    .unwrap();
    let bytes = signer(&pki)
        .sign(&configuration, connector(A), 1)
        .unwrap()
        .bytes;

    assert_eq!(schema_of(&bytes), coset::cbor::Value::from(4_u64));
    let verified = verifier(&pki).verify(&bytes, connector(A)).unwrap();
    assert_eq!(verified.configuration.policy(), &policy);
    assert_eq!(
        verified
            .configuration
            .policy()
            .network_of(OverlayAddress::new(Ipv4Addr::new(100, 97, 0, 3))),
        Some(globex())
    );
}

/// A schema 3 header promises an agent before schema 4 can read the
/// document safely, so one carrying a grant into another network under it
/// is refused rather than read as a grant within the connector's own.
#[test]
fn a_grant_into_another_network_under_schema_3_is_refused_as_invalid() {
    use prost::Message;

    let pki = fresh_pki();
    let resigned = resign(&pki, |document| {
        for (label, value) in &mut document.protected.header.rest {
            if *label == coset::Label::Text("chord.schema".to_owned()) {
                *value = coset::cbor::Value::from(3_u64);
            }
        }
        let mut wire =
            chord_proto::v1::DesiredState::decode(document.payload.as_deref().unwrap()).unwrap();
        let grant = &mut wire.policy.as_mut().unwrap().may_reach[0];
        grant.address = "100.97.0.3".to_owned();
        grant.range = "10.20.0.0/24".to_owned();
        grant.network = Some(chord_proto::v1::OverlayNetwork {
            id: globex().id().to_string(),
            range: globex().range().to_string(),
        });
        document.payload = Some(wire.encode_to_vec());
    });

    let error = refusal(verifier(&pki).verify(&resigned, connector(A)));
    assert!(matches!(error, DocumentError::BadPayload(_)), "{error}");
    assert_eq!(error.ack_result(), AckResult::RejectedInvalid);
}

/// A schema 1 header promises older agents can read the document safely, so
/// one carrying a range under it is refused rather than half understood.
#[test]
fn a_document_naming_a_range_under_schema_1_is_refused_as_invalid() {
    use prost::Message;

    let pki = fresh_pki();
    let resigned = resign(&pki, |document| {
        let mut wire =
            chord_proto::v1::DesiredState::decode(document.payload.as_deref().unwrap()).unwrap();
        let policy = wire.policy.as_mut().unwrap();
        policy.may_reach[0].range = BEHIND.to_owned();
        document.payload = Some(wire.encode_to_vec());
    });

    let error = refusal(verifier(&pki).verify(&resigned, connector(A)));
    assert!(matches!(error, DocumentError::BadPayload(_)), "{error}");
    assert_eq!(error.ack_result(), AckResult::RejectedInvalid);
}

/// What a control plane from before policies would send connector A: all
/// that a document needs, and nothing about what A may reach.
fn document_with_no_policy(pki: &DevPki) -> chord_proto::v1::DesiredState {
    chord_proto::v1::DesiredState {
        relays: vec![chord_proto::v1::RelayEndpoint {
            url: "https://relay.example".to_owned(),
        }],
        overlay_address: "100.96.0.2".to_owned(),
        trust_anchors: anchors(pki).der().to_vec(),
        overlay_network: Some(chord_proto::v1::OverlayNetwork {
            id: NETWORK.to_owned(),
            range: RANGE.to_owned(),
        }),
        ..Default::default()
    }
}

/// Deny by default: a document that says nothing about what its connector may
/// reach is a connector that may reach nothing, not one free to reach
/// anything.
#[test]
fn a_document_with_no_policy_permits_nothing() {
    use prost::Message;

    let pki = fresh_pki();
    let resigned = resign(&pki, |document| {
        document.payload = Some(document_with_no_policy(&pki).encode_to_vec());
    });

    let verified = verifier(&pki).verify(&resigned, connector(A)).unwrap();

    assert_eq!(verified.configuration.policy(), &ConnectorPolicy::none());
}

/// A grant an agent could not enforce makes the whole document unusable. It
/// is refused, never applied with that grant left out: an agent running some
/// of a policy would be running one nobody wrote.
#[test]
fn a_document_whose_policy_cannot_be_enforced_is_refused_as_invalid() {
    use chord_proto::v1::{Grant as WireGrant, GrantProtocol as Wire, PortRange as WirePorts};
    use prost::Message;

    let pki = fresh_pki();
    let grant = |address: &str, protocol: i32, ports: Vec<(u32, u32)>| WireGrant {
        address: address.to_owned(),
        protocol,
        ports: ports
            .into_iter()
            .map(|(first, last)| WirePorts { first, last })
            .collect(),
        range: String::new(),
        network: None,
        connector_id: String::new(),
    };
    let tcp = i32::from(Wire::Tcp);
    let unenforceable = [
        (
            grant("100.96.0.3", Wire::Unspecified.into(), vec![]),
            "no protocol",
        ),
        (
            grant("100.96.0.3", 99, vec![]),
            "a protocol added after this agent was built",
        ),
        (
            grant("100.96.0.3", Wire::Any.into(), vec![(80, 80)]),
            "ports for any, which is every port already",
        ),
        (
            grant("100.96.0.3", Wire::Icmp.into(), vec![(80, 80)]),
            "ports for icmp",
        ),
        (
            grant("100.96.0.3", tcp, vec![(80, 70_000)]),
            "a port past 65535",
        ),
        (
            grant("100.96.0.3", tcp, vec![(90, 80)]),
            "a range that runs backwards",
        ),
        (grant("not an address", tcp, vec![(80, 80)]), "no address"),
        (grant("", tcp, vec![]), "no connector named"),
        (
            grant("100.97.0.3", tcp, vec![(80, 80)]),
            "an address in another network",
        ),
        (
            grant("100.96.0.2", tcp, vec![(80, 80)]),
            "the connector's own address",
        ),
        (
            WireGrant {
                connector_id: "db-1".to_owned(),
                ..grant("100.96.0.3", tcp, vec![(80, 80)])
            },
            "a name where a connector's id belongs",
        ),
    ];

    for (grant, why) in unenforceable {
        let mut wire = document_with_no_policy(&pki);
        wire.policy = Some(chord_proto::v1::ConnectorPolicy {
            may_reach: vec![grant],
            reachable_by: vec![],
        });
        let resigned = resign(&pki, |document| {
            document.payload = Some(wire.encode_to_vec());
        });

        let error = refusal(verifier(&pki).verify(&resigned, connector(A)));

        assert!(matches!(error, DocumentError::Invalid(_)), "{why}: {error}");
        assert_eq!(error.ack_result(), AckResult::RejectedInvalid, "{why}");
    }
}

#[test]
fn a_configuration_refuses_values_no_agent_could_use() {
    let pki = fresh_pki();
    let address = OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2));

    let relays = || vec![HttpsUrl::parse("https://relay-a.example:4433").unwrap()];
    let with_policy = |relays, address, policy| {
        ConnectorConfiguration::new(
            relays,
            network(),
            address,
            policy,
            anchors(&pki),
            RenewalOverrides::none(),
            Vec::new(),
        )
    };
    let with = |relays, address| with_policy(relays, address, ConnectorPolicy::none());

    assert!(
        with(vec![], address).is_err(),
        "a configuration with no relay has nowhere to send traffic"
    );
    assert!(
        with(relays(), OverlayAddress::new(Ipv4Addr::new(100, 97, 0, 2))).is_err(),
        "an address outside the connector's network is not its address"
    );
    assert!(
        with(relays(), network().gateway()).is_err(),
        "the relay's address is never a connector's"
    );

    let reaching = |reached| {
        let grant = Grant::new(reached, GrantProtocol::Any, vec![]).unwrap();
        with_policy(relays(), address, ConnectorPolicy::new(vec![grant], vec![]))
    };
    assert!(reaching(OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 3))).is_ok());
    assert!(
        reaching(OverlayAddress::new(Ipv4Addr::new(100, 97, 0, 3))).is_err(),
        "a grant of an address in another network permits nothing a relay would carry"
    );
    assert!(
        reaching(address).is_err(),
        "a connector is not granted its own address"
    );
    assert!(RenewalOverrides::renew_at_percent_of_lifetime(0).is_err());
    assert!(RenewalOverrides::renew_at_percent_of_lifetime(100).is_err());
    assert!(RenewalOverrides::renew_at_percent_of_lifetime(50).is_ok());

    assert!(TrustAnchors::from_der(vec![]).is_err());
    assert!(TrustAnchors::from_der(vec![b"garbage".to_vec()]).is_err());

    // A connector's certificate chains to the root, but is not a root.
    let identity_dir = pki.dir().join("identity-not-a-ca");
    pki.issue_identity(&identity_dir, connector(A), &IdentityShape::Valid)
        .unwrap();
    let leaf = TrustAnchors::from_pem(
        &std::fs::read(identity_dir.join(identity_files::CERTIFICATE)).unwrap(),
    );
    assert!(
        leaf.is_err(),
        "a leaf certificate must not become a trust anchor"
    );
}
