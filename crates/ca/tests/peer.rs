//! Which certificates one connector accepts as another's, against a real
//! development PKI and one of each other kind of certificate it issues.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use boring::x509::X509;
use chord_ca::{DevPki, DevPkiOptions, IdentityShape, pki_files};
use chord_common::identity::identity_files;
use chord_common::{ConnectorId, RelayName, TrustDomain};
use chord_identity::{
    ConfigurationSigningAuthority, OwnProof, PeerRefusal, TrustAnchors, verify_peer,
};

const AN_HOUR: Duration = Duration::from_secs(60 * 60);

fn connector(last: char) -> ConnectorId {
    ConnectorId::parse(&format!("00000000-0000-4000-8000-00000000000{last}")).unwrap()
}

fn development() -> TrustDomain {
    TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
}

fn pki(name: &str) -> DevPki {
    let dir = std::env::temp_dir().join(format!("chord-peer-{}-{name}", std::process::id()));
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

fn chain_in(path: &Path) -> Vec<Vec<u8>> {
    X509::stack_from_pem(&std::fs::read(path).unwrap())
        .unwrap()
        .iter()
        .map(|certificate| certificate.to_der().unwrap())
        .collect()
}

/// `last`'s chain, made as `shape` says.
fn shaped(pki: &DevPki, last: char, shape: &IdentityShape) -> Vec<Vec<u8>> {
    let dir: PathBuf = pki.dir().join("shaped");
    pki.issue_identity(&dir, connector(last), shape).unwrap();
    chain_in(&dir.join(identity_files::CERTIFICATE))
}

#[test]
fn only_the_expected_connectors_certificate_is_accepted() {
    let pki = pki("expected");
    let anchors =
        TrustAnchors::from_pem(&std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap()).unwrap();
    let judge = |chain: &[Vec<u8>]| verify_peer(chain, &anchors, &development(), connector('a'));

    let identity = pki.identity_lasting(connector('a'), AN_HOUR).unwrap();
    let own = OwnProof::from_pem(
        identity.private_key_pem.as_bytes(),
        identity.certificate_pem.as_bytes(),
    )
    .unwrap();
    let accepted = judge(own.certificates()).unwrap();
    let signature = own.sign(b"a statement").unwrap();
    assert!(accepted.has_signed(b"a statement", &signature));
    assert!(!accepted.has_signed(b"another statement", &signature));
    assert!(!accepted.has_signed(b"a statement", b"not a signature"));

    // Another connector's certificate, and another connector's signature.
    let other = pki.identity_lasting(connector('b'), AN_HOUR).unwrap();
    let other = OwnProof::from_pem(
        other.private_key_pem.as_bytes(),
        other.certificate_pem.as_bytes(),
    )
    .unwrap();
    assert!(matches!(
        judge(other.certificates()),
        Err(PeerRefusal::AnotherConnector(_))
    ));
    assert!(!accepted.has_signed(b"a statement", &other.sign(b"a statement").unwrap()));

    // Every other kind of certificate from the same root.
    let relay = pki
        .issue_relay_certificate(
            &RelayName::parse("lab-1").unwrap(),
            &[],
            &[Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
    let signer = ConfigurationSigningAuthority::load(pki.dir(), development())
        .unwrap()
        .issue(AN_HOUR)
        .unwrap();
    let signer: Vec<Vec<u8>> = X509::stack_from_pem(signer.chain_pem().as_bytes())
        .unwrap()
        .iter()
        .map(|certificate| certificate.to_der().unwrap())
        .collect();
    for (what, chain) in [
        ("a relay's", chain_in(&relay.certificate)),
        ("the configuration signer's", signer),
        (
            "the control gateway's",
            chain_in(&pki.path(pki_files::CONTROL_CERT)),
        ),
        (
            "one the root signed itself",
            shaped(&pki, 'a', &IdentityShape::SignedByRoot),
        ),
    ] {
        assert_eq!(
            judge(&chain).err(),
            Some(PeerRefusal::NotAConnectors),
            "{what}"
        );
    }

    // The right connector, by a certificate that proves nothing.
    let expired = shaped(&pki, 'a', &IdentityShape::Expired);
    assert!(matches!(judge(&expired), Err(PeerRefusal::Untrusted(_))));
    let elsewhere = IdentityShape::InTrustDomain(TrustDomain::parse("elsewhere.example").unwrap());
    assert!(matches!(
        judge(&shaped(&pki, 'a', &elsewhere)),
        Err(PeerRefusal::AnotherConnector(_))
    ));
    let stranger = shaped(&self::pki("stranger"), 'a', &IdentityShape::Valid);
    assert!(matches!(judge(&stranger), Err(PeerRefusal::Untrusted(_))));
    assert!(matches!(
        judge(&own.certificates()[..1]),
        Err(PeerRefusal::Untrusted(_))
    ));
    assert_eq!(judge(&[]).err(), Some(PeerRefusal::NoCertificate));
    assert_eq!(
        judge(&[b"not a certificate".to_vec()]).err(),
        Some(PeerRefusal::Unparseable)
    );
}
