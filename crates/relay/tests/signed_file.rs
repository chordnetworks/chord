//! A relay run from a file `chord ca sign` wrote, with no control plane.
//!
//! Each test makes a throwaway PKI, signs a permissions file naming two
//! connectors with it, and binds a relay told only `--configuration`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chord_ca::permissions::PermissionsFile;
use chord_ca::{DevPki, DevPkiOptions, pki_files};
use chord_common::{ConnectorId, RelayName, TrustDomain};
use chord_identity::TrustAnchors;
use chord_identity::verification::ConnectorTrust;
use chord_relay::config::LoadedRelayConfig;
use chord_relay::server::RelayServer;
use chord_relay::signed_file::SignedFileSettings;

const WEB: &str = "00000000-0000-4000-8000-00000000000a";
const DB: &str = "00000000-0000-4000-8000-00000000000b";

fn development() -> TrustDomain {
    TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "chord-relay-signed-{}-{name}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn new_pki(name: &str) -> DevPki {
    DevPki::create(
        &scratch(name),
        &DevPkiOptions {
            trust_domain: development(),
            server_names: vec!["localhost".to_owned()],
            server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
        },
    )
    .unwrap()
}

/// web-1 may reach Postgres on db-1, signed by `pki` into a file in it.
fn signed_by(pki: &DevPki) -> PathBuf {
    let compiled = PermissionsFile::parse(&format!(
        r#"
        [network]
        id = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20"
        range = "100.96.0.0/24"

        [[connectors]]
        name = "web-1"
        id = "{WEB}"
        address = "100.96.0.2"
        relays = ["https://localhost:4433"]

        [[connectors]]
        name = "db-1"
        id = "{DB}"
        address = "100.96.0.3"
        relays = ["https://localhost:4433"]

        [[permissions]]
        from = "web-1"
        to = "db-1"
        protocol = "tcp"
        ports = ["5432"]
        "#
    ))
    .unwrap()
    .compile()
    .unwrap();
    let signed = chord_ca::sign::sign(
        pki.dir(),
        development(),
        &compiled,
        Duration::from_secs(3600),
    )
    .unwrap();
    let path = pki.path("chord.signed");
    std::fs::write(&path, signed).unwrap();
    path
}

/// A relay of `pki`'s, told by `file` and nothing else.
fn relay_from(pki: &DevPki, file: PathBuf) -> LoadedRelayConfig {
    let certificate = pki
        .issue_relay_certificate(
            &RelayName::parse("relay-1").unwrap(),
            &["localhost".to_owned()],
            &[Ipv4Addr::LOCALHOST.into()],
        )
        .unwrap();
    let root = pki.path(pki_files::ROOT_CERT);
    LoadedRelayConfig {
        listen: (Ipv4Addr::LOCALHOST, 0).into(),
        cert_path: certificate.certificate.to_str().unwrap().to_owned(),
        key_path: certificate.key.to_str().unwrap().to_owned(),
        connector_trust: ConnectorTrust::load(
            &pki.path(pki_files::CONNECTOR_CA_CERT),
            development(),
        )
        .unwrap(),
        cluster: None,
        metrics_listen: None,
        control: None,
        signed_file: Some(SignedFileSettings {
            path: file,
            anchors: TrustAnchors::from_pem(&std::fs::read(&root).unwrap()).unwrap(),
            trust_domain: development(),
        }),
    }
}

#[tokio::test]
async fn every_document_in_the_file_is_held_from_the_start() {
    let pki = new_pki("held");
    let relay = RelayServer::bind(relay_from(&pki, signed_by(&pki)))
        .await
        .unwrap();
    let documents = relay.held_documents();

    assert_eq!(documents.len(), 2);
    assert!(
        documents.is_relay_synced(),
        "with nothing more to come, the relay admits connectors at once"
    );
    let db = documents.get(ConnectorId::parse(DB).unwrap()).unwrap();
    assert_eq!(db.address.to_string(), "100.96.0.3");
    assert_eq!(db.policy.reachable_by().len(), 1);
}

#[tokio::test]
async fn a_file_signed_by_another_pki_stops_the_relay_starting() {
    let ours = new_pki("ours");
    let theirs = new_pki("theirs");
    let refused = RelayServer::bind(relay_from(&ours, signed_by(&theirs))).await;

    let Err(error) = refused else {
        panic!("a relay must not start on documents it cannot verify");
    };
    assert!(error.to_string().contains("was refused"), "{error}");
}
