//! A relay run from a file `chord ca sign` wrote, with no control plane.
//!
//! Each test makes a throwaway PKI, signs a permissions file naming one or
//! two connectors with it, and binds a relay told only `--configuration`.
//! The tests of a file signed again run the relay, rewrite the file, and wait
//! for the relay to take it, as `chord server allow` leaves it to.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chord_ca::permissions::PermissionsFile;
use chord_ca::{DevPki, DevPkiOptions, pki_files};
use chord_common::{ConnectorId, RelayName, TrustDomain};
use chord_identity::TrustAnchors;
use chord_identity::verification::ConnectorTrust;
use chord_relay::auth::{Authenticator, ConnectorAuthenticator};
use chord_relay::config::LoadedRelayConfig;
use chord_relay::documents::DocumentChange;
use chord_relay::server::RelayServer;
use chord_relay::signed_file::SignedFileSettings;

const WEB: &str = "00000000-0000-4000-8000-00000000000a";
const DB: &str = "00000000-0000-4000-8000-00000000000b";

/// How long a relay may take to notice a file signed again: the plan's bound,
/// over twice the relay's own check.
const NOTICED_WITHIN: Duration = Duration::from_secs(5);

const NETWORK: &str = r#"
[network]
id = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20"
range = "100.96.0.0/24"
"#;

const WEB_1: &str = r#"
[[connectors]]
name = "web-1"
id = "00000000-0000-4000-8000-00000000000a"
address = "100.96.0.2"
relays = ["https://localhost:4433"]
"#;

const DB_1: &str = r#"
[[connectors]]
name = "db-1"
id = "00000000-0000-4000-8000-00000000000b"
address = "100.96.0.3"
relays = ["https://localhost:4433"]
"#;

const POSTGRES: &str = r#"
[[permissions]]
from = "web-1"
to = "db-1"
protocol = "tcp"
ports = ["5432"]
"#;

const PING: &str = r#"
[[permissions]]
from = "web-1"
to = "db-1"
protocol = "icmp"
"#;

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

/// The network and `blocks` of the permissions file, signed by `pki` into
/// `path`.
fn sign_into(pki: &DevPki, path: &Path, blocks: &[&str]) {
    let compiled = PermissionsFile::parse(&format!("{NETWORK}{}", blocks.concat()))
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
    std::fs::write(path, signed).unwrap();
}

/// `blocks`, signed by `pki` into the file `chord server` keeps beside it,
/// so each signing is newer than the last however quickly they follow.
fn signed_with(pki: &DevPki, blocks: &[&str]) -> PathBuf {
    let path = pki.path("permissions.signed");
    sign_into(pki, &path, blocks);
    path
}

/// web-1 may reach Postgres on db-1, signed by `pki` into a file in it.
fn signed_by(pki: &DevPki) -> PathBuf {
    signed_with(pki, &[WEB_1, DB_1, POSTGRES])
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
        print_traffic: None,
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

#[tokio::test]
async fn a_connector_added_to_the_file_is_admitted_without_a_restart() {
    let pki = new_pki("added");
    let file = signed_with(&pki, &[WEB_1]);
    let relay = RelayServer::bind(relay_from(&pki, file.clone()))
        .await
        .unwrap();
    // The same decision the relay makes when a connector's handshake is done.
    let admission = ConnectorAuthenticator::new(relay.held_documents());
    let db = ConnectorId::parse(DB).unwrap();
    assert!(
        admission.authenticate(&db).await.is_err(),
        "db-1 is not in the file yet"
    );
    tokio::spawn(relay.run_until(std::future::pending()));

    sign_into(&pki, &file, &[WEB_1, DB_1]);

    let admitted = tokio::time::timeout(NOTICED_WITHIN, async {
        loop {
            if let Ok(admitted) = admission.authenticate(&db).await {
                return admitted;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the relay admits db-1 once the file names it");
    assert_eq!(admitted.node.address.to_string(), "100.96.0.3");
}

#[tokio::test]
async fn a_permission_added_to_the_file_reaches_a_connected_node() {
    let pki = new_pki("permission");
    let file = signed_with(&pki, &[WEB_1, DB_1, POSTGRES]);
    let relay = RelayServer::bind(relay_from(&pki, file.clone()))
        .await
        .unwrap();
    let web = ConnectorId::parse(WEB).unwrap();
    // What web-1's session, admitted before the change, goes on following.
    let mut followed = relay.held_documents().follow(web).unwrap();
    let before = followed.current();
    assert_eq!(before.policy.may_reach().len(), 1);
    tokio::spawn(relay.run_until(std::future::pending()));

    // At once: within the same second, the new file is still newer.
    sign_into(&pki, &file, &[WEB_1, DB_1, POSTGRES, PING]);

    let change = tokio::time::timeout(NOTICED_WITHIN, followed.next_change())
        .await
        .expect("the relay takes the file signed again");
    let DocumentChange::Newer(after) = change else {
        panic!("web-1 is still in the file, so its document is not withdrawn");
    };
    assert!(after.generation > before.generation);
    assert_eq!(after.policy.may_reach().len(), 2);
}
