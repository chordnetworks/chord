//! `chord status`: what this machine's connector is, read from its identity
//! directory alone.
//!
//! It dials nothing and asks no running connector, so it answers the same
//! whether the connector is running, stopped or has never started: who it
//! is, when its certificate expires, and the configuration it last applied,
//! verified again exactly as the connector verifies it on start.

use std::fmt::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chord_common::identity::identity_files;
use chord_identity::Expiry;

use crate::desired_state::ConfigurationKeeper;
use crate::identity::IdentityStore;
use crate::state::StateStore;

/// Describes the connector whose identity is in `identity_dir`, a line per
/// fact, or says why it cannot.
pub fn describe(identity_dir: &Path) -> Result<String, String> {
    let identity = IdentityStore::new(identity_dir);
    if !identity.is_enrolled() {
        return Err(format!(
            "{} holds no identity: this machine has not enrolled",
            identity_dir.display()
        ));
    }
    let certificate = identity.certificate()?;
    let keeper = ConfigurationKeeper::load(
        StateStore::beside_identity(identity_dir),
        certificate.connector,
        certificate.trust_domain,
        identity.trust_bundle()?,
    );

    let mut description = String::new();
    let _ = writeln!(description, "connector {}", certificate.connector);
    let now = SystemTime::now();
    let expires = u64::try_from(certificate.expires_unix_seconds).unwrap_or(0);
    let expiry = Expiry {
        at: UNIX_EPOCH + Duration::from_secs(expires),
    };
    // A connector on Chord's cloud renews its own certificate, so nobody is
    // told to.
    let signed_file_mode = identity_dir
        .join(identity_files::SIGNED_PERMISSIONS)
        .is_file();
    let renew = if signed_file_mode && expiry.is_near(now) {
        ", run `chord server renew`"
    } else {
        ""
    };
    let _ = writeln!(description, "certificate {}{renew}", expiry.in_words(now));
    match keeper.watch().borrow().as_ref() {
        Some(configuration) => {
            let _ = writeln!(
                description,
                "address {} in network {}",
                configuration.overlay_address(),
                configuration.overlay_network()
            );
            for relay in configuration.relays() {
                let _ = writeln!(description, "relay {relay}");
            }
        }
        None => {
            let _ = writeln!(description, "no configuration yet");
        }
    }
    Ok(description)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use chord_ca::{DevPki, DevPkiOptions, IdentityShape, pki_files};
    use chord_common::{
        ConnectorId, ConnectorPolicy, HttpsUrl, OverlayAddress, OverlayNetwork, TrustDomain,
    };
    use chord_identity::{ConfigurationSigningAuthority, TrustAnchors};
    use chord_proto::{ConnectorConfiguration, DocumentSigner, RenewalOverrides};

    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";

    fn scratch(name: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chord-status-{}-{name}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    /// A PKI, and connector A's identity issued from it.
    fn enrolled(name: &str) -> (DevPki, std::path::PathBuf) {
        let pki = DevPki::create(
            &scratch(&format!("{name}-pki")),
            &DevPkiOptions {
                trust_domain: development(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let identity_dir = scratch(&format!("{name}-identity"));
        pki.issue_identity(
            &identity_dir,
            ConnectorId::parse(A).unwrap(),
            &IdentityShape::Valid,
        )
        .unwrap();
        (pki, identity_dir)
    }

    #[test]
    fn an_enrolled_connector_with_no_configuration_says_so() {
        let (_pki, identity_dir) = enrolled("bare");
        let description = describe(&identity_dir).unwrap();
        assert!(
            description.starts_with(&format!("connector {A}\n")),
            "{description}"
        );
        assert!(
            description.contains("certificate expires "),
            "{description}"
        );
        assert!(
            description.ends_with("no configuration yet\n"),
            "{description}"
        );
    }

    #[test]
    fn a_saved_configuration_gives_the_address_and_relays() {
        let (pki, identity_dir) = enrolled("configured");
        let anchors =
            TrustAnchors::from_pem(&std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap())
                .unwrap();
        let signing = ConfigurationSigningAuthority::load(pki.dir(), development())
            .unwrap()
            .issue(Duration::from_secs(60 * 60))
            .unwrap();
        let configuration = ConnectorConfiguration::new(
            vec![HttpsUrl::parse("https://relay-1:4433").unwrap()],
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap(),
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
            ConnectorPolicy::none(),
            anchors,
            RenewalOverrides::none(),
            Vec::new(),
        )
        .unwrap();
        let document = DocumentSigner::new(&signing)
            .unwrap()
            .sign(&configuration, ConnectorId::parse(A).unwrap(), 1)
            .unwrap();
        StateStore::beside_identity(&identity_dir)
            .save_document(&document.bytes)
            .unwrap();

        let description = describe(&identity_dir).unwrap();
        assert!(
            description.contains("address 100.96.0.2 in network "),
            "{description}"
        );
        assert!(
            description.contains("relay https://relay-1:4433"),
            "{description}"
        );
    }

    /// Only a connector that runs from a signed file is told to renew: on
    /// Chord's cloud it renews itself.
    #[test]
    fn a_certificate_about_to_expire_says_to_renew_in_signed_file_mode() {
        let (pki, identity_dir) = enrolled("near");
        let connector = ConnectorId::parse(A).unwrap();
        pki.issue_identity_lasting(&identity_dir, connector, Duration::from_secs(60 * 60))
            .unwrap();
        let description = describe(&identity_dir).unwrap();
        assert!(description.contains("(0 days)\n"), "{description}");

        std::fs::write(identity_dir.join(identity_files::SIGNED_PERMISSIONS), "").unwrap();
        let description = describe(&identity_dir).unwrap();
        assert!(
            description.contains("(0 days), run `chord server renew`\n"),
            "{description}"
        );
    }

    #[test]
    fn an_empty_directory_has_not_enrolled() {
        let error = describe(&scratch("empty")).unwrap_err();
        assert!(error.contains("has not enrolled"), "{error}");
    }
}
