//! `chord status`: what this machine's connector is, read from its identity
//! directory alone.
//!
//! It dials nothing and asks no running connector, so it answers the same
//! whether the connector is running, stopped or has never started: who it
//! is, when its certificate expires, the configuration it last applied,
//! verified again exactly as the connector verifies it on start, and whether
//! what it exchanges with each other connector is encrypted.

use std::fmt::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chord_common::identity::identity_files;
use chord_common::{ConnectorId, ConnectorPolicy, OverlayAddress};
use chord_identity::{Expiry, day_in_words};

use crate::desired_state::ConfigurationKeeper;
use crate::encryption::{EncryptedWith, encrypted_with_at};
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
            match StateStore::beside_identity(identity_dir).load_encrypted() {
                Ok(encrypted_with) => {
                    description += &traffic_with_each(configuration.policy(), &encrypted_with);
                }
                Err(error) => {
                    let _ = writeln!(
                        description,
                        "cannot tell which traffic is encrypted: {error}"
                    );
                }
            }
        }
        None => {
            let _ = writeln!(description, "no configuration yet");
        }
    }
    Ok(description)
}

/// Whether what is exchanged with each connector of `policy` is encrypted, a
/// line each.
fn traffic_with_each(policy: &ConnectorPolicy, encrypted_with: &EncryptedWith) -> String {
    policy
        .peers()
        .into_iter()
        .map(|(address, connector)| traffic_with(address, connector, encrypted_with))
        .collect()
}

fn traffic_with(
    address: OverlayAddress,
    connector: Option<ConnectorId>,
    encrypted_with: &EncryptedWith,
) -> String {
    let encrypted = match connector {
        Some(connector) => encrypted_with.get(&connector).copied(),
        None => encrypted_with_at(encrypted_with, address).map(|(_, encrypted)| encrypted),
    };
    match encrypted.map(|encrypted| encrypted.agreed) {
        Some(Some(agreed)) => {
            let since = day_in_words(agreed);
            return format!("traffic with {address} is encrypted between the two, since {since}\n");
        }
        // Only this side is known to keep to it.
        Some(None) => {
            return format!(
                "traffic with {address} is stopped: that connector can encrypt, but the two have not agreed a key. This one sends it nothing readable and accepts nothing readable from it; what it sends may still be readable on the way\n"
            );
        }
        None => {}
    }
    if connector.is_some() {
        return format!(
            "traffic with {address} is not encrypted: that connector has not answered. It may not be connected, or may be too old to encrypt\n"
        );
    }
    format!(
        "traffic with {address} is not encrypted: the signed permissions were signed by an older chord, and do not name the connector there\n"
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use chord_ca::{DevPki, DevPkiOptions, IdentityShape, pki_files};
    use chord_common::{
        ConnectorId, ConnectorPolicy, Grant, GrantProtocol, HttpsUrl, OverlayAddress,
        OverlayNetwork, TrustDomain,
    };
    use chord_identity::{ConfigurationSigningAuthority, TrustAnchors};
    use chord_proto::{ConnectorConfiguration, DocumentSigner, RenewalOverrides};

    use super::*;
    use crate::encryption::Encrypted;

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
        configure(&pki, &identity_dir, ConnectorPolicy::none());

        let description = describe(&identity_dir).unwrap();
        assert!(
            description.contains("address 100.96.0.2 in network "),
            "{description}"
        );
        assert!(
            description.ends_with("relay https://relay-1:4433\n"),
            "{description}"
        );
    }

    /// Saves the configuration with `policy`, signed, as the connector does.
    fn configure(pki: &DevPki, identity_dir: &Path, policy: ConnectorPolicy) {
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
            policy,
            anchors,
            RenewalOverrides::none(),
            Vec::new(),
        )
        .unwrap();
        let document = DocumentSigner::new(&signing)
            .unwrap()
            .sign(&configuration, ConnectorId::parse(A).unwrap(), 1)
            .unwrap();
        StateStore::beside_identity(identity_dir)
            .save_document(&document.bytes)
            .unwrap();
    }

    /// One connector encrypted with, one that has not answered, one the
    /// permissions do not name, and one that no key was agreed with.
    #[test]
    fn whether_traffic_is_encrypted_is_said_for_each_connector() {
        let (pki, identity_dir) = enrolled("encrypted");
        let id = |last: char| {
            ConnectorId::parse(&format!("00000000-0000-4000-8000-00000000000{last}")).unwrap()
        };
        let at = |host| OverlayAddress::new(Ipv4Addr::new(100, 96, 0, host));
        let to = |host| Grant::new(at(host), GrantProtocol::Any, vec![]).unwrap();
        let policy = ConnectorPolicy::new(
            vec![
                to(3).with_connector(id('b')),
                to(4).with_connector(id('c')),
                to(6).with_connector(id('d')),
            ],
            vec![to(5)],
        );
        configure(&pki, &identity_dir, policy);
        let encrypted = Encrypted {
            at: at(3),
            agreed: Some(UNIX_EPOCH + Duration::from_secs(1_798_588_800)),
        };
        let only_proved = Encrypted {
            at: at(6),
            agreed: None,
        };
        StateStore::beside_identity(&identity_dir)
            .save_encrypted(&EncryptedWith::from([
                (id('b'), encrypted),
                (id('d'), only_proved),
            ]))
            .unwrap();

        let lines = "traffic with 100.96.0.3 is encrypted between the two, since 30 December 2026\n\
                 traffic with 100.96.0.4 is not encrypted: that connector has not answered. It may not be connected, or may be too old to encrypt\n\
                 traffic with 100.96.0.5 is not encrypted: the signed permissions were signed by an older chord, and do not name the connector there\n\
                 traffic with 100.96.0.6 is stopped: that connector can encrypt, but the two have not agreed a key. This one sends it nothing readable and accepts nothing readable from it; what it sends may still be readable on the way\n";
        let description = describe(&identity_dir).unwrap();
        assert!(description.ends_with(lines), "{description}");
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
