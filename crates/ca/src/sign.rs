//! `chord ca sign`: a permissions file made into every connector's signed
//! document, for running Chord with no control plane.
//!
//! Each connector's document is built and signed exactly as Chord's hosted
//! control plane builds and signs one: its relays, its network and address, its policy, and the PKI's root as the
//! roots to trust. One signing certificate signs them all and lasts
//! `lifetime`. A document verifies only while that certificate is valid, so
//! the lifetime is how long the relay and connectors can keep starting from
//! the file before it must be signed again.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chord_common::TrustDomain;
use chord_identity::{AuthorityError, ConfigurationSigningAuthority, TrustAnchors};
use chord_proto::v1::ConnectorDocument;
use chord_proto::{
    ConfigurationError, ConnectorConfiguration, DocumentSigner, RenewalOverrides, SigningError,
    signed_file,
};
use thiserror::Error;

use crate::permissions::Compiled;
use crate::pki_files;

#[derive(Debug, Error)]
pub enum SignError {
    #[error("cannot use the PKI's configuration signing CA: {0}")]
    Authority(#[from] AuthorityError),

    #[error("cannot read the PKI's root, {path}: {reason}")]
    Root { path: String, reason: String },

    #[error("connector {name:?} cannot be configured: {source}")]
    Configuration {
        name: String,
        source: ConfigurationError,
    },

    #[error(transparent)]
    Signing(#[from] SigningError),
}

/// Signs every connector in `compiled` with a certificate from the
/// configuration signing CA in `pki_dir` lasting `lifetime`, and returns the
/// file to write.
///
/// The generation is the Unix second of signing, so a file signed later is
/// always newer than one signed before it, and a connector that saved a
/// document from the older file takes the newer one.
pub fn sign(
    pki_dir: &Path,
    trust_domain: TrustDomain,
    compiled: &Compiled,
    lifetime: Duration,
) -> Result<Vec<u8>, SignError> {
    let authority = ConfigurationSigningAuthority::load(pki_dir, trust_domain)?;
    let signer = DocumentSigner::new(&authority.issue(lifetime)?)?;
    let anchors = root_of(pki_dir)?;
    let generation = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());

    let mut documents = Vec::with_capacity(compiled.connectors.len());
    for connector in &compiled.connectors {
        let configuration = ConnectorConfiguration::new(
            connector.relays.clone(),
            compiled.network,
            connector.address,
            connector.policy.clone(),
            anchors.clone(),
            RenewalOverrides::none(),
        )
        .map_err(|source| SignError::Configuration {
            name: connector.name.clone(),
            source,
        })?;
        let document = signer.sign(&configuration, connector.id, generation)?;
        documents.push(ConnectorDocument {
            connector_id: connector.id.to_string(),
            signed_document: document.bytes,
        });
    }
    Ok(signed_file::encode(documents))
}

fn root_of(pki_dir: &Path) -> Result<TrustAnchors, SignError> {
    let path = pki_dir.join(pki_files::ROOT_CERT);
    let refused = |reason: String| SignError::Root {
        path: path.display().to_string(),
        reason,
    };
    let pem = std::fs::read(&path).map_err(|error| refused(error.to_string()))?;
    TrustAnchors::from_pem(&pem).map_err(|error| refused(error.to_string()))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_common::{ConnectorId, GrantProtocol, HttpsUrl, OverlayAddress};
    use chord_identity::ConfigurationSignerTrust;
    use chord_proto::DocumentVerifier;

    use super::*;
    use crate::permissions::PermissionsFile;
    use crate::{DevPki, DevPkiOptions};

    const WEB: &str = "00000000-0000-4000-8000-00000000000a";
    const DB: &str = "00000000-0000-4000-8000-00000000000b";

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    #[test]
    fn each_connector_gets_its_own_document_signed_under_the_root() {
        let dir = std::env::temp_dir().join(format!("chord-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pki = DevPki::create(
            &dir,
            &DevPkiOptions {
                trust_domain: development(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let compiled = PermissionsFile::parse(&format!(
            r#"
            [network]
            id = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20"
            range = "100.96.0.0/24"

            [[connectors]]
            name = "web-1"
            id = "{WEB}"
            address = "100.96.0.2"
            relays = ["https://relay-1:4433"]

            [[connectors]]
            name = "db-1"
            id = "{DB}"
            address = "100.96.0.3"
            relays = ["https://relay-1:4433"]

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

        let file = sign(
            pki.dir(),
            development(),
            &compiled,
            Duration::from_secs(3600),
        )
        .unwrap();
        let documents = signed_file::decode(&file).unwrap();
        assert_eq!(documents.len(), 2);

        let root = root_of(pki.dir()).unwrap();
        let mut verifier =
            DocumentVerifier::new(ConfigurationSignerTrust::new(root, development()));
        let checked: Vec<_> = documents
            .iter()
            .map(|document| {
                let target = ConnectorId::parse(&document.connector_id).unwrap();
                verifier.verify(&document.signed_document, target).unwrap()
            })
            .collect();

        let web = &checked[0];
        assert_eq!(web.target, ConnectorId::parse(WEB).unwrap());
        assert_eq!(
            web.configuration.overlay_address(),
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2))
        );
        assert_eq!(
            web.configuration.relays(),
            [HttpsUrl::parse("https://relay-1:4433").unwrap()]
        );
        let reach = web.configuration.policy().may_reach();
        assert_eq!(reach.len(), 1);
        assert_eq!(
            reach[0].address(),
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 3))
        );
        assert_eq!(reach[0].protocol(), GrantProtocol::Tcp);

        let db = &checked[1];
        assert_eq!(db.target, ConnectorId::parse(DB).unwrap());
        assert_eq!(db.configuration.policy().reachable_by().len(), 1);
        assert_eq!(db.generation, web.generation, "one file, one generation");
    }
}
