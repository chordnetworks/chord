//! Getting a connector its first certificate: the enrollment exchange, which
//! trades a one-time token for one.
//!
//! A newly installed connector holds nothing Chord would trust. It generates
//! a key pair, keeps the private half, and sends the public half — inside a
//! certificate signing request, which proves it holds the private key — along
//! with a token an operator gave it. The certificate authority checks the
//! token is real, unused and meant for this connector, and signs a
//! certificate naming the connector the *token* was created for:
//!
//! ```text
//! POST /enrollment/v1/connectors/{connector}/exchange
//!   { "token": "chord_et_…", "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----…" }
//! 200
//!   { "certificate_pem": "…", "trust_bundle_pem": "…" }
//! ```
//!
//! Renewal is not here: a connector that has a certificate renews it through
//! the control gateway's `Renew` call.
//!
//! Both sides use these types, so the request the agent sends is by
//! construction the request the authority parses. Neither ever carries a
//! private key.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::identity::ConnectorId;

/// Where a connector exchanges its token, relative to the enrollment
/// endpoint's base URL.
pub fn exchange_path(connector: ConnectorId) -> String {
    format!("/enrollment/v1/connectors/{connector}/exchange")
}

/// The connector named in an exchange path, or `None` if the path is not one.
pub fn connector_in_exchange_path(path: &str) -> Option<ConnectorId> {
    let id = path
        .strip_prefix("/enrollment/v1/connectors/")?
        .strip_suffix("/exchange")?;
    ConnectorId::parse(id).ok()
}

/// A one-time enrollment token as an operator hands it over.
///
/// It is a bearer credential until the moment it is used, so it never
/// appears in a log line or a `Debug` dump.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnrollmentToken(String);

impl EnrollmentToken {
    pub fn new(token: impl Into<String>) -> Self {
        Self(token.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for EnrollmentToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnrollmentToken(***)")
    }
}

/// What a connector sends to enroll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeRequest {
    pub token: EnrollmentToken,
    /// A PEM certificate signing request over the connector's new public key.
    pub csr_pem: String,
}

impl ExchangeRequest {
    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_json(body: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(body)
    }
}

/// What a connector receives when enrolled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateResponse {
    /// The connector's certificate followed by the CA that issued it.
    pub certificate_pem: String,
    /// The root the connector should trust Chord's servers through.
    pub trust_bundle_pem: String,
}

impl CertificateResponse {
    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_json(body: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "00000000-0000-4000-8000-00000000000a";

    #[test]
    fn an_exchange_path_names_its_connector() {
        let connector = ConnectorId::parse(ID).unwrap();
        let path = exchange_path(connector);
        assert_eq!(path, format!("/enrollment/v1/connectors/{ID}/exchange"));
        assert_eq!(connector_in_exchange_path(&path), Some(connector));
    }

    #[test]
    fn other_paths_name_no_connector() {
        for path in [
            "/",
            "/enrollment/v1/connectors//exchange",
            "/enrollment/v1/connectors/not-a-uuid/exchange",
            &format!("/enrollment/v1/connectors/{ID}/exchange/more"),
            &format!("/pki/v1/connectors/{ID}/renew"),
        ] {
            assert_eq!(connector_in_exchange_path(path), None, "{path}");
        }
    }

    #[test]
    fn a_token_never_appears_in_debug_output() {
        let request = ExchangeRequest {
            token: EnrollmentToken::new("chord_et_secret"),
            csr_pem: String::new(),
        };
        assert!(!format!("{request:?}").contains("chord_et_secret"));
    }
}
