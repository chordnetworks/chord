//! Who a connector or a relay is, and how that is written in a certificate.
//!
//! A connector — one machine running the agent — is identified by a UUID that
//! Chord assigns when the connector is created. The UUID reaches the relay
//! inside the connector's certificate, as a URI subject alternative name in
//! SPIFFE form:
//!
//! ```text
//! spiffe://chordnetworks.io/connector/7c0f2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20
//!          └─ trust domain ─┘└ kind ┘└──────────── connector id ───────┘
//! ```
//!
//! A relay is identified the same way, by the name it is listed under, such
//! as `spiffe://chordnetworks.io/relay/lab-1`, so the control plane can tell
//! which relay is calling it.
//!
//! SPIFFE is the established convention for naming a workload rather than a
//! person, so anything that already understands workload identities can read
//! a Chord identity without translation. The trust domain separates
//! development identities from production ones: a certificate from the
//! development CA names `dev.chordnetworks.io`, so a relay expecting
//! `chordnetworks.io` refuses it on the name as well as on the issuer.
//!
//! This module owns that format. Code above it holds a [`ConnectorId`] or a
//! [`RelayName`] and never sees a URI; code below it (the TLS layers) hands
//! the URI it found in a verified certificate to
//! [`ConnectorId::from_spiffe_uri`] or [`RelayName::from_spiffe_uri`] and gets
//! an answer or a described refusal. The input is attacker-controlled until
//! one of them has accepted it, so nothing here may panic.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Every SPIFFE identity starts with this scheme.
const SPIFFE_SCHEME: &str = "spiffe://";

/// The paths naming what kind of workload an identity belongs to. Only a
/// connector may open a tunnel, and only a relay may be told about the
/// connectors it serves.
const CONNECTOR_PATH: &str = "/connector/";
const RELAY_PATH: &str = "/relay/";

/// A relay's name is short enough to be a DNS label, which is also what a
/// Kubernetes object may be called.
const LONGEST_RELAY_NAME: usize = 63;

/// The identity of the certificates that sign configuration — desired state
/// for agents, policy for relays. Only certificates carrying this, issued by
/// the configuration signing CA below, are accepted as signers.
const CONFIGURATION_SIGNER_PATH: &str = "/control-plane/configuration-signer";

/// The identity of the intermediate CA that issues configuration signing
/// certificates. A verifier insists the chain passes through *this*
/// intermediate, so a connector or relay certificate — which also chains to
/// the root — can never sign configuration.
const CONFIGURATION_SIGNING_CA_PATH: &str = "/ca/configuration-signing";

/// The files a connector's identity is kept in, inside the directory the
/// agent is configured with. Named here because two programs write this
/// layout — the agent when it enrolls or renews, and `chord ca issue connector` when a
/// development identity is made by hand — and they must agree.
pub mod identity_files {
    /// The connector's private key. Created owner-only and never transmitted.
    pub const PRIVATE_KEY: &str = "connector.key";
    /// The connector's certificate, followed by the intermediate that issued it.
    pub const CERTIFICATE: &str = "connector.crt";
    /// The root the agent trusts Chord's servers through.
    pub const TRUST_BUNDLE: &str = "trust-bundle.pem";
    /// The signed file `chord connector join` left, which `chord connector
    /// run` with no paths runs from. Replaced by hand when `chord server
    /// allow` signs a new one.
    pub const SIGNED_PERMISSIONS: &str = "permissions.signed";
    /// The connector's name, as `chord server add` gave it, written by
    /// `chord connector join`. Only words for a person: nothing decides
    /// anything by it.
    pub const NAME: &str = "connector.name";
    /// Where the control plane is, written by `chord connector join` from a
    /// token, so `chord connector run` with no flags starts the connector.
    pub const CONTROL_URL: &str = "control.url";
    /// The private root Chord's servers chain to, when a token carried one.
    pub const SERVER_ROOT: &str = "server-root.crt";
    /// Whether the connector runs in TUN mode or proxy mode, written by
    /// `chord connector join`, so `chord connector run` with no flags starts
    /// it the same way.
    pub const MODE: &str = "mode";
}

/// The namespace an identity was issued in, such as `chordnetworks.io`.
///
/// A relay accepts identities from exactly one trust domain. Kept as a type
/// rather than a string so a trust domain and a host name cannot be passed in
/// each other's place.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustDomain(String);

impl TrustDomain {
    /// Where production identities are issued.
    pub const PRODUCTION: &str = "chordnetworks.io";

    /// Where the development CA issues identities. Different on purpose, so a
    /// development certificate is never mistakable for a production one.
    pub const DEVELOPMENT: &str = "dev.chordnetworks.io";

    /// Accepts the SPIFFE rules for a trust domain: lowercase letters, digits,
    /// dots, dashes and underscores, and nothing else.
    pub fn parse(domain: &str) -> Result<Self, IdentityError> {
        let valid = !domain.is_empty()
            && domain.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
            });
        if valid {
            Ok(Self(domain.to_owned()))
        } else {
            Err(IdentityError::InvalidTrustDomain(domain.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The URI every configuration signing certificate in this domain carries.
    pub fn configuration_signer_uri(&self) -> String {
        format!("{SPIFFE_SCHEME}{}{CONFIGURATION_SIGNER_PATH}", self.0)
    }

    /// The URI the configuration signing intermediate in this domain carries.
    pub fn configuration_signing_ca_uri(&self) -> String {
        format!("{SPIFFE_SCHEME}{}{CONFIGURATION_SIGNING_CA_PATH}", self.0)
    }
}

impl fmt::Display for TrustDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for TrustDomain {
    type Err = IdentityError;

    fn from_str(domain: &str) -> Result<Self, Self::Err> {
        Self::parse(domain)
    }
}

/// The identity of one connector. Assigned by Chord, carried in the
/// connector's certificate, and never taken from anything the connector says
/// in a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ConnectorId(Uuid);

impl ConnectorId {
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Parses the canonical lowercase hyphenated form and nothing else.
    ///
    /// UUIDs have several spellings — braces, `urn:uuid:`, upper case — and a
    /// relay comparing identities as text must never see one connector as two.
    /// Accepting exactly one spelling means equal strings and equal ids are
    /// the same thing.
    pub fn parse(text: &str) -> Result<Self, IdentityError> {
        let uuid = Uuid::try_parse(text)
            .map_err(|_| IdentityError::InvalidConnectorId(text.to_owned()))?;
        let id = Self(uuid);
        if id.to_string() == text {
            Ok(id)
        } else {
            Err(IdentityError::InvalidConnectorId(text.to_owned()))
        }
    }

    /// The URI a certificate for this connector carries.
    pub fn spiffe_uri(&self, trust_domain: &TrustDomain) -> String {
        format!("{SPIFFE_SCHEME}{trust_domain}{CONNECTOR_PATH}{self}")
    }

    /// Reads a connector identity out of a URI from a verified certificate,
    /// accepting it only if it was issued in `trust_domain`.
    pub fn from_spiffe_uri(uri: &str, trust_domain: &TrustDomain) -> Result<Self, IdentityError> {
        let path = path_in_domain(uri, trust_domain, IdentityError::NotAConnectorIdentity)?;
        connector_in_path(uri, path)
    }

    /// The trust domain and connector a URI names, whichever domain that is.
    ///
    /// For a connector reading its own certificate. Deciding whether to trust
    /// a caller is [`Self::from_spiffe_uri`], which insists on one domain.
    pub fn named_in_spiffe_uri(uri: &str) -> Result<(TrustDomain, Self), IdentityError> {
        let (domain, path) = split_spiffe_uri(uri)
            .ok_or_else(|| IdentityError::NotAConnectorIdentity(uri.to_owned()))?;
        Ok((TrustDomain::parse(domain)?, connector_in_path(uri, path)?))
    }
}

/// The name of one relay, such as `lab-1`: lowercase letters, digits and
/// `-`. A relay is listed under it in the control plane's setting, and
/// carries it in its certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RelayName(String);

impl RelayName {
    pub fn parse(name: &str) -> Result<Self, IdentityError> {
        let valid = !name.is_empty()
            && name.len() <= LONGEST_RELAY_NAME
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(IdentityError::InvalidRelayName(name.to_owned()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The URI a certificate for this relay carries.
    pub fn spiffe_uri(&self, trust_domain: &TrustDomain) -> String {
        format!("{SPIFFE_SCHEME}{trust_domain}{RELAY_PATH}{self}")
    }

    /// Reads a relay identity out of a URI from a verified certificate,
    /// accepting it only if it was issued in `trust_domain`.
    pub fn from_spiffe_uri(uri: &str, trust_domain: &TrustDomain) -> Result<Self, IdentityError> {
        let path = path_in_domain(uri, trust_domain, IdentityError::NotARelayIdentity)?;
        let name = path
            .strip_prefix(RELAY_PATH)
            .ok_or_else(|| IdentityError::NotARelayIdentity(uri.to_owned()))?;
        Self::parse(name)
    }
}

impl fmt::Display for RelayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for RelayName {
    type Err = IdentityError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::parse(name)
    }
}

/// Splits `spiffe://<domain><path>` into the domain and the path, or `None`
/// if it is not in that form.
fn split_spiffe_uri(uri: &str) -> Option<(&str, &str)> {
    let rest = uri.strip_prefix(SPIFFE_SCHEME)?;
    rest.find('/').map(|slash| rest.split_at(slash))
}

/// The connector named by the path part of a SPIFFE URI.
fn connector_in_path(uri: &str, path: &str) -> Result<ConnectorId, IdentityError> {
    let id = path
        .strip_prefix(CONNECTOR_PATH)
        .ok_or_else(|| IdentityError::NotAConnectorIdentity(uri.to_owned()))?;
    ConnectorId::parse(id)
}

/// The path of a SPIFFE URI, accepted only if the URI was issued in
/// `trust_domain`. `not_this_kind` is the refusal for a URI that is not in
/// SPIFFE form at all.
fn path_in_domain<'a>(
    uri: &'a str,
    trust_domain: &TrustDomain,
    not_this_kind: fn(String) -> IdentityError,
) -> Result<&'a str, IdentityError> {
    let (domain, path) = split_spiffe_uri(uri).ok_or_else(|| not_this_kind(uri.to_owned()))?;
    if domain != trust_domain.as_str() {
        return Err(IdentityError::WrongTrustDomain {
            found: domain.to_owned(),
            expected: trust_domain.clone(),
        });
    }
    Ok(path)
}

impl fmt::Display for ConnectorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

impl FromStr for ConnectorId {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<String> for ConnectorId {
    type Error = IdentityError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<ConnectorId> for String {
    fn from(id: ConnectorId) -> Self {
        id.to_string()
    }
}

/// Why an identity was not accepted. Each variant is a different thing for an
/// operator to fix, so they are kept apart rather than folded into "invalid".
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("{0:?} is not a connector id (expected a lowercase hyphenated UUID)")]
    InvalidConnectorId(String),

    #[error("{0:?} is not a valid trust domain")]
    InvalidTrustDomain(String),

    #[error("{0:?} is not a Chord connector identity")]
    NotAConnectorIdentity(String),

    #[error("{0:?} is not a relay name (expected at most 63 lowercase letters, digits and dashes)")]
    InvalidRelayName(String),

    #[error("{0:?} is not a Chord relay identity")]
    NotARelayIdentity(String),

    #[error("identity was issued in trust domain {found:?}, but only {expected} is accepted here")]
    WrongTrustDomain {
        found: String,
        expected: TrustDomain,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "7c0f2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20";

    fn production() -> TrustDomain {
        TrustDomain::parse(TrustDomain::PRODUCTION).unwrap()
    }

    #[test]
    fn a_connector_id_round_trips_through_its_uri() {
        let id = ConnectorId::parse(ID).unwrap();
        let uri = id.spiffe_uri(&production());
        assert_eq!(uri, format!("spiffe://chordnetworks.io/connector/{ID}"));
        assert_eq!(ConnectorId::from_spiffe_uri(&uri, &production()), Ok(id));
    }

    #[test]
    fn only_the_canonical_spelling_of_a_uuid_is_accepted() {
        assert!(ConnectorId::parse(ID).is_ok());
        for alias in [
            ID.to_uppercase(),
            format!("{{{ID}}}"),
            format!("urn:uuid:{ID}"),
            ID.replace('-', ""),
        ] {
            assert!(
                ConnectorId::parse(&alias).is_err(),
                "{alias} names the same UUID and must not be a second spelling of it"
            );
        }
    }

    #[test]
    fn a_connector_can_read_its_own_identity_in_any_domain() {
        let uri = format!("spiffe://dev.chordnetworks.io/connector/{ID}");
        let (domain, id) = ConnectorId::named_in_spiffe_uri(&uri).unwrap();
        assert_eq!(domain.as_str(), "dev.chordnetworks.io");
        assert_eq!(id, ConnectorId::parse(ID).unwrap());
    }

    #[test]
    fn an_identity_from_another_trust_domain_is_refused() {
        let uri = format!("spiffe://dev.chordnetworks.io/connector/{ID}");
        assert!(matches!(
            ConnectorId::from_spiffe_uri(&uri, &production()),
            Err(IdentityError::WrongTrustDomain { found, .. }) if found == "dev.chordnetworks.io"
        ));
    }

    #[test]
    fn something_that_is_not_a_connector_is_refused() {
        for uri in [
            format!("spiffe://chordnetworks.io/relay/{ID}"),
            format!("https://chordnetworks.io/connector/{ID}"),
            format!("spiffe://chordnetworks.io/connector/{ID}/extra"),
            "spiffe://chordnetworks.io".to_owned(),
        ] {
            assert!(
                ConnectorId::from_spiffe_uri(&uri, &production()).is_err(),
                "{uri} must not be accepted as a connector"
            );
        }
    }

    /// The URI comes from a certificate an anonymous peer sent. None of this
    /// may panic, whatever bytes it contains.
    #[test]
    fn hostile_input_is_refused_without_panicking() {
        for uri in [
            "",
            "spiffe://",
            "spiffe:///connector/",
            "spiffe://chordnetworks.io/connector/",
            "spiffe://chordnetworks.io/connector/\u{0}",
            "spiffe://chordnetworks.io/connector/ünïcödé",
            "spiffe://chordnetworks.io/connector/7c0f2c8e-5d4b-4f7e-9a51-3b2f6f1d9e2",
        ] {
            assert!(ConnectorId::from_spiffe_uri(uri, &production()).is_err());
        }
    }

    #[test]
    fn trust_domains_follow_the_spiffe_character_rules() {
        assert!(TrustDomain::parse("chordnetworks.io").is_ok());
        assert!(TrustDomain::parse("dev.chordnetworks.io").is_ok());
        for bad in ["", "ChordNetworks.io", "chordnetworks.io/", "chord network"] {
            assert!(TrustDomain::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn a_relay_name_round_trips_through_its_uri() {
        let name = RelayName::parse("lab-1").unwrap();
        let uri = name.spiffe_uri(&production());
        assert_eq!(uri, "spiffe://chordnetworks.io/relay/lab-1");
        assert_eq!(RelayName::from_spiffe_uri(&uri, &production()), Ok(name));
    }

    #[test]
    fn relay_names_are_lowercase_letters_digits_and_dashes() {
        for good in ["lab-1", "eu-west-2a", "r", &"a".repeat(63)] {
            assert!(RelayName::parse(good).is_ok(), "{good:?} must be accepted");
        }
        for bad in [
            "",
            "Lab-1",
            "lab_1",
            "lab.1",
            "lab 1",
            "lab/1",
            &"a".repeat(64),
        ] {
            assert!(RelayName::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    /// The two kinds of identity can never be read as each other, whatever
    /// their certificates were issued by.
    #[test]
    fn a_connector_is_not_a_relay_and_a_relay_is_not_a_connector() {
        let connector = ConnectorId::parse(ID).unwrap().spiffe_uri(&production());
        assert!(matches!(
            RelayName::from_spiffe_uri(&connector, &production()),
            Err(IdentityError::NotARelayIdentity(_))
        ));

        let relay = RelayName::parse("lab-1").unwrap().spiffe_uri(&production());
        assert!(matches!(
            ConnectorId::from_spiffe_uri(&relay, &production()),
            Err(IdentityError::NotAConnectorIdentity(_))
        ));
    }

    #[test]
    fn a_relay_from_another_trust_domain_is_refused() {
        assert!(matches!(
            RelayName::from_spiffe_uri("spiffe://dev.chordnetworks.io/relay/lab-1", &production()),
            Err(IdentityError::WrongTrustDomain { found, .. }) if found == "dev.chordnetworks.io"
        ));
    }

    #[test]
    fn hostile_relay_identities_are_refused_without_panicking() {
        for uri in [
            "",
            "spiffe://",
            "spiffe://chordnetworks.io/relay/",
            "spiffe://chordnetworks.io/relay/lab-1/extra",
            "spiffe://chordnetworks.io/relay/\u{0}",
            "spiffe://chordnetworks.io/relay/ünïcödé",
            "https://chordnetworks.io/relay/lab-1",
        ] {
            assert!(RelayName::from_spiffe_uri(uri, &production()).is_err());
        }
    }

    #[test]
    fn a_connector_id_serializes_as_its_canonical_text() {
        let id = ConnectorId::parse(ID).unwrap();
        let yaml = serde_yaml::to_string(&id).unwrap();
        assert_eq!(yaml.trim(), ID);
        let back: ConnectorId = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(back, id);
    }
}
