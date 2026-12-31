//! Chord's certificate handling: deciding who a certificate names, and
//! issuing the certificates that name them.
//!
//! Three servers verify connector certificates — the relay over QUIC, the
//! control gateway over TCP, and `chord-ca` — and two programs issue
//! certificates — `chord-ca` at enrollment and the control gateway at renewal.
//! Each of those steps exists exactly once, here, so the security-critical code
//! is reviewed, tested and fixed in one place whatever transport the
//! certificate arrived on. Everything uses one TLS library, `BoringSSL`.
//!
//! - [`verification`] turns a presented certificate into a
//!   [`ConnectorId`](chord_common::ConnectorId), refusing anything Chord's
//!   connector CA did not vouch for, or into a
//!   [`RelayName`](chord_common::RelayName), refusing anything its relay CA
//!   did not.
//! - [`issuance`] signs connector certificates, building every field from
//!   values Chord chose rather than from what a request asked for.
//! - [`signing`] issues the short-lived certificates the control plane signs
//!   configuration with, from the dedicated configuration signing
//!   intermediate, and [`signer_trust`] decides whether a presented chain is
//!   one of them.
//! - [`peer`] is how one connector proves to another which one it is, with no
//!   server between them that either has to believe.
//!
//! [`expiry`] says when a certificate ends, and whether that is close.
//!
//! [`anchors`] holds the roots all of that is trusted through, and [`client`]
//! is a connector's side of a handshake — whom it trusts and which
//! certificate it presents — for every transport it dials.
//!
//! The identity *format* — `ConnectorId`, `TrustDomain`, the SPIFFE URI — is
//! plain data and lives in `chord-common`; this crate is where it meets X.509.

// Tests may unwrap freely; the ban only protects runtime paths.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod anchors;
pub mod client;
pub mod expiry;
pub mod issuance;
pub mod peer;
pub mod signer_trust;
pub mod signing;
pub mod verification;

pub use anchors::{AnchorError, TrustAnchors};
pub use expiry::{Expiry, ExpiryError, day_in_words};
pub use issuance::{
    AuthorityError, CertificateRecord, ConnectorAuthority, IssuedCertificate, SigningRequest,
};
pub use peer::{OwnProof, PeerRefusal, VerifiedPeer, verify_peer};
pub use signer_trust::{ConfigurationSignerTrust, SignerRefusal, VerifiedSigner};
pub use signing::{ConfigurationSigningAuthority, SigningCertificate};
pub use verification::{
    Caller, CallerTrust, CertificateRefusal, ConnectorTrust, RelayTrust, TrustSetupError,
};

/// A certificate's serial number in hexadecimal.
///
/// An agent reports the serial of the certificate it presents, and an issuer
/// records the serial of each certificate it signs. Both format it here, so
/// the two can be matched.
pub fn serial_in_hex(
    certificate: &boring::x509::X509,
) -> Result<String, boring::error::ErrorStack> {
    let serial = certificate.serial_number().to_bn()?;
    Ok(serial.to_hex_str()?.to_string())
}

/// The files a PKI directory holds. The relay, the control plane, `chord-ca`
/// and the development setup all refer to them by these names.
pub mod pki_files {
    use chord_common::RelayName;

    /// The root every agent trusts Chord's servers and configuration through.
    pub const ROOT_CERT: &str = "root.crt";
    pub const ROOT_KEY: &str = "root.key";
    /// The connector CA: the only issuer a relay accepts connectors from.
    pub const CONNECTOR_CA_CERT: &str = "connector-ca.crt";
    pub const CONNECTOR_CA_KEY: &str = "connector-ca.key";
    /// The relay CA: the only issuer a relay's certificate is accepted from.
    pub const RELAY_CA_CERT: &str = "relay-ca.crt";
    pub const RELAY_CA_KEY: &str = "relay-ca.key";
    /// The configuration signing CA: the only issuer whose certificates may
    /// sign desired state and policy.
    pub const CONFIG_SIGNING_CA_CERT: &str = "config-signing-ca.crt";
    pub const CONFIG_SIGNING_CA_KEY: &str = "config-signing-ca.key";
    /// What the enrollment endpoint presents to agents enrolling.
    pub const CA_SERVER_CERT: &str = "ca-server.crt";
    pub const CA_SERVER_KEY: &str = "ca-server.key";
    /// What the control gateway presents to agents' control sessions.
    pub const CONTROL_CERT: &str = "control.crt";
    pub const CONTROL_KEY: &str = "control.key";

    /// One relay's certificate, followed by the relay CA's: `relay-lab-1.crt`.
    /// It is what the relay presents to agents and, as a client, to the
    /// control plane.
    pub fn relay_cert(relay: &RelayName) -> String {
        format!("relay-{relay}.crt")
    }

    pub fn relay_key(relay: &RelayName) -> String {
        format!("relay-{relay}.key")
    }
}
