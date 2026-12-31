//! One connector proving to another which connector it is.
//!
//! Everywhere else in Chord a certificate is presented to a server in a TLS
//! handshake. Two connectors have no handshake of their own: what they send
//! each other passes through a relay, which could change it. So each sends a
//! statement signed with its certificate's key, and the certificate with it.
//! [`OwnProof`] signs, and [`verify_peer`] decides whether the certificate
//! presented is the one connector's it should be, giving the key the
//! signature must be by.
//!
//! Like a configuration signer's (see [`crate::signer_trust`]), the chain is
//! checked against the roots this connector already holds. Beyond that:
//!
//! 1. exactly one CA stands between the certificate and a root, and it is not
//!    one that says it is for something else;
//! 2. the certificate is for client authentication and nothing else, which a
//!    relay's and a server's are not;
//! 3. it names exactly the connector the signed permissions put at that
//!    address.
//!
//! Everything checked here arrives from the network, so nothing may panic.

use boring::ec::EcKey;
use boring::ecdsa::EcdsaSig;
use boring::error::ErrorStack;
use boring::pkey::{PKey, Private, Public};
use boring::sha::sha256;
use boring::x509::{X509, X509Ref};
use chord_common::{ConnectorId, TrustDomain};
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::anchors::TrustAnchors;
use crate::signer_trust::{SignerRefusal, uris, verified_issuer};

/// Why a certificate was not accepted as another connector's.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PeerRefusal {
    #[error("it presented no certificate")]
    NoCertificate,

    #[error("a certificate it presented cannot be read")]
    Unparseable,

    #[error("its certificate does not verify against Chord's root: {0}")]
    Untrusted(String),

    /// Kept apart from [`Self::Untrusted`]: it usually means this machine's
    /// clock is behind.
    #[error("its certificate is not yet valid by this machine's clock")]
    NotYetValid,

    #[error("its certificate is not one a connector is given")]
    NotAConnectors,

    #[error("its certificate names {0}, and not the connector the signed permissions put there")]
    AnotherConnector(String),
}

impl From<SignerRefusal> for PeerRefusal {
    fn from(refusal: SignerRefusal) -> Self {
        match refusal {
            SignerRefusal::NotYetValid => Self::NotYetValid,
            SignerRefusal::WrongIssuer => Self::NotAConnectors,
            SignerRefusal::Untrusted(reason) => Self::Untrusted(reason),
            other => Self::Untrusted(other.to_string()),
        }
    }
}

/// Another connector, once its certificate has been verified.
#[derive(Debug)]
pub struct VerifiedPeer {
    public_key: EcKey<Public>,
    /// When its certificate stops being valid, in seconds since 1970.
    /// Nothing it proved may be relied on after then.
    pub not_after_unix: i64,
}

impl VerifiedPeer {
    /// Whether this connector's key made `signature` over `statement`.
    pub fn has_signed(&self, statement: &[u8], signature: &[u8]) -> bool {
        EcdsaSig::from_der(signature)
            .and_then(|signature| signature.verify(&sha256(statement), &self.public_key))
            .unwrap_or(false)
    }
}

/// Verifies a chain, leaf first, as DER certificates, as `expected`'s.
pub fn verify_peer<Der: AsRef<[u8]>>(
    chain_der: &[Der],
    anchors: &TrustAnchors,
    trust_domain: &TrustDomain,
    expected: ConnectorId,
) -> Result<VerifiedPeer, PeerRefusal> {
    let chain: Vec<X509> = chain_der
        .iter()
        .map(|der| X509::from_der(der.as_ref()).map_err(|_| PeerRefusal::Unparseable))
        .collect::<Result<_, _>>()?;
    let (leaf, intermediates) = chain.split_first().ok_or(PeerRefusal::NoCertificate)?;

    let issuer = verified_issuer(anchors, leaf, intermediates)?;
    let issuer_der = issuer.to_der().map_err(|_| PeerRefusal::Unparseable)?;
    // The connector CA names itself in no URI. The configuration signing CA
    // does, and the root signs servers' certificates itself.
    if anchors.der().contains(&issuer_der) || !uris(&issuer).is_empty() {
        return Err(PeerRefusal::NotAConnectors);
    }
    let not_after_unix = check_purpose(leaf)?;
    let named = uris(leaf);
    if named != [expected.spiffe_uri(trust_domain)] {
        return Err(PeerRefusal::AnotherConnector(named.join(", ")));
    }
    let public_key = leaf
        .public_key()
        .and_then(|key| key.ec_key())
        .map_err(|_| PeerRefusal::NotAConnectors)?;
    Ok(VerifiedPeer {
        public_key,
        not_after_unix,
    })
}

/// Checks a certificate is for client authentication alone, and returns when
/// it ends.
fn check_purpose(leaf: &X509Ref) -> Result<i64, PeerRefusal> {
    let der = leaf.to_der().map_err(|_| PeerRefusal::Unparseable)?;
    let (_, parsed) = X509Certificate::from_der(&der).map_err(|_| PeerRefusal::Unparseable)?;
    let usage = parsed
        .extended_key_usage()
        .map_err(|_| PeerRefusal::Unparseable)?
        .ok_or(PeerRefusal::NotAConnectors)?
        .value;
    let client_auth_only = usage.client_auth
        && !usage.any
        && !usage.server_auth
        && !usage.code_signing
        && !usage.email_protection
        && !usage.time_stamping
        && !usage.ocsp_signing
        && usage.other.is_empty();
    if !client_auth_only {
        return Err(PeerRefusal::NotAConnectors);
    }
    Ok(parsed.validity().not_after.timestamp())
}

/// What this connector proves itself to another with: its certificate's key,
/// and the certificate with the CA's that issued it.
#[derive(Clone)]
pub struct OwnProof {
    key: EcKey<Private>,
    certificates_der: Vec<Vec<u8>>,
}

impl std::fmt::Debug for OwnProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private key never appears in a log line.
        f.debug_struct("OwnProof").finish_non_exhaustive()
    }
}

impl OwnProof {
    /// From a private key and its certificate chain, leaf first, as PEM.
    pub fn from_pem(key_pem: &[u8], chain_pem: &[u8]) -> Result<Self, ErrorStack> {
        Ok(Self {
            key: PKey::private_key_from_pem(key_pem)?.ec_key()?,
            certificates_der: X509::stack_from_pem(chain_pem)?
                .iter()
                .map(|certificate| certificate.to_der())
                .collect::<Result<_, _>>()?,
        })
    }

    /// The chain to present, leaf first, as DER.
    pub fn certificates(&self) -> &[Vec<u8>] {
        &self.certificates_der
    }

    /// Signs `statement`: ECDSA over its SHA-256, as DER.
    pub fn sign(&self, statement: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        EcdsaSig::sign(&sha256(statement), &self.key)?.to_der()
    }
}
