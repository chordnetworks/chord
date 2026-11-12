//! The roots a program trusts Chord through.
//!
//! An agent receives one root at enrollment and trusts everything that chains
//! to it: the relays it dials, the control gateway, and the documents that
//! configure it. [`TrustAnchors`] is that set of roots, checked once when it
//! is built so that anything holding one can rely on it.
//!
//! It is a *set* so the root itself can be rotated. A new root is added to
//! the set an agent holds (in a document verified under the old one),
//! everything moves to it, and the old one is removed. That rule lives with
//! the agent; this type only guarantees the set is well formed.

use boring::x509::X509;
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

/// More roots than this is not a rotation in progress; it is a mistake.
const MAX_ANCHORS: usize = 8;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AnchorError {
    #[error("no trust anchors")]
    Empty,

    #[error("{0} trust anchors is more than any rotation needs")]
    TooMany(usize),

    #[error("trust anchor {0} is not a certificate")]
    Unparseable(usize),

    #[error("trust anchor {0} is not a certificate authority")]
    NotACertificateAuthority(usize),
}

/// A non-empty set of root certificates, each of which parses and is a CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    /// DER, in the order given. Kept as bytes so two sets compare by content.
    der: Vec<Vec<u8>>,
}

impl TrustAnchors {
    /// Anchors from DER certificates, such as a configuration document carries.
    pub fn from_der(der: Vec<Vec<u8>>) -> Result<Self, AnchorError> {
        if der.is_empty() {
            return Err(AnchorError::Empty);
        }
        if der.len() > MAX_ANCHORS {
            return Err(AnchorError::TooMany(der.len()));
        }
        for (index, certificate) in der.iter().enumerate() {
            let (_, parsed) = X509Certificate::from_der(certificate)
                .map_err(|_| AnchorError::Unparseable(index))?;
            if !parsed.is_ca() {
                return Err(AnchorError::NotACertificateAuthority(index));
            }
        }
        Ok(Self { der })
    }

    /// Anchors from a PEM bundle, such as an agent's `trust-bundle.pem`.
    pub fn from_pem(pem: &[u8]) -> Result<Self, AnchorError> {
        let certificates = X509::stack_from_pem(pem).map_err(|_| AnchorError::Unparseable(0))?;
        let der = certificates
            .iter()
            .enumerate()
            .map(|(index, certificate)| {
                certificate
                    .to_der()
                    .map_err(|_| AnchorError::Unparseable(index))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_der(der)
    }

    pub fn der(&self) -> &[Vec<u8>] {
        &self.der
    }

    /// The anchors as one PEM bundle, the form an agent writes to disk.
    pub fn to_pem(&self) -> String {
        self.certificates()
            .iter()
            .filter_map(|certificate| certificate.to_pem().ok())
            .map(|pem| String::from_utf8_lossy(&pem).into_owned())
            .collect()
    }

    /// The anchors as certificates, for building a trust store.
    pub fn certificates(&self) -> Vec<X509> {
        // Every entry parsed when the set was built, so none is dropped here.
        self.der
            .iter()
            .filter_map(|der| X509::from_der(der).ok())
            .collect()
    }

    /// Whether `other` shares at least one root with this set. A new set may
    /// only replace an old one it overlaps, so trust is always carried across
    /// by a root both sides already hold.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.der.iter().any(|anchor| other.der.contains(anchor))
    }
}
