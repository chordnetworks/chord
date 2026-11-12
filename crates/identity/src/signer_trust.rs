//! Deciding whether a certificate may sign configuration.
//!
//! A signed document arrives with the chain of the certificate that signed it.
//! The verifier holds nothing but its trust anchors — Chord's root, received at
//! enrollment — and accepts the chain only if all of these hold:
//!
//! 1. it verifies up to a trust anchor, within every certificate's dates;
//! 2. the certificate directly above the signer is the configuration signing
//!    CA, recognised by the identity URI it carries;
//! 3. the signer carries the configuration signer identity URI, and nothing
//!    else;
//! 4. the signer's only extended key usage is code signing.
//!
//! Checks 2 to 4 are what make a signing certificate a *signing* certificate.
//! A connector or relay certificate also chains to the root — check 1 alone
//! would accept it — so without them, stealing any connector's key would be
//! enough to forge configuration for every connector.
//!
//! Nothing is pre-delivered: a signing key the verifier has never seen before
//! is accepted the moment its chain checks out. That is what makes rotating a
//! signing key a non-event, and what lets a connector that has been offline
//! for a year verify a document signed by a key that did not exist when it
//! left.
//!
//! Everything checked here arrives from the network, so nothing may panic.

use boring::ec::EcKey;
use boring::pkey::Public;
use boring::stack::Stack;
use boring::x509::store::X509StoreBuilder;
use boring::x509::{X509, X509Ref, X509StoreContext, X509VerifyError};
use chord_common::TrustDomain;
use thiserror::Error;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::anchors::TrustAnchors;

/// A signer's chain is the signer and the configuration signing CA. A few
/// spare places allow for an extra intermediate one day; anything longer is
/// not one of Chord's chains.
const MAX_CHAIN_LEN: usize = 4;

/// Why a certificate chain was not accepted as a configuration signer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SignerRefusal {
    #[error("the document carries no signing certificate")]
    NoCertificate,

    #[error("the signing chain is too long ({0} certificates)")]
    ChainTooLong(usize),

    #[error("a certificate in the signing chain cannot be parsed")]
    Unparseable,

    #[error("the signing chain does not verify against a trust anchor: {0}")]
    Untrusted(String),

    /// Kept apart from [`Self::Untrusted`] because it usually means this
    /// machine's clock is behind, not that the document is bad: a laptop
    /// waking from sleep can run minutes slow until it catches up.
    #[error("the signing certificate is not yet valid by this machine's clock")]
    NotYetValid,

    #[error("the signing certificate is not issued by the configuration signing CA")]
    WrongIssuer,

    #[error("the signing certificate does not name the configuration signer")]
    NotASigner,

    #[error("the signing certificate is not for code signing only")]
    WrongPurpose,

    #[error("the signing key is not a P-256 key")]
    WrongKeyType,
}

/// A signer whose chain has been verified.
#[derive(Debug)]
pub struct VerifiedSigner {
    /// The key the document's signature must verify against.
    pub public_key: EcKey<Public>,
    /// When the signing certificate stops being valid, in seconds since the
    /// Unix epoch. A verifier caching this signer must not use it after then.
    pub not_after_unix: i64,
}

/// What a verifier accepts as a configuration signer.
#[derive(Debug, Clone)]
pub struct ConfigurationSignerTrust {
    anchors: TrustAnchors,
    trust_domain: TrustDomain,
}

impl ConfigurationSignerTrust {
    pub fn new(anchors: TrustAnchors, trust_domain: TrustDomain) -> Self {
        Self {
            anchors,
            trust_domain,
        }
    }

    pub fn anchors(&self) -> &TrustAnchors {
        &self.anchors
    }

    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    /// Verifies a signer's chain, leaf first, as DER certificates.
    pub fn verify_signer(&self, chain_der: &[Vec<u8>]) -> Result<VerifiedSigner, SignerRefusal> {
        if chain_der.is_empty() {
            return Err(SignerRefusal::NoCertificate);
        }
        if chain_der.len() > MAX_CHAIN_LEN {
            return Err(SignerRefusal::ChainTooLong(chain_der.len()));
        }
        let chain: Vec<X509> = chain_der
            .iter()
            .map(|der| X509::from_der(der).map_err(|_| SignerRefusal::Unparseable))
            .collect::<Result<_, _>>()?;
        let (leaf, presented_intermediates) =
            chain.split_first().ok_or(SignerRefusal::NoCertificate)?;

        let issuer = self.verified_issuer(leaf, presented_intermediates)?;
        if uris(&issuer) != [self.trust_domain.configuration_signing_ca_uri()] {
            return Err(SignerRefusal::WrongIssuer);
        }
        if uris(leaf) != [self.trust_domain.configuration_signer_uri()] {
            return Err(SignerRefusal::NotASigner);
        }
        let not_after_unix = check_purpose(leaf)?;
        let public_key = leaf
            .public_key()
            .and_then(|key| key.ec_key())
            .map_err(|_| SignerRefusal::WrongKeyType)?;
        let is_p256 = public_key.group().curve_name() == Some(boring::nid::Nid::X9_62_PRIME256V1);
        if !is_p256 {
            return Err(SignerRefusal::WrongKeyType);
        }
        Ok(VerifiedSigner {
            public_key,
            not_after_unix,
        })
    }

    /// Verifies `leaf` up to a trust anchor and returns the certificate that
    /// issued it, as the verified chain — not the presented one — says.
    fn verified_issuer(
        &self,
        leaf: &X509Ref,
        presented_intermediates: &[X509],
    ) -> Result<X509, SignerRefusal> {
        let untrusted_error =
            |error: boring::error::ErrorStack| SignerRefusal::Untrusted(error.to_string());
        let mut store = X509StoreBuilder::new().map_err(untrusted_error)?;
        for anchor in self.anchors.certificates() {
            store.add_cert(anchor).map_err(untrusted_error)?;
        }
        let store = store.build();
        let mut untrusted = Stack::new().map_err(untrusted_error)?;
        for intermediate in presented_intermediates {
            untrusted
                .push(intermediate.clone())
                .map_err(untrusted_error)?;
        }

        let mut context = X509StoreContext::new().map_err(untrusted_error)?;
        context
            .init(&store, leaf, &untrusted, |context| {
                if !context.verify_cert()? {
                    let refusal = match context.verify_result().err() {
                        Some(X509VerifyError::CERT_NOT_YET_VALID) => SignerRefusal::NotYetValid,
                        Some(error) => SignerRefusal::Untrusted(error.to_string()),
                        None => SignerRefusal::Untrusted("chain did not verify".to_owned()),
                    };
                    return Ok(Err(refusal));
                }
                // The verified chain runs leaf, issuer, ..., anchor. A signer
                // issued directly by an anchor has no intermediate at all,
                // which is itself a refusal: only the signing CA may sign.
                let issuer = context
                    .chain()
                    .and_then(|chain| chain.iter().nth(1).map(ToOwned::to_owned));
                Ok(issuer.ok_or(SignerRefusal::WrongIssuer))
            })
            .map_err(untrusted_error)?
    }
}

/// Checks the signer's extended key usage is code signing and nothing else,
/// and returns when it expires.
///
/// `boring` does not expose extended key usage, so the certificate is read a
/// second time with `x509-parser`. Both parse the same DER; a certificate
/// either library rejects is refused.
fn check_purpose(leaf: &X509Ref) -> Result<i64, SignerRefusal> {
    let der = leaf.to_der().map_err(|_| SignerRefusal::Unparseable)?;
    let (_, parsed) = X509Certificate::from_der(&der).map_err(|_| SignerRefusal::Unparseable)?;
    let usage = parsed
        .extended_key_usage()
        .map_err(|_| SignerRefusal::Unparseable)?
        .ok_or(SignerRefusal::WrongPurpose)?
        .value;
    let code_signing_only = usage.code_signing
        && !usage.any
        && !usage.server_auth
        && !usage.client_auth
        && !usage.email_protection
        && !usage.time_stamping
        && !usage.ocsp_signing
        && usage.other.is_empty();
    if !code_signing_only {
        return Err(SignerRefusal::WrongPurpose);
    }
    Ok(parsed.validity().not_after.timestamp())
}

fn uris(certificate: &X509Ref) -> Vec<String> {
    certificate
        .subject_alt_names()
        .map(|names| {
            names
                .iter()
                .filter_map(|name| name.uri().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}
