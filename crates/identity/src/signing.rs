//! Issuing the certificates that sign configuration.
//!
//! Every document the control plane sends — desired state for an agent,
//! policy for a relay — is signed, and carries the certificate it was signed
//! with. A verifier holds nothing but Chord's root: it trusts a document
//! because the signing certificate chains to that root *through the
//! configuration signing intermediate*. This module is the issuing half of
//! that arrangement.
//!
//! ```text
//! root ── configuration signing CA ── signing certificate (short-lived) ── signs documents
//! ```
//!
//! Three properties make a signing certificate unmistakable for anything else,
//! and a verifier checks all of them:
//!
//! - it is issued by the configuration signing CA, whose own certificate names
//!   it with a URI of its own (see
//!   [`TrustDomain::configuration_signing_ca_uri`]);
//! - it carries the configuration signer URI
//!   ([`TrustDomain::configuration_signer_uri`]);
//! - its only extended key usage is code signing — it can authenticate
//!   neither a TLS client nor a TLS server.
//!
//! Signing certificates are short-lived, like every other Chord certificate,
//! so a leaked signing key is a problem measured in hours rather than one
//! that needs a revocation list.

use std::path::Path;
use std::time::Duration;

use chord_common::TrustDomain;
use rcgen::{
    CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData,
    SanType,
};

use crate::issuance::{AuthorityError, common_name, random_serial, set_validity};
use crate::pki_files;

/// How long a signing certificate lives unless configured otherwise. A day:
/// long enough that a control plane restarting does not churn through them,
/// short enough that a leaked key soon stops mattering.
pub const DEFAULT_SIGNING_CERTIFICATE_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The configuration signing CA, ready to issue signing certificates.
pub struct ConfigurationSigningAuthority {
    issuer: Issuer<'static, KeyPair>,
    /// Appended to every certificate issued, so a document's chain reaches the
    /// root without the verifier needing to know this intermediate in advance.
    intermediate_pem: String,
    trust_domain: TrustDomain,
}

impl std::fmt::Debug for ConfigurationSigningAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The issuer holds the private key; it never appears in a log line.
        f.debug_struct("ConfigurationSigningAuthority")
            .field("trust_domain", &self.trust_domain)
            .finish_non_exhaustive()
    }
}

/// A signing certificate and the key it certifies, ready to be handed to a
/// document signer.
pub struct SigningCertificate {
    chain_pem: String,
    private_key_pem: String,
}

impl SigningCertificate {
    /// The signing certificate followed by the configuration signing CA.
    pub fn chain_pem(&self) -> &str {
        &self.chain_pem
    }

    /// The private key documents are signed with.
    pub fn private_key_pem(&self) -> &str {
        &self.private_key_pem
    }
}

impl std::fmt::Debug for SigningCertificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningCertificate").finish_non_exhaustive()
    }
}

impl ConfigurationSigningAuthority {
    /// Loads the configuration signing CA from a PKI directory.
    pub fn load(pki_dir: &Path, trust_domain: TrustDomain) -> Result<Self, AuthorityError> {
        let read = |file: &str| {
            let path = pki_dir.join(file);
            std::fs::read_to_string(&path).map_err(|source| AuthorityError::Unreadable {
                path: path.display().to_string(),
                source,
            })
        };
        let intermediate_pem = read(pki_files::CONFIG_SIGNING_CA_CERT)?;
        let key =
            KeyPair::from_pem(&read(pki_files::CONFIG_SIGNING_CA_KEY)?).map_err(|source| {
                AuthorityError::BadKeyMaterial {
                    what: "configuration signing CA key",
                    source,
                }
            })?;
        let issuer = Issuer::from_ca_cert_pem(&intermediate_pem, key).map_err(|source| {
            AuthorityError::BadKeyMaterial {
                what: "configuration signing CA certificate",
                source,
            }
        })?;
        Ok(Self {
            issuer,
            intermediate_pem,
            trust_domain,
        })
    }

    /// Generates a new signing key and certifies it for `lifetime`.
    pub fn issue(&self, lifetime: Duration) -> Result<SigningCertificate, AuthorityError> {
        let key = KeyPair::generate().map_err(AuthorityError::Signing)?;
        let chain_pem = self.certify(&key, lifetime)?;
        Ok(SigningCertificate {
            chain_pem,
            private_key_pem: key.serialize_pem(),
        })
    }

    /// Certifies `public_key` as a configuration signer for `lifetime`.
    pub fn certify(
        &self,
        public_key: &impl PublicKeyData,
        lifetime: Duration,
    ) -> Result<String, AuthorityError> {
        let params = signer_params(&self.trust_domain, lifetime)?;
        let certificate = params
            .signed_by(public_key, &self.issuer)
            .map_err(AuthorityError::Signing)?;
        Ok(format!("{}{}", certificate.pem(), self.intermediate_pem))
    }
}

/// Everything a configuration signing certificate says, decided here.
fn signer_params(
    trust_domain: &TrustDomain,
    lifetime: Duration,
) -> Result<CertificateParams, AuthorityError> {
    let mut params = CertificateParams::default();
    params.distinguished_name = common_name("Chord configuration signer");
    params.subject_alt_names = vec![SanType::URI(
        trust_domain
            .configuration_signer_uri()
            .try_into()
            .map_err(AuthorityError::Signing)?,
    )];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
    params.use_authority_key_identifier_extension = true;
    set_validity(&mut params, lifetime)?;
    params.serial_number = Some(random_serial()?);
    Ok(params)
}
