//! Signing connector certificates.
//!
//! [`ConnectorAuthority`] holds the connector intermediate CA — the key that
//! says "this public key is connector X" — and is the only code in Chord that
//! uses it. Everything it signs is built here from values Chord chose: the
//! subject, the SAN carrying the connector's identity, the lifetime and the
//! permitted use. Nothing is copied from what a caller asked for. A signing
//! request contributes exactly one thing, its public key, and only after its
//! signature has proved the caller holds the matching private key.
//!
//! That is the property enrollment rests on. If the requested identity were
//! honoured, any valid token could obtain a certificate for any connector.

use std::path::Path;
use std::time::Duration;

use boring::hash::MessageDigest;
use boring::x509::X509;
use chord_common::{ConnectorId, TrustDomain};
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use thiserror::Error;
use time::OffsetDateTime;

use crate::pki_files;

/// How long before "now" a certificate's validity starts, at most. Machines'
/// clocks disagree a little, and a certificate that is not valid yet on the
/// relay for the first minute of its life is a confusing failure for nothing.
const CLOCK_SKEW_ALLOWANCE: Duration = Duration::from_secs(5 * 60);

/// The backdating never exceeds this share of a certificate's lifetime.
/// Agents renew half way through the validity period; if most of that period
/// were already in the past when issued, a short-lived certificate would be
/// due for renewal the moment it arrived, and the agent would renew in a
/// loop.
const SKEW_ALLOWANCE_SHARE: u32 = 10;

/// Length of a certificate serial number. RFC 5280 allows up to 20 octets;
/// 16 random bytes make two equal serials practically impossible, which is
/// what lets an audit log name one certificate unambiguously.
const SERIAL_LEN: usize = 16;

#[derive(Debug, Error)]
pub enum AuthorityError {
    #[error("cannot read {path}: {source}")]
    Unreadable {
        path: String,
        source: std::io::Error,
    },

    #[error("{what} is not usable: {source}")]
    BadKeyMaterial {
        what: &'static str,
        source: rcgen::Error,
    },

    /// The signing request could not be parsed, or its signature does not
    /// verify — so the caller has not shown it holds the private key.
    #[error("certificate signing request rejected: {0}")]
    BadSigningRequest(rcgen::Error),

    #[error("could not sign certificate: {0}")]
    Signing(rcgen::Error),

    #[error("could not generate a serial number: {0}")]
    Random(boring::error::ErrorStack),

    #[error("could not read back the certificate just signed: {0}")]
    ReadBack(boring::error::ErrorStack),

    #[error("certificate lifetime {0:?} is too long to represent")]
    LifetimeOutOfRange(Duration),
}

/// The connector intermediate CA, ready to sign.
pub struct ConnectorAuthority {
    issuer: Issuer<'static, KeyPair>,
    /// The intermediate's own certificate, appended to every certificate
    /// issued so a verifier that trusts only the root can build the chain.
    intermediate_pem: String,
    /// The root, handed to connectors as the one thing they trust Chord's
    /// servers through.
    trust_bundle_pem: String,
    trust_domain: TrustDomain,
    lifetime: Duration,
}

impl std::fmt::Debug for ConnectorAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The issuer holds the private key; it never appears in a log line.
        f.debug_struct("ConnectorAuthority")
            .field("trust_domain", &self.trust_domain)
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

/// A certificate signing request whose signature has been checked, which
/// proves whoever sent it holds the matching private key.
#[derive(Debug)]
pub struct SigningRequest(CertificateSigningRequestParams);

impl SigningRequest {
    /// Parses a PEM request and verifies its signature. Kept separate from
    /// signing so a request can be rejected before anything is spent on it —
    /// such as the one-time token it arrived with.
    pub fn parse(request_pem: &str) -> Result<Self, AuthorityError> {
        CertificateSigningRequestParams::from_pem(request_pem)
            .map(Self)
            .map_err(AuthorityError::BadSigningRequest)
    }
}

/// A certificate as handed to a connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedCertificate {
    /// The connector's certificate followed by the intermediate that signed it.
    pub chain_pem: String,
    /// The root the connector should trust Chord's servers through.
    pub trust_bundle_pem: String,
    /// What the issuer puts on record about it.
    pub record: CertificateRecord,
}

/// What is kept on record about an issued certificate: enough to tell it
/// from every other, and nothing that could be used in its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateRecord {
    /// The serial number, formatted by [`crate::serial_in_hex`].
    pub serial: String,
    /// SHA-256 of the certificate.
    pub fingerprint: Vec<u8>,
    pub not_before_unix_seconds: i64,
    pub not_after_unix_seconds: i64,
}

impl ConnectorAuthority {
    /// Loads the intermediate and root from a PKI directory laid out by
    /// [`crate::dev_pki`].
    pub fn load(
        pki_dir: &Path,
        trust_domain: TrustDomain,
        lifetime: Duration,
    ) -> Result<Self, AuthorityError> {
        let intermediate_pem = read(&pki_dir.join(pki_files::CONNECTOR_CA_CERT))?;
        let key_pem = read(&pki_dir.join(pki_files::CONNECTOR_CA_KEY))?;
        let trust_bundle_pem = read(&pki_dir.join(pki_files::ROOT_CERT))?;

        let key = KeyPair::from_pem(&key_pem).map_err(|source| AuthorityError::BadKeyMaterial {
            what: "connector CA key",
            source,
        })?;
        let issuer = Issuer::from_ca_cert_pem(&intermediate_pem, key).map_err(|source| {
            AuthorityError::BadKeyMaterial {
                what: "connector CA certificate",
                source,
            }
        })?;

        Ok(Self {
            issuer,
            intermediate_pem,
            trust_bundle_pem,
            trust_domain,
            lifetime,
        })
    }

    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    pub fn trust_bundle_pem(&self) -> &str {
        &self.trust_bundle_pem
    }

    /// Signs a certificate for `connector` over the public key in
    /// `request_pem`. See [`SigningRequest::parse`] and [`Self::sign`].
    pub fn sign_request(
        &self,
        request_pem: &str,
        connector: ConnectorId,
    ) -> Result<IssuedCertificate, AuthorityError> {
        self.sign(&SigningRequest::parse(request_pem)?, connector)
    }

    /// Signs a certificate for `connector` over the request's public key.
    ///
    /// Only the key is taken from the request. Its subject, SANs and
    /// extensions are ignored entirely: the certificate says what Chord
    /// decided, not what the request asked for.
    pub fn sign(
        &self,
        request: &SigningRequest,
        connector: ConnectorId,
    ) -> Result<IssuedCertificate, AuthorityError> {
        let params = self.connector_params(connector)?;
        let certificate = params
            .signed_by(&request.0.public_key, &self.issuer)
            .map_err(AuthorityError::Signing)?;

        // Read from the signed certificate rather than from what was asked
        // for, so the record describes exactly the bytes handed over.
        let signed = X509::from_der(certificate.der()).map_err(AuthorityError::ReadBack)?;
        let record = CertificateRecord {
            serial: crate::serial_in_hex(&signed).map_err(AuthorityError::ReadBack)?,
            fingerprint: signed
                .digest(MessageDigest::sha256())
                .map_err(AuthorityError::ReadBack)?
                .to_vec(),
            not_before_unix_seconds: params.not_before.unix_timestamp(),
            not_after_unix_seconds: params.not_after.unix_timestamp(),
        };

        Ok(IssuedCertificate {
            chain_pem: format!("{}{}", certificate.pem(), self.intermediate_pem),
            trust_bundle_pem: self.trust_bundle_pem.clone(),
            record,
        })
    }

    /// Everything a connector certificate says, decided here.
    fn connector_params(
        &self,
        connector: ConnectorId,
    ) -> Result<CertificateParams, AuthorityError> {
        let mut params = CertificateParams::default();
        params.distinguished_name = common_name(&format!("connector {connector}"));
        params.subject_alt_names = vec![SanType::URI(
            connector
                .spiffe_uri(&self.trust_domain)
                .try_into()
                .map_err(|error: rcgen::Error| AuthorityError::Signing(error))?,
        )];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.use_authority_key_identifier_extension = true;
        set_validity(&mut params, self.lifetime)?;
        params.serial_number = Some(random_serial()?);
        Ok(params)
    }
}

// The three helpers below are building blocks for PKI tooling — the
// development PKI in `chord-ca` builds its CAs and servers from them. Services
// never need them: they issue through `ConnectorAuthority` and
// `ConfigurationSigningAuthority`, which decide every field themselves.

/// A distinguished name with only a common name. Chord identifies everything
/// by SAN; the CN is there for humans reading `openssl x509 -text`.
pub fn common_name(name: &str) -> DistinguishedName {
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, name);
    distinguished_name
}

/// Valid from a few minutes ago until `lifetime` from now.
pub fn set_validity(
    params: &mut CertificateParams,
    lifetime: Duration,
) -> Result<(), AuthorityError> {
    let now = OffsetDateTime::now_utc();
    params.not_before = now - CLOCK_SKEW_ALLOWANCE.min(lifetime / SKEW_ALLOWANCE_SHARE);
    params.not_after = now
        .checked_add(
            time::Duration::try_from(lifetime)
                .map_err(|_| AuthorityError::LifetimeOutOfRange(lifetime))?,
        )
        .ok_or(AuthorityError::LifetimeOutOfRange(lifetime))?;
    Ok(())
}

pub fn random_serial() -> Result<SerialNumber, AuthorityError> {
    let mut bytes = [0_u8; SERIAL_LEN];
    boring::rand::rand_bytes(&mut bytes).map_err(AuthorityError::Random)?;
    // The top bit clear keeps the DER INTEGER positive, as RFC 5280 requires.
    bytes[0] &= 0x7f;
    Ok(SerialNumber::from_slice(&bytes))
}

fn read(path: &Path) -> Result<String, AuthorityError> {
    std::fs::read_to_string(path).map_err(|source| AuthorityError::Unreadable {
        path: path.display().to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Agents renew half way through a certificate's validity. For a short
    /// lifetime, five minutes of backdating would put that point in the past
    /// before the certificate is even delivered.
    #[test]
    fn a_short_lived_certificate_is_not_due_for_renewal_when_issued() {
        let lifetime = Duration::from_secs(120);
        let mut params = CertificateParams::default();
        set_validity(&mut params, lifetime).unwrap();

        let validity = params.not_after - params.not_before;
        let half_way = params.not_before + validity / 2;
        assert!(
            half_way > OffsetDateTime::now_utc(),
            "a {lifetime:?} certificate must not be due for renewal on arrival"
        );
    }

    #[test]
    fn a_long_lived_certificate_allows_the_full_clock_skew() {
        let mut params = CertificateParams::default();
        set_validity(&mut params, Duration::from_secs(7 * 24 * 60 * 60)).unwrap();
        let backdated = OffsetDateTime::now_utc() - params.not_before;
        assert!(backdated >= time::Duration::minutes(4));
    }
}
