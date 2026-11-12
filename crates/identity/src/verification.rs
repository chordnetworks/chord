//! Turning a TLS client certificate into who it names: a [`ConnectorId`], or
//! a [`RelayName`].
//!
//! A connector proves who it is during a TLS handshake, before it can send a
//! single request, and so does a relay calling the control plane. Two checks
//! together make that proof unforgeable, and this module configures both:
//!
//! - **Possession.** The client signs the handshake transcript with the
//!   private key matching its certificate. `BoringSSL` checks this itself; it
//!   proves the peer holds the key, for this connection, and cannot be
//!   replayed because the transcript includes the server's own fresh random.
//! - **Vouching.** The certificate must chain to the CA that issues its kind
//!   of caller — the connector CA for a connector, the relay CA for a relay —
//!   be within its validity dates, and name one caller of that kind in the
//!   expected trust domain. Without this, anyone could self-sign a
//!   certificate naming any connector and pass the first check.
//!
//! Each kind's CA is its *only* trust anchor. Chord's server certificates
//! are signed by the root, a connector's by the connector CA and a relay's by
//! the relay CA, so none of them can be presented as another.
//!
//! The relay admits connectors alone, with [`ConnectorTrust`]. The control
//! gateway admits connectors and relays on one door, with [`CallerTrust`],
//! which accepts each kind only through its own CA and says which kind it
//! was. Both get their answers from the same code.

use std::path::Path;

use boring::ssl::{SslContextBuilder, SslRef, SslVerifyMode};
use boring::x509::store::X509StoreBuilder;
use boring::x509::verify::X509VerifyFlags;
use boring::x509::{X509, X509Ref, X509StoreContextRef, X509VerifyError};
use thiserror::Error;

use chord_common::{ConnectorId, IdentityError, RelayName, TrustDomain};

/// Why a client certificate was not accepted. Each is a different thing for
/// an operator to fix, so each is reported separately.
#[derive(Debug, Error)]
pub enum CertificateRefusal {
    /// It does not chain to the CA this server trusts for its kind of caller:
    /// signed by some other CA, signed by Chord's root rather than that CA,
    /// or self-signed.
    #[error("not issued by the CA this server trusts: {0}")]
    UntrustedIssuer(String),

    #[error("outside its validity dates: {0}")]
    Expired(X509VerifyError),

    /// Issued by that CA, but it does not name exactly one caller of the
    /// expected kind in the expected trust domain.
    #[error("does not name an identity this server accepts: {0}")]
    InvalidIdentity(String),
}

#[derive(Debug, Error)]
pub enum TrustSetupError {
    #[error("cannot read the CA certificate {path}: {source}")]
    Unreadable {
        path: String,
        source: std::io::Error,
    },

    #[error("cannot configure certificate verification ({step}): {source}")]
    Tls {
        step: &'static str,
        source: boring::error::ErrorStack,
    },
}

/// What a server accepts as a connector: certificates issued by one CA,
/// naming identities in one trust domain.
#[derive(Debug, Clone)]
pub struct ConnectorTrust {
    connector_ca: X509,
    trust_domain: TrustDomain,
}

impl ConnectorTrust {
    pub fn load(connector_ca: &Path, trust_domain: TrustDomain) -> Result<Self, TrustSetupError> {
        Ok(Self {
            connector_ca: load_ca(connector_ca)?,
            trust_domain,
        })
    }

    pub fn trust_domain(&self) -> &TrustDomain {
        &self.trust_domain
    }

    /// Makes `context` demand a client certificate and accept only one this
    /// trust vouches for. `on_refusal` is told about each refused certificate,
    /// so the server can log and count it in its own terms.
    ///
    /// A client that sends no certificate at all fails the handshake with
    /// TLS's own "certificate required" alert. `BoringSSL` does not consult
    /// the verify callback in that case, so `on_refusal` never hears of it.
    pub fn require_connector_certificates(
        &self,
        context: &mut SslContextBuilder,
        on_refusal: impl Fn(&CertificateRefusal) + Send + Sync + 'static,
    ) -> Result<(), TrustSetupError> {
        let trust_domain = self.trust_domain.clone();
        require_certificates(
            &[&self.connector_ca],
            context,
            move |leaf| connector_named_by(leaf, &trust_domain).map(|_| ()),
            on_refusal,
        )
    }

    /// The connector a finished handshake authenticated.
    ///
    /// The handshake has already refused anything this would refuse, so this
    /// failing means the TLS context was not configured by
    /// [`Self::require_connector_certificates`]. It is checked anyway: a
    /// connection is served only with an identity, and only an identity read
    /// from a certificate the handshake verified.
    pub fn verified_connector(&self, ssl: &SslRef) -> Result<ConnectorId, CertificateRefusal> {
        let certificate = verified_peer(ssl)?;
        connector_named_by(&certificate, &self.trust_domain)
    }
}

/// What a server accepts as a relay: certificates issued by the relay CA,
/// naming relays in one trust domain.
#[derive(Debug, Clone)]
pub struct RelayTrust {
    relay_ca: X509,
    trust_domain: TrustDomain,
}

impl RelayTrust {
    pub fn load(relay_ca: &Path, trust_domain: TrustDomain) -> Result<Self, TrustSetupError> {
        Ok(Self {
            relay_ca: load_ca(relay_ca)?,
            trust_domain,
        })
    }
}

/// Who a verified client certificate names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Connector(ConnectorId),
    Relay(RelayName),
}

impl std::fmt::Display for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connector(connector) => write!(f, "connector {connector}"),
            Self::Relay(relay) => write!(f, "relay {relay}"),
        }
    }
}

/// What a server accepts from either kind of caller, on one door: a
/// connector's certificate only if the connector CA issued it, and a relay's
/// only if the relay CA did. So a machine's key can never pass as a relay's,
/// nor a relay's as a machine's, though both arrive at the same port.
#[derive(Debug, Clone)]
pub struct CallerTrust {
    connectors: ConnectorTrust,
    relays: RelayTrust,
}

impl CallerTrust {
    pub fn new(connectors: ConnectorTrust, relays: RelayTrust) -> Self {
        Self { connectors, relays }
    }

    /// Makes `context` demand a client certificate from a connector or a
    /// relay, as [`ConnectorTrust::require_connector_certificates`] does from
    /// a connector alone.
    pub fn require_caller_certificates(
        &self,
        context: &mut SslContextBuilder,
        on_refusal: impl Fn(&CertificateRefusal) + Send + Sync + 'static,
    ) -> Result<(), TrustSetupError> {
        let trust = self.clone();
        require_certificates(
            &[&self.connectors.connector_ca, &self.relays.relay_ca],
            context,
            move |leaf| trust.caller_named_by(leaf).map(|_| ()),
            on_refusal,
        )
    }

    /// The caller a finished handshake authenticated, checked again for the
    /// reason [`ConnectorTrust::verified_connector`] gives.
    pub fn verified_caller(&self, ssl: &SslRef) -> Result<Caller, CertificateRefusal> {
        let certificate = verified_peer(ssl)?;
        self.caller_named_by(&certificate)
    }

    /// Who a certificate whose chain has verified names, by which CA issued
    /// it. Both CAs sign only end certificates, so the issuer of a verified
    /// leaf is the CA it was verified through.
    fn caller_named_by(&self, leaf: &X509Ref) -> Result<Caller, CertificateRefusal> {
        if self.connectors.connector_ca.issued(leaf).is_ok() {
            return connector_named_by(leaf, &self.connectors.trust_domain).map(Caller::Connector);
        }
        if self.relays.relay_ca.issued(leaf).is_ok() {
            return relay_named_by(leaf, &self.relays.trust_domain).map(Caller::Relay);
        }
        Err(CertificateRefusal::UntrustedIssuer(
            "issued by neither the connector CA nor the relay CA".to_owned(),
        ))
    }
}

/// The connector and trust domain named by the first certificate in a PEM
/// chain, without verifying anything.
///
/// For a connector reading its *own* certificate — to know which connector it
/// is when it asks for a renewal. A server must never use this to decide who a
/// caller is; that is [`ConnectorTrust::verified_connector`].
pub fn identity_in_own_certificate(pem: &[u8]) -> Result<(TrustDomain, ConnectorId), String> {
    let certificate = X509::from_pem(pem).map_err(|error| error.to_string())?;
    match spiffe_uris(&certificate).as_slice() {
        [uri] => ConnectorId::named_in_spiffe_uri(uri).map_err(|error| error.to_string()),
        _ => Err("the certificate does not carry exactly one URI identity".to_owned()),
    }
}

fn load_ca(path: &Path) -> Result<X509, TrustSetupError> {
    let pem = std::fs::read(path).map_err(|source| TrustSetupError::Unreadable {
        path: path.display().to_string(),
        source,
    })?;
    X509::from_pem(&pem).map_err(|source| TrustSetupError::Tls {
        step: "parse the CA certificate",
        source,
    })
}

/// Makes `context` demand a client certificate chaining to one of `cas`,
/// whose leaf `accept` then accepts.
fn require_certificates(
    cas: &[&X509],
    context: &mut SslContextBuilder,
    accept: impl Fn(&X509Ref) -> Result<(), CertificateRefusal> + Send + Sync + 'static,
    on_refusal: impl Fn(&CertificateRefusal) + Send + Sync + 'static,
) -> Result<(), TrustSetupError> {
    let tls = |step| move |source| TrustSetupError::Tls { step, source };

    // Each CA is an intermediate. PARTIAL_CHAIN lets it be the anchor without
    // its root in the store — and keeping the root out is the point, because
    // the root also signs server certificates and the other kinds' CAs.
    let mut store = X509StoreBuilder::new().map_err(tls("create trust store"))?;
    for ca in cas {
        store.add_cert((*ca).clone()).map_err(tls("trust the CA"))?;
        context.add_client_ca(ca).map_err(tls("advertise the CA"))?;
    }
    store.set_flags(X509VerifyFlags::PARTIAL_CHAIN);
    context.set_cert_store_builder(store);

    context.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        move |preverified, chain| {
            let judged = match verified_leaf(preverified, chain) {
                Ok(Some(leaf)) => accept(leaf),
                Ok(None) => Ok(()),
                Err(refusal) => Err(refusal),
            };
            match judged {
                Ok(()) => true,
                Err(refusal) => {
                    on_refusal(&refusal);
                    false
                }
            }
        },
    );
    Ok(())
}

/// The certificate a finished handshake verified.
fn verified_peer(ssl: &SslRef) -> Result<X509, CertificateRefusal> {
    ssl.verify_result()
        .map_err(|error| CertificateRefusal::UntrustedIssuer(error.to_string()))?;
    ssl.peer_certificate().ok_or_else(|| {
        CertificateRefusal::UntrustedIssuer("no client certificate was verified".to_owned())
    })
}

/// Decides one step of chain verification.
///
/// `BoringSSL` calls this for each certificate in the chain, with
/// `preverified` saying whether it passed `BoringSSL`'s own checks. A failure
/// at any depth is classified and refused. The leaf (depth 0), once it has
/// passed, is returned for the caller to judge who it names; any other
/// certificate that passed needs nothing more.
fn verified_leaf(
    preverified: bool,
    chain: &X509StoreContextRef,
) -> Result<Option<&X509Ref>, CertificateRefusal> {
    if !preverified {
        return Err(match chain.verify_result() {
            Err(error)
                if error == X509VerifyError::CERT_HAS_EXPIRED
                    || error == X509VerifyError::CERT_NOT_YET_VALID =>
            {
                CertificateRefusal::Expired(error)
            }
            Err(error) => CertificateRefusal::UntrustedIssuer(error.to_string()),
            Ok(()) => CertificateRefusal::UntrustedIssuer("chain did not verify".to_owned()),
        });
    }
    if chain.error_depth() != 0 {
        return Ok(None);
    }
    chain.current_cert().map(Some).ok_or_else(|| {
        CertificateRefusal::InvalidIdentity("no leaf certificate in the chain".to_owned())
    })
}

/// The connector a certificate names.
fn connector_named_by(
    certificate: &X509Ref,
    trust_domain: &TrustDomain,
) -> Result<ConnectorId, CertificateRefusal> {
    ConnectorId::from_spiffe_uri(&the_one_uri(certificate)?, trust_domain)
        .map_err(|error: IdentityError| CertificateRefusal::InvalidIdentity(error.to_string()))
}

/// The relay a certificate names.
fn relay_named_by(
    certificate: &X509Ref,
    trust_domain: &TrustDomain,
) -> Result<RelayName, CertificateRefusal> {
    RelayName::from_spiffe_uri(&the_one_uri(certificate)?, trust_domain)
        .map_err(|error: IdentityError| CertificateRefusal::InvalidIdentity(error.to_string()))
}

/// The identity URI a certificate carries. SPIFFE requires exactly one URI
/// SAN, so a certificate with several is refused rather than having one
/// chosen from it.
fn the_one_uri(certificate: &X509Ref) -> Result<String, CertificateRefusal> {
    let uris = spiffe_uris(certificate);
    match uris.as_slice() {
        [uri] => Ok(uri.clone()),
        [] => Err(CertificateRefusal::InvalidIdentity(
            "the certificate carries no URI identity".to_owned(),
        )),
        _ => Err(CertificateRefusal::InvalidIdentity(format!(
            "the certificate carries {} URI identities; exactly one is allowed",
            uris.len()
        ))),
    }
}

fn spiffe_uris(certificate: &X509Ref) -> Vec<String> {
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
