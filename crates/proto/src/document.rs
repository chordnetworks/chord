//! Signed desired-state documents.
//!
//! The control plane signs every document it compiles, and an agent verifies
//! it before anything in it takes effect. Transport security protects the
//! connection; this protects the *content*, so a bug or compromise anywhere in
//! the delivery path — a gateway, a load balancer, a cache — cannot
//! manufacture configuration.
//!
//! A document is a `COSE_Sign1` structure (RFC 9052), signed with ES256:
//!
//! ```text
//! protected     alg ES256, key id, chord.target, chord.generation, chord.schema
//! unprotected   x5chain: the signing certificate and its CA (RFC 9360)
//! payload       the connector's configuration, serialized once, by the signer
//! signature     over the protected headers and the payload together
//! ```
//!
//! The target connector and generation sit in the *protected* headers, so a
//! document cannot be replayed at another connector or passed off as another
//! generation. The payload is serialized exactly once; the signature and the
//! configuration hash are both over those bytes, so nobody ever re-serializes
//! in order to verify.
//!
//! The verifier is handed no signing key in advance. The signing certificate
//! travels in the document, and [`ConfigurationSignerTrust`] decides whether it
//! chains to a trusted root through the configuration signing CA. The key id —
//! a digest of the signing certificate — lets a verifier remember signers it
//! has already checked instead of walking the chain for every document.
//!
//! A document verifies only while the certificate that signed it is valid,
//! and the control plane's signing certificates last a day. So every
//! [`SignedDocument`] says when it [`expires`](SignedDocument::expires), and
//! whoever keeps documents can sign them again before then.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use boring::bn::BigNum;
use boring::ec::EcKey;
use boring::ecdsa::EcdsaSig;
use boring::pkey::{PKey, Private, Public};
use boring::sha::sha256;
use boring::x509::X509;
use chord_common::ConnectorId;
use chord_identity::SigningCertificate;
use chord_identity::expiry::Expiry;
use chord_identity::signer_trust::{ConfigurationSignerTrust, SignerRefusal};
use coset::cbor::Value;
use coset::{Algorithm, CborSerializable, CoseSign1, CoseSign1Builder, Header, Label, iana};
use prost::Message;
use thiserror::Error;

use crate::configuration::{ConfigurationError, ConnectorConfiguration};
use crate::v1::{AckResult, DesiredState};

/// The newest desired-state schema this code understands. Schema 2 is schema
/// 1 with grants that name a range behind a connector. Schema 3 was schema 2
/// with grants with every connector in the network, which nothing writes any
/// more. Schema 4 is schema 3 with grants into another network. Schema 5 is
/// schema 4 with local ports a connector in proxy mode listens on.
///
/// A document is written in the oldest schema that can say what it holds, so
/// one with no range is still schema 1 and a reader from before ranges goes
/// on accepting it. Such a reader must refuse one with a range: protobuf
/// would hand it the grant without the range, and it would read the grant as
/// reaching the connector itself. In the same way, a reader before schema 4
/// would read a grant into another network as one into its own, and a
/// reader before schema 5 would run without the ports it was given.
pub const SCHEMA_VERSION: u32 = 5;

/// The schema that brought local ports.
const PORTS_SCHEMA: u32 = 5;

/// The schema that brought grants into another network.
const NETWORKS_SCHEMA: u32 = 4;

/// The schema that brought grants behind a connector.
const RANGES_SCHEMA: u32 = 2;

/// The schema every reader knows.
const FIRST_SCHEMA: u32 = 1;

/// A document is a few kilobytes. Anything this large is not one, and is
/// refused before it is parsed.
const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// An ES256 signature is the two 32-byte halves of the ECDSA signature, side
/// by side (RFC 9053 §2.1), not the DER encoding TLS uses.
const P256_SCALAR_LEN: usize = 32;

/// Chord's own protected headers. Text labels keep them readable in a CBOR
/// dump and impossible to confuse with registered ones.
const TARGET_LABEL: &str = "chord.target";
const GENERATION_LABEL: &str = "chord.generation";
const SCHEMA_LABEL: &str = "chord.schema";

/// Why a document could not be produced.
#[derive(Debug, Error)]
pub enum SigningError {
    #[error("cannot load the signing key or certificate: {0}")]
    BadKeyMaterial(String),

    #[error("cannot sign: {0}")]
    Crypto(String),

    #[error("cannot encode the document: {0}")]
    Encoding(String),
}

/// Why a document was refused. Each maps to what the agent acknowledges.
#[derive(Debug, Error)]
pub enum DocumentError {
    #[error("document is {0} bytes, more than any document could be")]
    TooLarge(usize),

    #[error("not a COSE_Sign1 document: {0}")]
    Malformed(String),

    #[error("document is not signed with ES256")]
    WrongAlgorithm,

    #[error("signing certificate refused: {0}")]
    Signer(#[from] SignerRefusal),

    #[error("signature does not verify")]
    BadSignature,

    #[error("document is for connector {found}, not {expected}")]
    WrongTarget {
        expected: ConnectorId,
        found: String,
    },

    #[error("document schema {0} is not one this agent understands")]
    UnsupportedSchema(u64),

    #[error("document payload is not a desired state: {0}")]
    BadPayload(String),

    #[error("document is signed correctly but cannot be acted on: {0}")]
    Invalid(#[from] ConfigurationError),
}

impl DocumentError {
    /// What an agent tells the control plane it did with such a document.
    pub fn ack_result(&self) -> AckResult {
        match self {
            Self::WrongTarget { .. } => AckResult::RejectedTarget,
            Self::UnsupportedSchema(_) => AckResult::RejectedSchema,
            Self::BadPayload(_) | Self::Invalid(_) => AckResult::RejectedInvalid,
            Self::TooLarge(_)
            | Self::Malformed(_)
            | Self::WrongAlgorithm
            | Self::Signer(_)
            | Self::BadSignature => AckResult::RejectedSignature,
        }
    }
}

/// A freshly signed document, and the configuration hash an agent will report
/// once it has applied it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDocument {
    pub bytes: Vec<u8>,
    /// SHA-256 of the payload bytes inside `bytes`.
    pub config_hash: [u8; 32],
    /// When the certificate that signed it expires. From then on no agent
    /// accepts it, however correct its contents.
    pub expires: SystemTime,
}

/// The oldest schema that can say what `configuration` holds.
fn schema_for(configuration: &ConnectorConfiguration) -> u32 {
    let policy = configuration.policy();
    if !configuration.ports().is_empty() {
        PORTS_SCHEMA
    } else if policy.crosses_networks() {
        NETWORKS_SCHEMA
    } else if policy.names_a_range() {
        RANGES_SCHEMA
    } else {
        FIRST_SCHEMA
    }
}

/// A document whose signature, signer, target, schema and contents have all
/// been checked: everything an agent needs to apply it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDocument {
    pub target: ConnectorId,
    pub generation: u64,
    /// SHA-256 of the payload bytes: the configuration hash an agent reports.
    pub config_hash: [u8; 32],
    pub configuration: ConnectorConfiguration,
}

/// Signs documents with one signing certificate.
pub struct DocumentSigner {
    key: EcKey<Private>,
    chain_der: Vec<Vec<u8>>,
    key_id: Vec<u8>,
    /// When the signing certificate expires, and with it every document
    /// signed here.
    expires: SystemTime,
}

impl std::fmt::Debug for DocumentSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private key never appears in a log line.
        f.debug_struct("DocumentSigner").finish_non_exhaustive()
    }
}

impl DocumentSigner {
    /// A signer holding a certificate from the configuration signing CA.
    pub fn new(certificate: &SigningCertificate) -> Result<Self, SigningError> {
        Self::from_pem(
            certificate.private_key_pem().as_bytes(),
            certificate.chain_pem().as_bytes(),
        )
    }

    /// A signer from a PEM private key and its certificate chain, leaf first.
    ///
    /// For tests that need to sign with something other than a proper
    /// signing certificate, to show it is refused; services use [`Self::new`].
    pub fn from_pem(key_pem: &[u8], chain_pem: &[u8]) -> Result<Self, SigningError> {
        let bad =
            |error: boring::error::ErrorStack| SigningError::BadKeyMaterial(error.to_string());
        let key = PKey::private_key_from_pem(key_pem)
            .and_then(|key| key.ec_key())
            .map_err(bad)?;
        let chain_der = X509::stack_from_pem(chain_pem)
            .map_err(bad)?
            .iter()
            .map(|certificate| certificate.to_der())
            .collect::<Result<Vec<_>, _>>()
            .map_err(bad)?;
        let leaf = chain_der
            .first()
            .ok_or_else(|| SigningError::BadKeyMaterial("no signing certificate".to_owned()))?;
        let key_id = key_id_of(leaf);
        let certificate = X509::from_der(leaf).map_err(bad)?;
        let expires = Expiry::of_certificate(&certificate)
            .map_err(|error| SigningError::BadKeyMaterial(error.to_string()))?
            .at;
        Ok(Self {
            key,
            chain_der,
            key_id,
            expires,
        })
    }

    /// When the signing certificate expires, and with it every document
    /// signed here.
    pub fn expires(&self) -> SystemTime {
        self.expires
    }

    /// Signs `configuration` as generation `generation` for `target`.
    pub fn sign(
        &self,
        configuration: &ConnectorConfiguration,
        target: ConnectorId,
        generation: u64,
    ) -> Result<SignedDocument, SigningError> {
        let protected = Header {
            alg: Some(Algorithm::Assigned(iana::Algorithm::ES256)),
            key_id: self.key_id.clone(),
            rest: vec![
                (
                    Label::Text(TARGET_LABEL.to_owned()),
                    Value::Text(target.to_string()),
                ),
                (
                    Label::Text(GENERATION_LABEL.to_owned()),
                    Value::from(generation),
                ),
                (
                    Label::Text(SCHEMA_LABEL.to_owned()),
                    Value::from(schema_for(configuration)),
                ),
            ],
            ..Header::default()
        };
        let unprotected = Header {
            rest: vec![(
                Label::Int(iana::HeaderParameter::X5Chain as i64),
                Value::Array(self.chain_der.iter().cloned().map(Value::Bytes).collect()),
            )],
            ..Header::default()
        };

        let payload = configuration.to_wire().encode_to_vec();
        let config_hash = sha256(&payload);
        let document = CoseSign1Builder::new()
            .protected(protected)
            .unprotected(unprotected)
            .payload(payload)
            .try_create_signature(b"", |data| self.es256(data))?
            .build();
        let bytes = document
            .to_vec()
            .map_err(|error| SigningError::Encoding(error.to_string()))?;
        Ok(SignedDocument {
            bytes,
            config_hash,
            expires: self.expires,
        })
    }

    fn es256(&self, data: &[u8]) -> Result<Vec<u8>, SigningError> {
        let crypto = |error: boring::error::ErrorStack| SigningError::Crypto(error.to_string());
        let signature = EcdsaSig::sign(&sha256(data), &self.key).map_err(crypto)?;
        let mut raw = signature
            .r()
            .to_vec_padded(P256_SCALAR_LEN)
            .map_err(crypto)?;
        raw.extend(
            signature
                .s()
                .to_vec_padded(P256_SCALAR_LEN)
                .map_err(crypto)?,
        );
        Ok(raw)
    }
}

/// A signer this verifier has already checked, remembered until its
/// certificate expires.
#[derive(Debug)]
struct CheckedSigner {
    public_key: EcKey<Public>,
    not_after_unix: i64,
}

/// Verifies documents against a set of trust anchors.
#[derive(Debug)]
pub struct DocumentVerifier {
    trust: ConfigurationSignerTrust,
    checked_signers: HashMap<Vec<u8>, CheckedSigner>,
}

impl DocumentVerifier {
    pub fn new(trust: ConfigurationSignerTrust) -> Self {
        Self {
            trust,
            checked_signers: HashMap::new(),
        }
    }

    pub fn trust(&self) -> &ConfigurationSignerTrust {
        &self.trust
    }

    /// Verifies a document meant for `expected_target`.
    ///
    /// The signature is checked before anything the document says is
    /// believed: the target and generation are only read from headers whose
    /// signature has verified.
    pub fn verify(
        &mut self,
        bytes: &[u8],
        expected_target: ConnectorId,
    ) -> Result<VerifiedDocument, DocumentError> {
        if bytes.len() > MAX_DOCUMENT_BYTES {
            return Err(DocumentError::TooLarge(bytes.len()));
        }
        let document = CoseSign1::from_slice(bytes)
            .map_err(|error| DocumentError::Malformed(error.to_string()))?;
        let headers = &document.protected.header;
        if headers.alg != Some(Algorithm::Assigned(iana::Algorithm::ES256)) {
            return Err(DocumentError::WrongAlgorithm);
        }

        let signer_key = self.signer_key(&headers.key_id, &document.unprotected)?;
        document.verify_signature(b"", |signature, data| {
            es256_verify(&signer_key, signature, data)
        })?;

        let target = text_header(headers, TARGET_LABEL)?;
        if target != expected_target.to_string() {
            return Err(DocumentError::WrongTarget {
                expected: expected_target,
                found: target.to_owned(),
            });
        }
        let schema = integer_header(headers, SCHEMA_LABEL)?;
        if !(u64::from(FIRST_SCHEMA)..=u64::from(SCHEMA_VERSION)).contains(&schema) {
            return Err(DocumentError::UnsupportedSchema(schema));
        }
        let generation = integer_header(headers, GENERATION_LABEL)?;
        let payload = document
            .payload
            .as_deref()
            .ok_or_else(|| DocumentError::Malformed("no payload".to_owned()))?;
        let wire = DesiredState::decode(payload)
            .map_err(|error| DocumentError::BadPayload(error.to_string()))?;
        let configuration = ConnectorConfiguration::from_wire(wire)?;
        if schema < u64::from(schema_for(&configuration)) {
            return Err(DocumentError::BadPayload(format!(
                "schema {schema} cannot hold what this document's grants or ports name"
            )));
        }

        Ok(VerifiedDocument {
            target: expected_target,
            generation,
            config_hash: sha256(payload),
            configuration,
        })
    }

    /// The key a document claims to be signed with, after checking that its
    /// certificate chain makes it a configuration signer.
    ///
    /// The key id is a digest of the signing certificate, so it is checked
    /// against the certificate actually presented before the cache is
    /// consulted: a document cannot name a trusted signer's id while carrying
    /// some other certificate.
    fn signer_key(
        &mut self,
        key_id: &[u8],
        unprotected: &Header,
    ) -> Result<EcKey<Public>, DocumentError> {
        let chain = x5chain(unprotected)?;
        let leaf = chain.first().ok_or(SignerRefusal::NoCertificate)?;
        if key_id != key_id_of(leaf).as_slice() {
            return Err(DocumentError::Malformed(
                "key id does not match the signing certificate".to_owned(),
            ));
        }

        let now = unix_now();
        if let Some(checked) = self.checked_signers.get(key_id)
            && now < checked.not_after_unix
        {
            return Ok(checked.public_key.clone());
        }
        let verified = self.trust.verify_signer(&chain)?;
        self.checked_signers.insert(
            key_id.to_vec(),
            CheckedSigner {
                public_key: verified.public_key.clone(),
                not_after_unix: verified.not_after_unix,
            },
        );
        Ok(verified.public_key)
    }
}

/// When the certificate that signed `document` ends, and with it the
/// document. Nothing is checked, so this says only what the document claims:
/// it is for reporting on a document, never for accepting one.
pub fn signer_expiry(document: &[u8]) -> Result<Expiry, DocumentError> {
    if document.len() > MAX_DOCUMENT_BYTES {
        return Err(DocumentError::TooLarge(document.len()));
    }
    let document = CoseSign1::from_slice(document)
        .map_err(|error| DocumentError::Malformed(error.to_string()))?;
    let chain = x5chain(&document.unprotected)?;
    let leaf = chain.first().ok_or(SignerRefusal::NoCertificate)?;
    let certificate =
        X509::from_der(leaf).map_err(|error| DocumentError::Malformed(error.to_string()))?;
    Expiry::of_certificate(&certificate)
        .map_err(|error| DocumentError::Malformed(error.to_string()))
}

fn es256_verify(key: &EcKey<Public>, signature: &[u8], data: &[u8]) -> Result<(), DocumentError> {
    if signature.len() != 2 * P256_SCALAR_LEN {
        return Err(DocumentError::BadSignature);
    }
    let (r, s) = signature.split_at(P256_SCALAR_LEN);
    let verified = BigNum::from_slice(r)
        .and_then(|r| Ok((r, BigNum::from_slice(s)?)))
        .and_then(|(r, s)| EcdsaSig::from_private_components(r, s))
        .and_then(|signature| signature.verify(&sha256(data), key));
    match verified {
        Ok(true) => Ok(()),
        _ => Err(DocumentError::BadSignature),
    }
}

/// The signing chain from the `x5chain` header: one certificate as a byte
/// string, or several as an array of them (RFC 9360 §2).
fn x5chain(unprotected: &Header) -> Result<Vec<Vec<u8>>, DocumentError> {
    let label = Label::Int(iana::HeaderParameter::X5Chain as i64);
    let value = unprotected
        .rest
        .iter()
        .find(|(name, _)| *name == label)
        .map(|(_, value)| value)
        .ok_or(SignerRefusal::NoCertificate)?;
    match value {
        Value::Bytes(single) => Ok(vec![single.clone()]),
        Value::Array(many) => many
            .iter()
            .map(|item| match item {
                Value::Bytes(der) => Ok(der.clone()),
                _ => Err(DocumentError::Malformed(
                    "x5chain holds something other than certificates".to_owned(),
                )),
            })
            .collect(),
        _ => Err(DocumentError::Malformed(
            "x5chain is not a certificate chain".to_owned(),
        )),
    }
}

fn text_header<'a>(headers: &'a Header, label: &str) -> Result<&'a str, DocumentError> {
    match header(headers, label)? {
        Value::Text(text) => Ok(text),
        _ => Err(DocumentError::Malformed(format!("{label} is not text"))),
    }
}

fn integer_header(headers: &Header, label: &str) -> Result<u64, DocumentError> {
    match header(headers, label)? {
        Value::Integer(integer) => u64::try_from(*integer)
            .map_err(|_| DocumentError::Malformed(format!("{label} is not a whole number"))),
        _ => Err(DocumentError::Malformed(format!("{label} is not a number"))),
    }
}

fn header<'a>(headers: &'a Header, label: &str) -> Result<&'a Value, DocumentError> {
    headers
        .rest
        .iter()
        .find(|(name, _)| matches!(name, Label::Text(text) if text == label))
        .map(|(_, value)| value)
        .ok_or_else(|| DocumentError::Malformed(format!("no {label} header")))
}

/// A signer's key id: the SHA-256 of its certificate.
fn key_id_of(certificate_der: &[u8]) -> Vec<u8> {
    sha256(certificate_der).to_vec()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}
