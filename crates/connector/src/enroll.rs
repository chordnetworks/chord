//! Getting this connector its first certificate.
//!
//! Runs once, when the identity directory is empty and the operator supplied
//! a one-time token:
//!
//! ```text
//! generate a P-256 key pair          (the private key never leaves this machine)
//! build a signing request over it    (proves we hold the private key)
//! POST it with the token             (over TLS that checks the server)
//! save key, certificate, trust bundle
//! ```
//!
//! The request carries the public key and the token, nothing else. The
//! certificate that comes back names whichever connector the token was
//! created for; nothing this agent says can change that.

use chord_common::enrollment::{
    CertificateResponse, EnrollmentToken, ExchangeRequest, exchange_path,
};
use chord_common::{ConnectorId, HttpsEndpoint};
use rcgen::{CertificateParams, KeyPair};
use thiserror::Error;
use tracing::info;

use crate::https::{HttpsError, post_json};
use crate::identity::{IdentityStore, IdentityWriteError};
use crate::tls::TlsTrust;

/// What the agent needs to enroll: where, as whom, and with which token.
#[derive(Debug, Clone)]
pub struct EnrollmentRequest {
    pub endpoint: HttpsEndpoint,
    pub connector: ConnectorId,
    pub token: EnrollmentToken,
    /// How to verify the enrollment endpoint. A connector holds no trust
    /// bundle yet, so this comes from configuration.
    pub trust: TlsTrust,
}

#[derive(Debug, Error)]
pub enum EnrollError {
    #[error("cannot create a key: {0}")]
    Key(rcgen::Error),

    #[error("cannot reach the enrollment endpoint: {0}")]
    Unreachable(HttpsError),

    /// The endpoint answered, and said no. A refused token is answered with
    /// 403 whatever the reason — used, expired, or for another connector —
    /// so the operator should issue a new one.
    #[error("enrollment endpoint answered {status}: {message}")]
    Refused { status: u16, message: String },

    #[error("enrollment endpoint sent an unreadable answer: {0}")]
    BadResponse(String),

    #[error("cannot store the new identity: {0}")]
    Store(#[from] IdentityWriteError),
}

/// Enrolls this connector and stores the identity it receives.
pub async fn enroll(request: &EnrollmentRequest, store: &IdentityStore) -> Result<(), EnrollError> {
    let key = KeyPair::generate().map_err(EnrollError::Key)?;
    let exchange = ExchangeRequest {
        token: request.token.clone(),
        csr_pem: signing_request(&key)?,
    };

    info!(endpoint = %request.endpoint, connector = %request.connector, "enrolling");
    let response = post_exchange(request, &exchange).await?;

    store.save(
        &key.serialize_pem(),
        &response.certificate_pem,
        &response.trust_bundle_pem,
    )?;
    info!(identity_dir = %store.dir().display(), "enrolled; identity saved");
    Ok(())
}

/// A signing request over `key`'s public half, signed by its private half.
///
/// It names nothing: the authority decides what the certificate says, and
/// ignores anything a request asks for.
pub fn signing_request(key: &KeyPair) -> Result<String, EnrollError> {
    CertificateParams::default()
        .serialize_request(key)
        .and_then(|request| request.pem())
        .map_err(EnrollError::Key)
}

async fn post_exchange(
    request: &EnrollmentRequest,
    exchange: &ExchangeRequest,
) -> Result<CertificateResponse, EnrollError> {
    let body = exchange
        .to_json()
        .map_err(|error| EnrollError::BadResponse(error.to_string()))?;
    let answer = post_json(
        &request.endpoint,
        &exchange_path(request.connector),
        body,
        &request.trust,
    )
    .await
    .map_err(|error| match error {
        HttpsError::Answered {
            status, message, ..
        } => EnrollError::Refused { status, message },
        HttpsError::BadResponse { reason, .. } => EnrollError::BadResponse(reason),
        unreachable @ HttpsError::Unreachable { .. } => EnrollError::Unreachable(unreachable),
    })?;
    CertificateResponse::from_json(&answer)
        .map_err(|error| EnrollError::BadResponse(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request leaves this machine; the private key must not be in it.
    #[test]
    fn the_exchange_request_carries_no_private_key() {
        let key = KeyPair::generate().unwrap();
        let exchange = ExchangeRequest {
            token: EnrollmentToken::new("chord_et_test"),
            csr_pem: signing_request(&key).unwrap(),
        };
        let body = String::from_utf8(exchange.to_json().unwrap()).unwrap();

        assert!(!body.contains("PRIVATE KEY"));
        let private_pem = key.serialize_pem();
        let private_base64 = private_pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect::<String>();
        assert!(!body.contains(&private_base64));
        assert!(body.contains("CERTIFICATE REQUEST"));
    }
}
