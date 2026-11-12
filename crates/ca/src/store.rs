//! What enrollment keeps: uses a token up, and puts the certificate it
//! bought on record.
//!
//! Whoever issues tokens owns them; the enrollment endpoint's part is the
//! single use, and saying which certificate came of it. [`EnrollmentStore`]
//! is that boundary. The rule "a token is consumed exactly once" belongs to
//! the store, so two machines racing with the same token cannot both win,
//! whichever instance of the endpoint each reached.
//!
//! [`InMemoryEnrollmentStore`] keeps both in memory and can issue tokens, so
//! tests of enrollment need no database. Chord's hosted control plane has a
//! database-backed store of its own, which applies the same checks in the
//! same order.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chord_common::ConnectorId;
use chord_common::enrollment::EnrollmentToken;
use chord_identity::CertificateRecord;
use thiserror::Error;

use crate::tokens;

/// Why a token was not accepted. Logged in full and counted, but never told
/// to the caller: every refusal looks the same from outside, so a caller
/// probing with stolen or guessed tokens learns nothing from the answer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TokenRefusal {
    #[error("no such token")]
    Unknown,
    #[error("token was issued for connector {issued_for}, not {presented_for}")]
    WrongConnector {
        issued_for: ConnectorId,
        presented_for: ConnectorId,
    },
    #[error("token has expired")]
    Expired,
    #[error("token has already been used")]
    AlreadyUsed,
    #[error("token was revoked")]
    Revoked,
}

#[derive(Debug, Error)]
pub enum StoreError {
    /// The store could not be asked, for a reason of its own: a database
    /// that did not answer, say.
    #[error("token store unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("could not generate a token: {0}")]
    Random(#[from] boring::error::ErrorStack),
    #[error("the token store answered with something unreadable: {0}")]
    Corrupt(String),
}

/// The one use of an enrollment token, and the record of what it bought.
#[async_trait]
pub trait EnrollmentStore: Send + Sync + std::fmt::Debug {
    /// Marks `token` used, if it is valid for `connector` and has never been
    /// used. Succeeds at most once per token, however many callers race.
    async fn consume(
        &self,
        token: &EnrollmentToken,
        connector: ConnectorId,
    ) -> Result<Result<(), TokenRefusal>, StoreError>;

    /// Puts on record the certificate just issued to `connector`, as its
    /// first.
    async fn record_certificate(
        &self,
        connector: ConnectorId,
        certificate: &CertificateRecord,
    ) -> Result<(), StoreError>;
}

/// Tokens and certificate records in memory, for tests: it can issue tokens
/// as a token issuer would, and consumes them by the same rules and in the
/// same order as the hosted control plane's database.
#[derive(Debug, Default)]
pub struct InMemoryEnrollmentStore {
    /// Keyed by the lookup part of the token.
    tokens: Mutex<HashMap<String, IssuedToken>>,
    certificates: Mutex<Vec<(ConnectorId, CertificateRecord)>>,
}

#[derive(Debug)]
struct IssuedToken {
    connector: ConnectorId,
    digest: [u8; 32],
    expires_at: Instant,
    consumed: bool,
    revoked: bool,
}

impl InMemoryEnrollmentStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a token for `connector`, valid for `lifetime`. The returned
    /// token is the only copy; the store keeps a digest.
    pub fn issue(
        &self,
        connector: ConnectorId,
        lifetime: Duration,
    ) -> Result<EnrollmentToken, StoreError> {
        let new = tokens::generate()?;
        self.lock().insert(
            new.lookup,
            IssuedToken {
                connector,
                digest: new.digest,
                expires_at: Instant::now() + lifetime,
                consumed: false,
                revoked: false,
            },
        );
        Ok(new.token)
    }

    /// Revokes `token`, as issuing a replacement or disabling its connector
    /// does.
    pub fn revoke(&self, token: &EnrollmentToken) {
        let Some(lookup) = tokens::lookup_of(token) else {
            return;
        };
        if let Some(issued) = self.lock().get_mut(lookup) {
            issued.revoked = true;
        }
    }

    /// The certificates recorded as issued to `connector`, oldest first.
    pub fn certificates_of(&self, connector: ConnectorId) -> Vec<CertificateRecord> {
        self.certificates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(issued_to, _)| *issued_to == connector)
            .map(|(_, certificate)| certificate.clone())
            .collect()
    }

    /// A poisoned lock only means another test thread panicked; the map
    /// itself is still usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, IssuedToken>> {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[async_trait]
impl EnrollmentStore for InMemoryEnrollmentStore {
    async fn consume(
        &self,
        token: &EnrollmentToken,
        connector: ConnectorId,
    ) -> Result<Result<(), TokenRefusal>, StoreError> {
        let Some(lookup) = tokens::lookup_of(token) else {
            return Ok(Err(TokenRefusal::Unknown));
        };
        let mut tokens = self.lock();
        let Some(issued) = tokens.get_mut(lookup) else {
            return Ok(Err(TokenRefusal::Unknown));
        };

        // The hosted database's checks in its order, so a test here refuses
        // a token for the reason production would.
        let refusal = if !tokens::digests_match(&issued.digest, &tokens::digest(token)) {
            Some(TokenRefusal::Unknown)
        } else if issued.connector != connector {
            Some(TokenRefusal::WrongConnector {
                issued_for: issued.connector,
                presented_for: connector,
            })
        } else if issued.revoked {
            Some(TokenRefusal::Revoked)
        } else if issued.consumed {
            Some(TokenRefusal::AlreadyUsed)
        } else if Instant::now() >= issued.expires_at {
            Some(TokenRefusal::Expired)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return Ok(Err(refusal));
        }
        issued.consumed = true;
        Ok(Ok(()))
    }

    async fn record_certificate(
        &self,
        connector: ConnectorId,
        certificate: &CertificateRecord,
    ) -> Result<(), StoreError> {
        self.certificates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((connector, certificate.clone()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connector(last: char) -> ConnectorId {
        ConnectorId::parse(&format!("00000000-0000-4000-8000-00000000000{last}")).unwrap()
    }

    const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

    #[tokio::test]
    async fn a_token_works_exactly_once() {
        let store = InMemoryEnrollmentStore::new();
        let token = store.issue(connector('a'), A_DAY).unwrap();

        assert_eq!(store.consume(&token, connector('a')).await.unwrap(), Ok(()));
        assert_eq!(
            store.consume(&token, connector('a')).await.unwrap(),
            Err(TokenRefusal::AlreadyUsed)
        );
    }

    #[tokio::test]
    async fn an_expired_token_is_refused() {
        let store = InMemoryEnrollmentStore::new();
        let token = store.issue(connector('a'), Duration::ZERO).unwrap();
        assert_eq!(
            store.consume(&token, connector('a')).await.unwrap(),
            Err(TokenRefusal::Expired)
        );
    }

    #[tokio::test]
    async fn a_revoked_token_is_refused() {
        let store = InMemoryEnrollmentStore::new();
        let token = store.issue(connector('a'), A_DAY).unwrap();
        store.revoke(&token);
        assert_eq!(
            store.consume(&token, connector('a')).await.unwrap(),
            Err(TokenRefusal::Revoked)
        );
    }

    #[tokio::test]
    async fn a_token_cannot_enroll_a_different_connector() {
        let store = InMemoryEnrollmentStore::new();
        let token = store.issue(connector('a'), A_DAY).unwrap();
        assert!(matches!(
            store.consume(&token, connector('b')).await.unwrap(),
            Err(TokenRefusal::WrongConnector { .. })
        ));
        // Trying it on the wrong connector does not use it up.
        assert_eq!(store.consume(&token, connector('a')).await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn an_invented_token_is_unknown() {
        let store = InMemoryEnrollmentStore::new();
        let real = store.issue(connector('a'), A_DAY).unwrap();

        // Right lookup, wrong secret: found, but the digest does not match.
        let lookup = tokens::lookup_of(&real).unwrap();
        let forged = EnrollmentToken::new(format!("chord_et_{lookup}_{}", "0".repeat(64)));
        assert_eq!(
            store.consume(&forged, connector('a')).await.unwrap(),
            Err(TokenRefusal::Unknown)
        );
        assert_eq!(
            store
                .consume(&EnrollmentToken::new("rubbish"), connector('a'))
                .await
                .unwrap(),
            Err(TokenRefusal::Unknown)
        );
    }
}
