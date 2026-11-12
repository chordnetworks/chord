//! Trading a one-time token for a connector's first certificate.
//!
//! The order of the four steps is the design:
//!
//! 1. **Check the signing request.** Its signature must verify, proving the
//!    caller holds the private key. Done first so a malformed request cannot
//!    burn the token it arrived with.
//! 2. **Consume the token.** It must exist, be unused, unexpired and issued
//!    for the connector named in the path. Consuming is atomic, so a token
//!    enrolls at most one key, however many callers race with it.
//! 3. **Sign for the token's connector.** The identity comes from the token
//!    record, never from the request. If it came from the request, any valid
//!    token could obtain a certificate for any connector.
//! 4. **Put the certificate on record,** and only then hand it over. A
//!    certificate nobody can list is one nobody can later find to revoke, so
//!    one that could not be recorded never leaves this process.
//!
//! Nothing here knows about HTTP; `server.rs` turns requests into calls to
//! [`Enrollment::exchange`] and its answers back into responses.

use std::sync::Arc;

use chord_common::ConnectorId;
use chord_common::enrollment::{CertificateResponse, ExchangeRequest};
use thiserror::Error;
use tracing::{info, warn};

use crate::store::{EnrollmentStore, StoreError, TokenRefusal};
use chord_identity::issuance::{AuthorityError, ConnectorAuthority, SigningRequest};

/// Why an exchange did not produce a certificate.
#[derive(Debug, Error)]
pub enum ExchangeError {
    /// The token was not accepted. The reason is logged; the caller is told
    /// only that enrollment was refused.
    #[error("enrollment refused: {0}")]
    Refused(TokenRefusal),

    /// The signing request was malformed or its signature did not verify.
    #[error(transparent)]
    BadRequest(AuthorityError),

    /// Something on this side failed. Not the caller's fault.
    #[error("enrollment unavailable: {0}")]
    Unavailable(String),
}

impl From<StoreError> for ExchangeError {
    fn from(error: StoreError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// The enrollment endpoint's logic: a token store and the CA that signs.
#[derive(Debug, Clone)]
pub struct Enrollment {
    store: Arc<dyn EnrollmentStore>,
    authority: Arc<ConnectorAuthority>,
}

impl Enrollment {
    pub fn new(store: Arc<dyn EnrollmentStore>, authority: Arc<ConnectorAuthority>) -> Self {
        Self { store, authority }
    }

    /// Exchanges `request` for a certificate naming `connector`, the
    /// connector the caller addressed and the token must have been issued for.
    pub async fn exchange(
        &self,
        connector: ConnectorId,
        request: &ExchangeRequest,
    ) -> Result<CertificateResponse, ExchangeError> {
        let signing_request =
            SigningRequest::parse(&request.csr_pem).map_err(ExchangeError::BadRequest)?;

        if let Err(refusal) = self.store.consume(&request.token, connector).await? {
            warn!(%connector, %refusal, "enrollment refused");
            return Err(ExchangeError::Refused(refusal));
        }

        // Past this point the token is spent. A signing failure now means the
        // operator issues a new one, which is the right price for never
        // letting one token enroll two keys.
        let issued = self
            .authority
            .sign(&signing_request, connector)
            .map_err(|error| ExchangeError::Unavailable(error.to_string()))?;
        self.store
            .record_certificate(connector, &issued.record)
            .await?;
        info!(%connector, serial = %issued.record.serial, "connector enrolled");

        Ok(CertificateResponse {
            certificate_pem: issued.chain_pem,
            trust_bundle_pem: issued.trust_bundle_pem,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use boring::x509::X509;
    use chord_common::TrustDomain;
    use chord_common::enrollment::EnrollmentToken;
    use rcgen::{CertificateParams, KeyPair, SanType};

    use super::*;
    use crate::dev_pki::{DevPki, DevPkiOptions};
    use crate::store::InMemoryEnrollmentStore;

    const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

    fn connector(last: char) -> ConnectorId {
        ConnectorId::parse(&format!("00000000-0000-4000-8000-00000000000{last}")).unwrap()
    }

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    /// An enrollment service over a fresh PKI and an in-memory store.
    fn enrollment() -> (Enrollment, Arc<InMemoryEnrollmentStore>) {
        let dir = std::env::temp_dir().join(format!(
            "chord-ca-enrollment-{}-{}",
            std::process::id(),
            tokens_seed()
        ));
        DevPki::create(
            &dir,
            &DevPkiOptions {
                trust_domain: development(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let authority = ConnectorAuthority::load(&dir, development(), A_DAY).unwrap();
        let store = Arc::new(InMemoryEnrollmentStore::new());
        (
            Enrollment::new(Arc::clone(&store) as _, Arc::new(authority)),
            store,
        )
    }

    fn tokens_seed() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    /// A signing request that asks, in every field it has, to be `claimed`.
    fn request_claiming(claimed: ConnectorId, token: EnrollmentToken) -> ExchangeRequest {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![SanType::URI(
            claimed.spiffe_uri(&development()).try_into().unwrap(),
        )];
        ExchangeRequest {
            token,
            csr_pem: params.serialize_request(&key).unwrap().pem().unwrap(),
        }
    }

    fn connector_named_in(response: &CertificateResponse) -> Vec<String> {
        let leaf = X509::from_pem(response.certificate_pem.as_bytes()).unwrap();
        leaf.subject_alt_names()
            .unwrap()
            .iter()
            .filter_map(|name| name.uri().map(str::to_owned))
            .collect()
    }

    /// The property enrollment rests on: the certificate names the connector
    /// the token was created for, whatever the request asks for.
    #[tokio::test]
    async fn the_certificate_names_the_tokens_connector_not_the_requested_one() {
        let (enrollment, store) = enrollment();
        let token = store.issue(connector('a'), A_DAY).unwrap();

        let response = enrollment
            .exchange(connector('a'), &request_claiming(connector('b'), token))
            .await
            .unwrap();

        assert_eq!(
            connector_named_in(&response),
            [connector('a').spiffe_uri(&development())]
        );
    }

    #[tokio::test]
    async fn the_certificate_handed_over_is_the_one_on_record() {
        let (enrollment, store) = enrollment();
        let token = store.issue(connector('a'), A_DAY).unwrap();

        let response = enrollment
            .exchange(connector('a'), &request_claiming(connector('a'), token))
            .await
            .unwrap();

        let leaf = X509::from_pem(response.certificate_pem.as_bytes()).unwrap();
        let recorded = store.certificates_of(connector('a'));
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].serial,
            chord_identity::serial_in_hex(&leaf).unwrap()
        );
        assert_eq!(
            recorded[0].fingerprint,
            leaf.digest(boring::hash::MessageDigest::sha256())
                .unwrap()
                .to_vec()
        );
        assert!(recorded[0].not_after_unix_seconds > recorded[0].not_before_unix_seconds);
        assert_eq!(
            store.certificates_of(connector('b')),
            [] as [chord_identity::CertificateRecord; 0]
        );
    }

    #[tokio::test]
    async fn a_token_enrolls_only_once() {
        let (enrollment, store) = enrollment();
        let token = store.issue(connector('a'), A_DAY).unwrap();

        enrollment
            .exchange(
                connector('a'),
                &request_claiming(connector('a'), token.clone()),
            )
            .await
            .unwrap();
        let second = enrollment
            .exchange(connector('a'), &request_claiming(connector('a'), token))
            .await;
        assert!(matches!(
            second,
            Err(ExchangeError::Refused(TokenRefusal::AlreadyUsed))
        ));
    }

    #[tokio::test]
    async fn a_token_cannot_be_spent_on_another_connector() {
        let (enrollment, store) = enrollment();
        let token = store.issue(connector('a'), A_DAY).unwrap();

        let result = enrollment
            .exchange(connector('b'), &request_claiming(connector('b'), token))
            .await;
        assert!(matches!(
            result,
            Err(ExchangeError::Refused(TokenRefusal::WrongConnector { .. }))
        ));
    }

    /// A malformed request is rejected before the token is touched, so the
    /// operator does not have to issue another one.
    #[tokio::test]
    async fn a_bad_signing_request_does_not_burn_the_token() {
        let (enrollment, store) = enrollment();
        let token = store.issue(connector('a'), A_DAY).unwrap();

        let garbage = ExchangeRequest {
            token: token.clone(),
            csr_pem:
                "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"
                    .to_owned(),
        };
        assert!(matches!(
            enrollment.exchange(connector('a'), &garbage).await,
            Err(ExchangeError::BadRequest(_))
        ));
        enrollment
            .exchange(connector('a'), &request_claiming(connector('a'), token))
            .await
            .unwrap();
    }
}
