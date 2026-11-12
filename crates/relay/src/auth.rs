//! Deciding what an authenticated connector may have.
//!
//! By the time anything here runs, the connector has already proved who it
//! is: the TLS handshake verified its certificate and `identity.rs` turned
//! that into a [`ConnectorId`]. What is left is the relay's own question —
//! does it know this connector, which address in which customer's network
//! does it get, and what may it reach from there?
//!
//! The answer is the connector's document, as the control plane sent it and
//! [`HeldDocuments`] holds it. Before that, the relay asks whether what it
//! holds can be trusted at all, and each "no" is a refusal of its own, because
//! each is something different to fix:
//!
//! ```text
//! not synced          the control plane has not caught this relay up since it started
//! stale               the control plane has been away for over an hour
//! unknown connector   no document for this connector: not placed here, or not yet compiled
//! ```

use std::sync::Arc;

use chord_common::{ConnectorId, ConnectorPolicy, OverlayAddress, OverlayNetwork, ScopedAddress};
use thiserror::Error;
use tokio::time::Instant;

use crate::documents::{FollowedDocument, HeldDocuments};

/// A connector that has proven who it is. Carries what the relay has promised
/// to that identity: an address, in its customer's network, and the policy
/// that says what it may reach from there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedNode {
    pub id: ConnectorId,
    pub network: OverlayNetwork,
    pub address: OverlayAddress,
    /// The policy it was admitted with. Its session follows newer ones.
    /// Shared, because every handle to the node's session carries the node.
    pub policy: Arc<ConnectorPolicy>,
}

impl AuthenticatedNode {
    /// The node's address, said together with the network it is in.
    pub fn scoped_address(&self) -> ScopedAddress {
        self.network.scoped(self.address)
    }
}

/// A connector the relay will admit: what it is promised, and the document
/// the promise comes from, which its session goes on following.
#[derive(Debug)]
pub struct Admission {
    pub node: AuthenticatedNode,
    pub document: FollowedDocument,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    /// The certificate was genuine, but this relay holds no document for the
    /// connector it names. Distinct from an untrusted certificate, which never
    /// gets this far: the fix is where the connector is placed, or whether it
    /// is enabled, not a new certificate.
    #[error("connector {0} is not known to this relay")]
    UnknownConnector(ConnectorId),

    /// The relay has not heard everything from the control plane since it
    /// started, so a missing document may only be one not sent yet.
    #[error("this relay has not yet been told about its connectors, so cannot admit {0}")]
    NotSynced(ConnectorId),

    /// The control plane has been away too long for what the relay holds to
    /// be trusted for anyone new.
    #[error("this relay has been without the control plane too long to admit {0}")]
    Stale(ConnectorId),
}

pub trait Authenticator: Send + Sync {
    fn authenticate(
        &self,
        connector: &ConnectorId,
    ) -> impl std::future::Future<Output = Result<Admission, AuthError>> + Send;
}

/// Admits connectors on the documents the control plane has sent.
#[derive(Debug)]
pub struct ConnectorAuthenticator {
    documents: Arc<HeldDocuments>,
}

impl ConnectorAuthenticator {
    pub fn new(documents: Arc<HeldDocuments>) -> Self {
        Self { documents }
    }
}

impl Authenticator for ConnectorAuthenticator {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait is async; this authenticator reads only what the relay holds in memory"
    )]
    async fn authenticate(&self, connector: &ConnectorId) -> Result<Admission, AuthError> {
        if !self.documents.is_relay_synced() {
            return Err(AuthError::NotSynced(*connector));
        }
        if self.documents.is_stale(Instant::now()) {
            return Err(AuthError::Stale(*connector));
        }

        let mut document = self
            .documents
            .follow(*connector)
            .ok_or(AuthError::UnknownConnector(*connector))?;
        // Read from what the session will follow, so a document arriving
        // between the two is not missed.
        let held = document.current();
        Ok(Admission {
            node: AuthenticatedNode {
                id: *connector,
                network: held.network,
                address: held.address,
                policy: held.policy,
            },
            document,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use chord_common::{Grant, GrantProtocol};

    use super::*;
    use crate::documents::STALE_AFTER;

    fn connector(id: &str) -> ConnectorId {
        ConnectorId::parse(id).unwrap()
    }

    fn a() -> ConnectorId {
        connector("11111111-1111-4111-8111-111111111111")
    }

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    fn address(last_octet: u8) -> OverlayAddress {
        OverlayAddress(Ipv4Addr::new(100, 96, 0, last_octet))
    }

    /// A may reach anything on the machine at `.3`.
    fn policy() -> ConnectorPolicy {
        ConnectorPolicy::new(
            vec![Grant::new(address(3), GrantProtocol::Any, vec![]).unwrap()],
            vec![],
        )
    }

    #[tokio::test]
    async fn a_connector_with_a_document_gets_what_it_says() {
        let documents = HeldDocuments::synced_with([(a(), acme(), address(2), policy())]);

        let admission = ConnectorAuthenticator::new(documents)
            .authenticate(&a())
            .await
            .unwrap();

        assert_eq!(admission.node.id, a());
        assert_eq!(admission.node.network, acme());
        assert_eq!(admission.node.address, address(2));
        assert_eq!(*admission.node.policy, policy());
    }

    /// On a paused clock, so the hour passes at once.
    #[tokio::test(start_paused = true)]
    async fn each_reason_to_refuse_is_told_apart() {
        let unknown = connector("33333333-3333-4333-8333-333333333333");
        let synced = HeldDocuments::synced_with([(a(), acme(), address(2), policy())]);
        assert_eq!(
            ConnectorAuthenticator::new(Arc::clone(&synced))
                .authenticate(&unknown)
                .await
                .unwrap_err(),
            AuthError::UnknownConnector(unknown)
        );

        let never_synced = Arc::new(HeldDocuments::new());
        assert_eq!(
            ConnectorAuthenticator::new(never_synced)
                .authenticate(&a())
                .await
                .unwrap_err(),
            AuthError::NotSynced(a()),
            "before the first sync, every connector is refused as not synced"
        );

        let authenticator = ConnectorAuthenticator::new(Arc::clone(&synced));
        synced.mark_control_lost(Instant::now());
        tokio::time::advance(STALE_AFTER.saturating_sub(Duration::from_secs(1))).await;
        assert!(
            authenticator.authenticate(&a()).await.is_ok(),
            "within the hour, what is held still admits"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(
            authenticator.authenticate(&a()).await.unwrap_err(),
            AuthError::Stale(a()),
            "after it, even a connector with a document is refused"
        );

        synced.mark_relay_synced();
        assert!(
            authenticator.authenticate(&a()).await.is_ok(),
            "until the control plane has caught the relay up again"
        );
    }
}
