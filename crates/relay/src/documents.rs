//! What the control plane has told this relay about the connectors it
//! serves: for each one, what the newest document it verified says — its
//! network, its address and what it may reach — and that document's
//! generation.
//!
//! Everything the relay decides about a machine comes from here. Admission
//! asks whether a connector has a document, and each connected machine's
//! session follows its own connector's entry from then on: a newer document
//! changes what the machine may reach at once, and a withdrawal ends the
//! session.
//!
//! It also says how far the relay's knowledge can be trusted. The relay keeps
//! nothing on disk, so after a restart this is empty and nobody is admitted
//! until the control plane has caught it up. Once caught up, the relay goes
//! on admitting machines on what it holds for [`STALE_AFTER`] after the
//! control plane goes away, and then nobody new until it is back.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use chord_common::{ConnectorId, ConnectorPolicy, OverlayAddress, OverlayNetwork};
use chord_proto::VerifiedDocument;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long after losing the control plane the relay still admits machines
/// on what it holds. The design's `policy_admission_max_staleness`, one hour
/// for everyone until a customer needs otherwise.
pub const STALE_AFTER: Duration = Duration::from_secs(60 * 60);

/// What one connector's document says, as this relay acts on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldDocument {
    pub generation: u64,
    pub network: OverlayNetwork,
    pub address: OverlayAddress,
    pub policy: Arc<ConnectorPolicy>,
}

#[derive(Debug, Default)]
pub struct HeldDocuments {
    /// One channel per connector, which every session admitted on its
    /// document follows. Dropping a connector's channel is how those
    /// sessions learn it was withdrawn.
    held: Mutex<HashMap<ConnectorId, watch::Sender<HeldDocument>>>,
    /// Whether the control plane has ever finished catching this relay up.
    synced: AtomicBool,
    /// When the control plane went away, if it is away.
    lost_at: Mutex<Option<Instant>>,
}

impl HeldDocuments {
    pub fn new() -> Self {
        Self::default()
    }

    /// The generation held for each connector, as the relay's hello says it.
    pub fn generations(&self) -> Vec<(ConnectorId, u64)> {
        self.lock()
            .iter()
            .map(|(connector, held)| (*connector, held.borrow().generation))
            .collect()
    }

    pub fn get(&self, connector: ConnectorId) -> Option<HeldDocument> {
        self.lock()
            .get(&connector)
            .map(|held| held.borrow().clone())
    }

    /// Starts following `connector`'s document, if one is held.
    pub fn follow(&self, connector: ConnectorId) -> Option<FollowedDocument> {
        self.lock().get(&connector).map(|held| FollowedDocument {
            receiver: held.subscribe(),
        })
    }

    /// Holds what `document` says for its connector, in place of anything
    /// held before. The caller has checked that it is newer.
    pub fn hold(&self, document: &VerifiedDocument) {
        let configuration = &document.configuration;
        self.hold_for(
            document.target,
            HeldDocument {
                generation: document.generation,
                network: configuration.overlay_network(),
                address: configuration.overlay_address(),
                policy: Arc::new(configuration.policy().clone()),
            },
        );
    }

    fn hold_for(&self, connector: ConnectorId, document: HeldDocument) {
        match self.lock().entry(connector) {
            // Every session following the connector is told.
            Entry::Occupied(held) => {
                held.get().send_replace(document);
            }
            Entry::Vacant(nothing_held) => {
                nothing_held.insert(watch::Sender::new(document));
            }
        }
    }

    /// Forgets a connector, which ends every session following it. Returns
    /// whether anything was held for it.
    pub fn forget(&self, connector: ConnectorId) -> bool {
        self.lock().remove(&connector).is_some()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Records that the control plane has sent everything it owes this
    /// relay, which also means it is no longer away.
    pub fn mark_relay_synced(&self) {
        *self.lost() = None;
        self.synced.store(true, Ordering::Relaxed);
    }

    pub fn is_relay_synced(&self) -> bool {
        self.synced.load(Ordering::Relaxed)
    }

    /// Records that the control plane went away at `now`. Only the first loss
    /// counts until the relay is caught up again, so the hour is not pushed
    /// back by every reconnection that fails.
    pub fn mark_control_lost(&self, now: Instant) {
        self.lost().get_or_insert(now);
    }

    /// Whether the control plane has been away for longer than
    /// [`STALE_AFTER`], as of `now`.
    pub fn is_stale(&self, now: Instant) -> bool {
        let lost_at = *self.lost();
        lost_at.is_some_and(|at| now.duration_since(at) > STALE_AFTER)
    }

    /// A poisoned lock only means a task panicked holding it; what it guards
    /// is still usable.
    fn lock(&self) -> MutexGuard<'_, HashMap<ConnectorId, watch::Sender<HeldDocument>>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lost(&self) -> MutexGuard<'_, Option<Instant>> {
        self.lost_at.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One connector's document, as a session admitted on it follows it.
#[derive(Debug)]
pub struct FollowedDocument {
    receiver: watch::Receiver<HeldDocument>,
}

/// What became of a followed document since it was last looked at.
#[derive(Debug)]
pub enum DocumentChange {
    /// A newer document, to act on from now on.
    Newer(HeldDocument),
    /// The control plane withdrew the connector: nothing is held for it now.
    Withdrawn,
}

impl FollowedDocument {
    /// The document as it stands now. Anything older is not reported as a
    /// change afterwards.
    pub fn current(&mut self) -> HeldDocument {
        self.receiver.borrow_and_update().clone()
    }

    /// The change since the document was last looked at, if there is one.
    /// Does not wait.
    pub fn changed(&mut self) -> Option<DocumentChange> {
        match self.receiver.has_changed() {
            Ok(true) => Some(DocumentChange::Newer(self.current())),
            Ok(false) => None,
            Err(_) => Some(DocumentChange::Withdrawn),
        }
    }

    /// Waits for the next change. Safe to use in a `select!`: a change is
    /// only marked as seen once it has been returned.
    pub async fn next_change(&mut self) -> DocumentChange {
        match self.receiver.changed().await {
            Ok(()) => DocumentChange::Newer(self.current()),
            Err(_) => DocumentChange::Withdrawn,
        }
    }
}

#[cfg(test)]
impl HeldDocuments {
    /// A relay the control plane has caught up and sent `connectors`, each
    /// at generation 1. Where tests that are not about the control session
    /// start.
    pub(crate) fn synced_with(
        connectors: impl IntoIterator<
            Item = (ConnectorId, OverlayNetwork, OverlayAddress, ConnectorPolicy),
        >,
    ) -> Arc<Self> {
        let documents = Self::new();
        for (connector, network, address, policy) in connectors {
            documents.hold_next(connector, network, address, policy);
        }
        documents.mark_relay_synced();
        Arc::new(documents)
    }

    /// Holds what the control plane's next document for `connector` would
    /// say, one generation on from any held.
    pub(crate) fn hold_next(
        &self,
        connector: ConnectorId,
        network: OverlayNetwork,
        address: OverlayAddress,
        policy: ConnectorPolicy,
    ) {
        let generation = self.get(connector).map_or(1, |held| held.generation + 1);
        self.hold_for(
            connector,
            HeldDocument {
                generation,
                network,
                address,
                policy: Arc::new(policy),
            },
        );
    }
}

#[cfg(test)]
impl FollowedDocument {
    /// The document of a session made without being admitted, which nothing
    /// will ever change. It reads as withdrawn if anything does ask.
    pub(crate) fn unfollowed(node: &crate::auth::AuthenticatedNode) -> Self {
        let document = HeldDocument {
            generation: 1,
            network: node.network,
            address: node.address,
            policy: Arc::clone(&node.policy),
        };
        Self {
            receiver: watch::Sender::new(document).subscribe(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";

    fn connector() -> ConnectorId {
        ConnectorId::parse(A).unwrap()
    }

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    fn document(generation: u64) -> HeldDocument {
        HeldDocument {
            generation,
            network: acme(),
            address: OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
            policy: Arc::new(ConnectorPolicy::none()),
        }
    }

    #[test]
    fn a_session_hears_of_each_newer_document_and_then_of_the_withdrawal() {
        let documents = HeldDocuments::new();
        documents.hold_for(connector(), document(1));
        let mut followed = documents.follow(connector()).unwrap();
        assert_eq!(followed.current().generation, 1);
        assert!(followed.changed().is_none());

        documents.hold_for(connector(), document(2));
        assert!(
            matches!(followed.changed(), Some(DocumentChange::Newer(newer)) if newer.generation == 2)
        );
        assert!(followed.changed().is_none(), "a change is told once");

        documents.forget(connector());
        assert!(matches!(
            followed.changed(),
            Some(DocumentChange::Withdrawn)
        ));
    }

    #[test]
    fn nothing_held_is_nothing_to_follow() {
        assert!(HeldDocuments::new().follow(connector()).is_none());
    }

    #[test]
    fn the_relay_is_stale_an_hour_after_the_first_loss_until_it_is_caught_up() {
        let documents = HeldDocuments::new();
        let lost = Instant::now();
        assert!(!documents.is_stale(lost), "never lost is never stale");

        documents.mark_control_lost(lost);
        documents.mark_control_lost(lost + STALE_AFTER);
        assert!(!documents.is_stale(lost + STALE_AFTER));
        assert!(
            documents.is_stale(lost + STALE_AFTER + Duration::from_secs(1)),
            "a failed reconnection does not push the hour back"
        );

        documents.mark_relay_synced();
        assert!(!documents.is_stale(lost + STALE_AFTER * 2));
    }
}
