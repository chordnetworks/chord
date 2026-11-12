//! Running more than one relay process.
//!
//! A relay serves the nodes that happened to connect to it, and a node's
//! tunnel lives in that one process's memory. Two relays therefore need two
//! things to carry a packet between their nodes: a shared record of which
//! relay serves which address in which customer's network, and a link to move
//! the bytes over.
//!
//! This module owns both. [`ClusterDirectory`] is the boundary around the
//! record: nothing above it knows the record lives in etcd, or that etcd
//! exists. [`EtcdClusterDirectory`] is the real implementation and the only
//! place in the relay that mentions the `etcd-client` crate; [`FakeDirectory`]
//! is the in-memory stand-in that lets tests run two clustered relays with no
//! external service. [`PeerLink`] is the boundary around the link.
//!
//! [`Cluster`] puts the two together, and is all the rest of the relay ever
//! holds. It answers the only two questions the overlay has: may I have this
//! address, and which relay do I hand this packet to?
//!
//! A relay with no cluster configuration never constructs any of this and
//! behaves exactly as it always has.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use chord_common::{ConnectorId, ScopedAddress, SessionId, TransportError};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// How many lost addresses can be waiting to be acted on. Losing even one is
/// rare and serious; a queue this size is already far past the point where
/// something is badly wrong.
const LOST_ADDRESS_QUEUE: usize = 64;

use crate::config::ClusterConfig;
use crate::metrics::{self, ClaimOutcome};

mod etcd;
mod peer_link;

pub use etcd::EtcdClusterDirectory;
pub use peer_link::{ForwardedPacket, PeerLink};

/// One relay process in the cluster.
///
/// A relay is identified by the address its peers send forwarded packets to,
/// rather than by a generated id, so there is one fact to configure instead of
/// two that could disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InstanceId(SocketAddr);

impl InstanceId {
    pub fn new(peer_address: SocketAddr) -> Self {
        Self(peer_address)
    }

    /// Where other relays send packets destined for this one.
    pub fn peer_address(self) -> SocketAddr {
        self.0
    }
}

impl fmt::Display for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Error)]
pub enum ClusterError {
    #[error("address {address} is already claimed by instance {owner}")]
    AddressClaimed {
        address: ScopedAddress,
        owner: InstanceId,
    },

    #[error("cluster directory unavailable: {0}")]
    Unavailable(String),
}

/// Who owns which address, across every relay in the cluster.
///
/// An address here is always a [`ScopedAddress`]: the number and the
/// customer's network it is in. The same number in two networks is two
/// records, claimed, released and looked up independently.
///
/// The two halves of this trait have deliberately different costs, and the
/// signatures say so. `claim` and `release` are strongly consistent: they talk
/// to the shared store and wait for an answer, because two relays handing the
/// same address to two machines would corrupt the overlay silently and
/// permanently. `owner` reads a local copy and does no I/O at all, because it
/// runs for every forwarded packet; the copy can be a few milliseconds stale,
/// which costs at most one dropped packet on a best-effort network.
///
/// Never use `owner` to decide whether an address is free.
#[async_trait]
pub trait ClusterDirectory: Send + Sync + fmt::Debug {
    /// Which relay this is.
    fn instance(&self) -> InstanceId;

    /// Records this relay as the owner of `address`, on behalf of `holder`.
    ///
    /// Fails if another relay owns it for a different connector, which is
    /// the cluster-wide equivalent of `IpamError::AddressInUse`. Another
    /// relay's claim for the *same* connector is taken over instead: that
    /// connector has moved here, and opens its new tunnel before closing the
    /// old one. The relay that lost the claim is told through
    /// [`LostAddresses`] and ends its session there.
    async fn claim(&self, address: ScopedAddress, holder: ClaimHolder) -> Result<(), ClusterError>;

    /// Gives up ownership. Releasing an address whose record belongs to a
    /// different holder does nothing, so a slow cleanup from a dead session,
    /// or from a relay the connector has moved away from, cannot delete the
    /// newer claim.
    async fn release(&self, address: ScopedAddress, holder: ClaimHolder);

    /// The relay that owns `address`, according to this relay's local copy of
    /// the directory. No network, no waiting, possibly a little stale.
    fn owner(&self, address: ScopedAddress) -> Option<InstanceId>;

    /// Tells the directory where to report addresses this relay has stopped
    /// owning while it was still serving them.
    ///
    /// The default does nothing, because a directory that cannot lose a claim
    /// has nothing to report. The etcd one can: if it is cut off long enough
    /// for its lease to expire, everything it holds is deleted cluster wide
    /// while its tunnels carry on working.
    ///
    /// A directory never ends a session itself. It states a fact about
    /// ownership; the overlay owns session lifecycle and decides what that
    /// fact means.
    fn report_lost_addresses_to(&self, _lost: LostAddresses) {}

    /// Gives up everything this relay holds, on a planned shutdown.
    ///
    /// Only ever an optimisation: a directory that outlives its relay is
    /// cleaned up anyway, just more slowly. Doing it deliberately means a
    /// restart does not leave this relay's addresses unclaimable in the
    /// meantime.
    async fn shutdown(&self) {}
}

/// Whom a claim is held for: one session on this relay, serving one
/// connector.
///
/// The session makes releasing safe — only the session that made a claim can
/// give it back. The connector is what lets another relay take the claim over
/// when that connector moves, and refuse it for anyone else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimHolder {
    pub connector: ConnectorId,
    pub session: SessionId,
}

/// Where a directory reports an address this relay has stopped owning.
///
/// Cloneable and never blocking: reporting a loss must not be able to hold up
/// whatever noticed it.
#[derive(Debug, Clone)]
pub struct LostAddresses {
    reports: mpsc::Sender<ScopedAddress>,
}

impl LostAddresses {
    /// A reporter and the receiving end of its reports, for tests that need
    /// to see what a directory says without assembling a whole cluster.
    #[cfg(test)]
    pub(crate) fn channel() -> (Self, mpsc::Receiver<ScopedAddress>) {
        let (reports, received) = mpsc::channel(LOST_ADDRESS_QUEUE);
        (Self { reports }, received)
    }

    /// Reports that this relay no longer owns `address`, though it may still
    /// be serving the node that had it.
    pub fn report(&self, address: ScopedAddress) {
        if self.reports.try_send(address).is_err() {
            // Either nobody is draining the reports or the queue is full.
            // Both mean the relay is in no state to act on another one, and
            // the log line is what is left to say about it.
            warn!(%address, "could not report a lost address");
        }
    }
}

/// This relay's place in a cluster: who serves which address, and how to
/// reach the relay that does.
///
/// The two halves are kept together because the overlay needs both or
/// neither — knowing that an address belongs to another relay is useless
/// without a way to send a packet there.
#[derive(Debug)]
pub struct Cluster {
    directory: Arc<dyn ClusterDirectory>,
    link: Arc<PeerLink>,
    /// Addresses the directory says this relay has stopped owning. Behind a
    /// lock because a receiver has one consumer by construction, and here
    /// that consumer is a task holding an `Arc<Cluster>` like everyone else.
    lost: tokio::sync::Mutex<mpsc::Receiver<ScopedAddress>>,
}

impl Cluster {
    pub fn new(directory: Arc<dyn ClusterDirectory>, link: Arc<PeerLink>) -> Arc<Self> {
        let (reports, lost) = mpsc::channel(LOST_ADDRESS_QUEUE);
        directory.report_lost_addresses_to(LostAddresses { reports });

        Arc::new(Self {
            directory,
            link,
            lost: tokio::sync::Mutex::new(lost),
        })
    }

    /// Which relay this is, as its peers address it.
    pub fn instance(&self) -> InstanceId {
        self.link.instance()
    }

    /// Takes this address for this relay, cluster wide. Waits for an answer:
    /// two relays handing one address to two machines would corrupt the
    /// overlay silently and permanently.
    pub async fn claim(
        &self,
        address: ScopedAddress,
        holder: ClaimHolder,
    ) -> Result<(), ClusterError> {
        let started = Instant::now();
        let claimed = self.directory.claim(address, holder).await;
        let outcome = match &claimed {
            Ok(()) => ClaimOutcome::Ok,
            Err(ClusterError::AddressClaimed { .. }) => ClaimOutcome::Conflict,
            Err(ClusterError::Unavailable(_)) => ClaimOutcome::Error,
        };
        metrics::cluster_claim(outcome, started.elapsed());
        claimed
    }

    /// Gives the address back, so another relay can admit the machine that
    /// owns it.
    pub async fn release(&self, address: ScopedAddress, holder: ClaimHolder) {
        self.directory.release(address, holder).await;
    }

    /// The relay serving `address`, when that is a relay other than this one.
    ///
    /// Reads the local copy of the directory, so it costs a lookup and no
    /// I/O — it runs for every packet this relay cannot deliver itself.
    ///
    /// Never names this relay. Our own copy can briefly say we serve an
    /// address whose session has just gone: taking that at face value would
    /// mean posting a datagram to ourselves, receiving it, looking it up and
    /// posting it again. An address this relay does not route locally is
    /// unreachable, not somewhere to send to.
    pub fn relay_serving(&self, address: ScopedAddress) -> Option<InstanceId> {
        self.directory
            .owner(address)
            .filter(|owner| *owner != self.instance())
    }

    /// Hands a packet to another relay, best effort.
    ///
    /// A datagram the socket will not take is a dropped packet and nothing
    /// more. The overlay has always been best-effort — a full session queue
    /// already drops packets the same way — so a link that hiccups must never
    /// take a session down with it.
    pub async fn send(&self, to: InstanceId, forwarded: &ForwardedPacket) {
        if let Err(error) = self.link.send(to, forwarded).await {
            debug!(%to, dst = %forwarded.destination(), %error, "dropped packet: peer link refused it");
        }
    }

    /// Waits for the next packet another relay forwarded to us.
    pub async fn next_peer_packet(&self) -> Result<ForwardedPacket, TransportError> {
        self.link.recv().await
    }

    /// Waits for the next address this relay has stopped owning.
    ///
    /// When it produces something, another relay has taken over an address
    /// this one is still serving: the node has moved there, or this relay was
    /// cut off long enough for its claim to lapse. Either way the session
    /// here has to end.
    pub async fn next_lost_address(&self) -> Option<ScopedAddress> {
        self.lost.lock().await.recv().await
    }

    /// Hands back everything this relay holds, on a planned shutdown.
    pub async fn shutdown(&self) {
        self.directory.shutdown().await;
    }
}

/// Connects this relay to the cluster its configuration describes, or reports
/// that there is no cluster to join.
///
/// This is the whole of the cluster module's surface as far as the rest of the
/// relay is concerned: `server.rs` calls it, gets back something that answers
/// "who owns this address" and "send this there", and never learns that etcd
/// or a UDP socket were involved.
///
/// Failing to reach the directory, or to bind the link, stops the relay
/// starting. That is deliberate: a relay that cannot see the directory cannot
/// safely admit anyone, because it would hand out addresses another relay may
/// already have given away, and one that cannot receive from its peers would
/// blackhole every packet sent to its nodes.
pub async fn join(config: Option<&ClusterConfig>) -> Result<Option<Arc<Cluster>>, ClusterError> {
    let Some(config) = config else {
        return Ok(None);
    };

    // The link is bound first because it decides this relay's identity, and
    // that identity is written into every claim the directory makes.
    let link = PeerLink::bind(config.peer_listen, config.peer_advertise)
        .await
        .map_err(|error: TransportError| ClusterError::Unavailable(error.to_string()))?;
    let directory = EtcdClusterDirectory::connect(config, link.instance()).await?;

    Ok(Some(Cluster::new(directory, link)))
}

/// An in-memory [`ClusterDirectory`] for tests.
///
/// Two fakes built with [`FakeDirectory::shared`] hold the same map, so a
/// claim made through one is visible through the other — which is what lets a
/// test run two clustered relays without etcd. Unlike the real directory
/// there is no separate local copy, so a fake is immediately consistent where
/// the real one is eventually consistent, and a takeover is reported to the
/// relay that lost the claim at the moment it happens.
#[derive(Debug, Clone)]
pub struct FakeDirectory {
    instance: InstanceId,
    entries: Arc<Mutex<HashMap<ScopedAddress, (InstanceId, ClaimHolder)>>>,
    /// Every relay's lost-address reporter, so a takeover can tell the relay
    /// that lost out.
    reporters: Arc<Mutex<HashMap<InstanceId, LostAddresses>>>,
}

impl FakeDirectory {
    /// A directory with a store of its own.
    pub fn new(instance: InstanceId) -> Self {
        Self {
            instance,
            entries: Arc::new(Mutex::new(HashMap::new())),
            reporters: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// A second directory sharing this one's store, standing in for another
    /// relay connected to the same etcd.
    #[must_use]
    pub fn shared(&self, instance: InstanceId) -> Self {
        Self {
            instance,
            entries: Arc::clone(&self.entries),
            reporters: Arc::clone(&self.reporters),
        }
    }

    fn report_lost(&self, relay: InstanceId, address: ScopedAddress) {
        if let Ok(reporters) = self.reporters.lock()
            && let Some(lost) = reporters.get(&relay)
        {
            lost.report(address);
        }
    }
}

#[async_trait]
impl ClusterDirectory for FakeDirectory {
    fn instance(&self) -> InstanceId {
        self.instance
    }

    async fn claim(&self, address: ScopedAddress, holder: ClaimHolder) -> Result<(), ClusterError> {
        // A poisoned lock means a test panicked while holding it; there is no
        // sensible recovery, so report it the way an unreachable store is
        // reported rather than panicking again.
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| ClusterError::Unavailable("fake directory lock poisoned".to_owned()))?;

        let previous_owner = match entries.get(&address) {
            None => None,
            Some((owner, held))
                if *owner == self.instance || held.connector == holder.connector =>
            {
                Some(*owner)
            }
            Some((owner, _)) => {
                return Err(ClusterError::AddressClaimed {
                    address,
                    owner: *owner,
                });
            }
        };
        entries.insert(address, (self.instance, holder));
        drop(entries);

        if let Some(previous) = previous_owner.filter(|owner| *owner != self.instance) {
            self.report_lost(previous, address);
        }
        Ok(())
    }

    async fn release(&self, address: ScopedAddress, holder: ClaimHolder) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let ours = entries
            .get(&address)
            .is_some_and(|(owner, held)| *owner == self.instance && *held == holder);
        if ours {
            entries.remove(&address);
        }
    }

    fn owner(&self, address: ScopedAddress) -> Option<InstanceId> {
        let entries = self.entries.lock().ok()?;
        entries.get(&address).map(|(owner, _)| *owner)
    }

    fn report_lost_addresses_to(&self, lost: LostAddresses) {
        if let Ok(mut reporters) = self.reporters.lock() {
            reporters.insert(self.instance, lost);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_common::{OverlayAddress, OverlayNetwork};

    use super::*;

    fn instance(last_octet: u8) -> InstanceId {
        InstanceId::new(SocketAddr::from(([10, 0, 0, last_octet], 7777)))
    }

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    /// Another customer, given the very range Acme has.
    fn globex() -> OverlayNetwork {
        OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.96.0.0/20").unwrap()
    }

    fn address_in(network: OverlayNetwork, last_octet: u8) -> ScopedAddress {
        network.scoped(OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet)))
    }

    /// An address in Acme, where every test but one takes place.
    fn address(last_octet: u8) -> ScopedAddress {
        address_in(acme(), last_octet)
    }

    /// Session `session` on some relay, serving connector A.
    fn connector_a(session: u64) -> ClaimHolder {
        ClaimHolder {
            connector: ConnectorId::parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap(),
            session: SessionId(session),
        }
    }

    /// The same, for connector B.
    fn connector_b(session: u64) -> ClaimHolder {
        ClaimHolder {
            connector: ConnectorId::parse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap(),
            session: SessionId(session),
        }
    }

    /// Two relays sharing one directory, which is the situation the whole
    /// milestone exists for.
    fn two_relays() -> (FakeDirectory, FakeDirectory) {
        let first = FakeDirectory::new(instance(1));
        let second = first.shared(instance(2));
        (first, second)
    }

    #[tokio::test]
    async fn a_claim_on_one_relay_is_visible_to_the_other() {
        let (first, second) = two_relays();
        first.claim(address(2), connector_a(0)).await.unwrap();

        assert_eq!(second.owner(address(2)), Some(instance(1)));
        assert_eq!(second.owner(address(3)), None);
    }

    /// Two customers hold the same number, on different relays. Neither claim
    /// is in the other's way, and each lookup finds its own network's relay.
    #[tokio::test]
    async fn the_same_number_in_two_networks_is_two_claims() {
        let (first, second) = two_relays();
        first
            .claim(address_in(acme(), 2), connector_a(0))
            .await
            .unwrap();
        second
            .claim(address_in(globex(), 2), connector_b(0))
            .await
            .unwrap();

        assert_eq!(first.owner(address_in(acme(), 2)), Some(instance(1)));
        assert_eq!(first.owner(address_in(globex(), 2)), Some(instance(2)));

        first.release(address_in(acme(), 2), connector_a(0)).await;
        assert_eq!(second.owner(address_in(acme(), 2)), None);
        assert_eq!(
            second.owner(address_in(globex(), 2)),
            Some(instance(2)),
            "releasing one customer's claim must leave the other's alone"
        );
    }

    #[tokio::test]
    async fn an_address_cannot_be_claimed_for_a_different_connector() {
        let (first, second) = two_relays();
        first.claim(address(2), connector_a(0)).await.unwrap();

        let error = second.claim(address(2), connector_b(1)).await.unwrap_err();
        assert!(
            matches!(error, ClusterError::AddressClaimed { owner, .. } if owner == instance(1)),
            "the error should name the relay that holds it, got {error}"
        );
    }

    /// A connector moving relays opens its new tunnel before closing the old
    /// one, so the new relay meets the old relay's claim and must take it.
    #[tokio::test]
    async fn a_connector_that_moves_takes_its_claim_with_it() {
        let (first, second) = two_relays();
        let (reports, mut lost) = LostAddresses::channel();
        first.report_lost_addresses_to(reports);
        first.claim(address(2), connector_a(0)).await.unwrap();

        second.claim(address(2), connector_a(1)).await.unwrap();

        assert_eq!(first.owner(address(2)), Some(instance(2)));
        assert_eq!(
            lost.try_recv().ok(),
            Some(address(2)),
            "the relay the connector left must be told, so it ends its session"
        );
    }

    /// The old relay's session ends after the move and releases what it
    /// thinks it holds. That must not delete the claim the connector now
    /// lives under.
    #[tokio::test]
    async fn the_old_relays_release_leaves_a_moved_claim_alone() {
        let (first, second) = two_relays();
        first.claim(address(2), connector_a(0)).await.unwrap();
        second.claim(address(2), connector_a(1)).await.unwrap();

        first.release(address(2), connector_a(0)).await;

        assert_eq!(second.owner(address(2)), Some(instance(2)));
    }

    #[tokio::test]
    async fn releasing_frees_the_address_for_another_relay() {
        let (first, second) = two_relays();
        first.claim(address(2), connector_a(0)).await.unwrap();
        first.release(address(2), connector_a(0)).await;

        assert_eq!(second.owner(address(2)), None);
        second.claim(address(2), connector_b(1)).await.unwrap();
        assert_eq!(first.owner(address(2)), Some(instance(2)));
    }

    /// A session that was evicted may clean up long after its address has been
    /// claimed by someone else. Its release must not take the new claim with
    /// it — the same rule `OverlayRouter::remove` applies within one process.
    #[tokio::test]
    async fn a_stale_session_cannot_release_a_newer_claim() {
        let (first, second) = two_relays();
        first.claim(address(2), connector_a(0)).await.unwrap();
        first.release(address(2), connector_a(0)).await;
        second.claim(address(2), connector_b(1)).await.unwrap();

        // The old session finally tidies up, naming an address it no longer
        // owns.
        first.release(address(2), connector_a(0)).await;

        assert_eq!(
            first.owner(address(2)),
            Some(instance(2)),
            "the newer claim must survive an old session's cleanup"
        );
    }
}
