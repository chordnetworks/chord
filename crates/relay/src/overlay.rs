//! The relay's view of the overlay as a whole: every customer's network it
//! serves, and the nodes connected in each.
//!
//! `Overlay` bundles the components that must agree with each other when a
//! node joins or leaves: the authenticator, the session registry, the
//! router, and the record of which addresses are live. Admission and eviction
//! go through it so those updates always happen together, and so no other
//! code needs to take the locks in the right order.
//!
//! It is also where customers are kept apart. A session belongs to one
//! customer's network, and every lookup made for it — in the router, in the
//! cluster, for a packet another relay forwarded — names that network as well
//! as the address. No lookup takes a number alone, so there is no question a
//! caller could ask that returns another customer's machine.
//!
//! When the relay runs alongside others, those components are joined by a
//! [`Cluster`], and the same rule applies one level out: an address is taken
//! cluster wide before the session that owns it is routable, and given back
//! after it is not.
//!
//! A packet for an address behind a connector, outside the network, goes to
//! that connector: the sender's policy says which one, and it is found by its
//! overlay address like any other, so ranges need nothing in the cluster's
//! directory. The relay serving it delivers the packet once the connector has
//! said it can deliver there.

use std::net::Ipv4Addr;
use std::sync::Arc;

use chord_common::{
    ConnectorId, ConnectorPolicy, IpPacket, OverlayAddress, OverlayNetwork, Route, ScopedAddress,
    protocol,
};
use ipnet::Ipv4Net;
use thiserror::Error;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::auth::{Admission, AuthError, AuthenticatedNode, Authenticator, ConnectorAuthenticator};
use crate::cluster::{ClaimHolder, Cluster, ClusterError, ForwardedPacket, InstanceId};
use crate::ipam::{IpamError, LiveAddresses};
use crate::metrics::{self, AdmissionOutcome, DropReason, EvictionReason, PeerDelivery};
use crate::routing::{OverlayRouter, RouteError};
use crate::sessions::{SessionHandle, SessionOutbox, SessionRegistry};

#[derive(Debug, Error)]
pub enum AdmitError {
    #[error(transparent)]
    Auth(#[from] AuthError),
    #[error("address unavailable: {0}")]
    Address(#[from] IpamError),
    #[error("route unavailable: {0}")]
    Route(#[from] RouteError),
    #[error("cluster rejected the address: {0}")]
    Cluster(#[from] ClusterError),
}

impl AdmitError {
    /// The HTTP status the relay answers a rejected CONNECT-IP request with.
    pub fn http_status(&self) -> u16 {
        match self {
            // The connector proved who it is; this relay just has no document
            // for it. 403 rather than 401: presenting the same certificate
            // again will not help, and the agent should say so.
            Self::Auth(AuthError::UnknownConnector(_)) => protocol::UNKNOWN_CONNECTOR_STATUS,
            // "somebody else has this address" means the same thing to the
            // agent whether that somebody is this relay, a session on it, or
            // another relay three hosts away, and its retry already copes.
            Self::Address(_)
            | Self::Route(_)
            | Self::Cluster(ClusterError::AddressClaimed { .. }) => 409,
            // A relay that cannot reach the directory must not admit anyone,
            // because it would hand out addresses another relay may already
            // have given away. Nor may one the control plane has not caught
            // up, or has been away from for over an hour, because it cannot
            // trust what it holds. None of that is the node's fault or a
            // conflict: it is this relay being temporarily unfit to answer,
            // and the agent's existing retry is exactly the right response.
            Self::Cluster(ClusterError::Unavailable(_))
            | Self::Auth(AuthError::NotSynced(_) | AuthError::Stale(_)) => 503,
        }
    }

    /// How this refusal is counted on the metrics page.
    pub fn admission_outcome(&self) -> AdmissionOutcome {
        match self {
            Self::Auth(AuthError::UnknownConnector(_)) => AdmissionOutcome::UnknownConnector,
            Self::Auth(AuthError::NotSynced(_)) => AdmissionOutcome::NotSynced,
            Self::Auth(AuthError::Stale(_)) => AdmissionOutcome::Stale,
            Self::Address(IpamError::AddressInUse(_))
            | Self::Route(RouteError::AddressInUse { .. })
            | Self::Cluster(ClusterError::AddressClaimed { .. }) => AdmissionOutcome::AddressInUse,
            Self::Address(IpamError::NotAssignable { .. }) => AdmissionOutcome::AddressInvalid,
            Self::Cluster(ClusterError::Unavailable(_)) => AdmissionOutcome::DirectoryUnavailable,
        }
    }
}

/// Where a packet entering the relay should go. Every answer is about the
/// sender's own network, unless a grant takes the packet into another.
#[derive(Debug)]
pub enum Destination {
    /// Addressed to the relay's own address in the sender's network.
    Gateway,
    /// Addressed to a node in the sender's network, connected to this relay.
    Session(SessionHandle),
    /// Addressed to a node in the sender's network, connected to another
    /// relay in the cluster.
    Remote(InstanceId),
    /// Nobody in the sender's network owns this address right now.
    Unreachable,
    /// Addressed to, or behind, a connector in another network that another
    /// relay serves. A packet crossing between networks never goes over the
    /// link between relays, which is not encrypted, so it goes no further.
    OnAnotherRelay,
}

#[derive(Debug)]
pub struct Overlay {
    authenticator: ConnectorAuthenticator,
    sessions: Mutex<SessionRegistry>,
    router: Mutex<OverlayRouter>,
    live_addresses: Mutex<LiveAddresses>,
    /// The other relays, or `None` when this one runs on its own. `None` runs
    /// exactly the code the relay ran before clustering existed.
    cluster: Option<Arc<Cluster>>,
}

impl Overlay {
    /// An overlay served by this relay alone.
    pub fn new(authenticator: ConnectorAuthenticator) -> Arc<Self> {
        Self::build(authenticator, None)
    }

    /// An overlay this relay serves alongside the others in `cluster`.
    pub fn clustered(authenticator: ConnectorAuthenticator, cluster: Arc<Cluster>) -> Arc<Self> {
        Self::build(authenticator, Some(cluster))
    }

    fn build(authenticator: ConnectorAuthenticator, cluster: Option<Arc<Cluster>>) -> Arc<Self> {
        Arc::new(Self {
            authenticator,
            sessions: Mutex::new(SessionRegistry::new()),
            router: Mutex::new(OverlayRouter::new()),
            live_addresses: Mutex::new(LiveAddresses::new()),
            cluster,
        })
    }

    /// Authenticates a node and, if its address is free, gives it a session
    /// and a route. On success the node is reachable by other nodes as soon
    /// as this returns; the caller must eventually call [`Overlay::evict`].
    pub async fn admit(
        &self,
        connector: &ConnectorId,
    ) -> Result<(SessionHandle, SessionOutbox), AdmitError> {
        let admitted = self.try_admit(connector).await;
        metrics::admission(match &admitted {
            Ok(_) => AdmissionOutcome::Admitted,
            Err(error) => error.admission_outcome(),
        });
        admitted
    }

    async fn try_admit(
        &self,
        connector: &ConnectorId,
    ) -> Result<(SessionHandle, SessionOutbox), AdmitError> {
        let Admission { node, document } = self.authenticator.authenticate(connector).await?;
        self.replace_left_behind(&node).await;

        // The local claim first because it is free and catches the common
        // case — the same node reconnecting to the same relay — without a
        // round trip, and because it is where the assignment is verified:
        // an address the node's network cannot give it goes no further. The
        // cluster claim below is the authoritative one.
        self.live_addresses
            .lock()
            .await
            .claim(node.network, node.address)?;
        let address = node.scoped_address();

        // Registering mints the session id the cluster claim is keyed by. A
        // registered session is not yet in the router, so nothing can find it
        // and no packet can be handed to it; it becomes reachable only on the
        // last line of `take_address`.
        let (handle, outbound) = self.sessions.lock().await.register(node, document);

        if let Err(error) = self.take_address(&handle).await {
            self.sessions.lock().await.remove(handle.id());
            self.live_addresses.lock().await.release(address);
            return Err(error);
        }

        info!(node = %handle.node().id, network = %handle.network().id(), address = %handle.address(), session = %handle.id(), "node admitted");
        Ok((handle, outbound))
    }

    /// Ends the session this same connector left here, if it left one. A
    /// connector whose process was killed, or whose machine slept, never
    /// closed its tunnel, so that session would hold the address until it
    /// timed out and the connector would be refused meanwhile. Only the
    /// holder of this connector's certificate gets this far, and a session
    /// of any other connector is left alone: its address stays refused.
    async fn replace_left_behind(&self, node: &AuthenticatedNode) {
        let left_behind = self
            .router
            .lock()
            .await
            .lookup(node.scoped_address())
            .filter(|held| held.node().id == node.id)
            .cloned();
        if let Some(left_behind) = left_behind {
            left_behind.disconnect(EvictionReason::Replaced);
            self.evict(&left_behind, EvictionReason::Replaced).await;
        }
    }

    /// Takes the session's address across the cluster and then locally, or
    /// leaves nothing behind. The caller undoes the two steps that came
    /// before this one.
    async fn take_address(&self, handle: &SessionHandle) -> Result<(), AdmitError> {
        if let Some(cluster) = &self.cluster {
            cluster
                .claim(handle.scoped_address(), claim_holder(handle))
                .await?;
        }

        if let Err(error) = self.router.lock().await.insert(handle.clone()) {
            if let Some(cluster) = &self.cluster {
                cluster
                    .release(handle.scoped_address(), claim_holder(handle))
                    .await;
            }
            return Err(error.into());
        }
        Ok(())
    }

    /// Removes a session's route and releases its address. Safe to call for
    /// a session that was already evicted; only the first call is counted,
    /// with the reason it gives.
    pub async fn evict(&self, handle: &SessionHandle, reason: EvictionReason) {
        self.router.lock().await.remove(handle);
        let removed = self.sessions.lock().await.remove(handle.id());
        if removed.is_some() {
            self.live_addresses
                .lock()
                .await
                .release(handle.scoped_address());
            if let Some(cluster) = &self.cluster {
                // Named by session as well as address, so a cleanup arriving
                // after the node has reconnected elsewhere cannot take the
                // newer relay's claim with it.
                cluster
                    .release(handle.scoped_address(), claim_holder(handle))
                    .await;
            }
            metrics::eviction(reason);
            info!(node = %handle.node().id, network = %handle.network().id(), address = %handle.address(), session = %handle.id(), ?reason, "node evicted");
        }
    }

    /// Where a packet sent by `from`, one of this relay's nodes, should go.
    ///
    /// The packet says only a number. Which machine that is depends on whose
    /// network the sender is in, and that comes from the sender's session,
    /// never from the packet: the destination is looked up in that one
    /// network, here and across the cluster. A number that is somebody's
    /// address in another customer's network is nobody's in this one.
    ///
    /// The gateway of the sender's network is answered first and never
    /// crosses the cluster: a ping to it is answered by whichever relay
    /// receives it. Then this relay's own nodes, which costs a lookup in
    /// memory. Only if neither matches do we ask the cluster, and the answer
    /// there is another relay or nobody.
    pub async fn resolve(&self, from: &SessionHandle, destination: Ipv4Addr) -> Destination {
        let network = from.network();
        if destination == network.gateway().as_ipv4() {
            return Destination::Gateway;
        }
        let destination = network.scoped(OverlayAddress::new(destination));
        if let Some(local) = self.resolve_locally(destination).await {
            return Destination::Session(local);
        }
        match &self.cluster {
            Some(cluster) => cluster
                .relay_serving(destination)
                .map_or(Destination::Unreachable, Destination::Remote),
            None => Destination::Unreachable,
        }
    }

    /// Delivers a packet another relay forwarded to us, within the network
    /// that relay said it is in.
    ///
    /// This resolves *locally only*, and that is what stops a packet bouncing
    /// between two relays whose copies of the directory briefly disagree.
    /// The guarantee is structural — a packet off the peer link cannot be put
    /// back on it, because this is a different function from `resolve` rather
    /// than the same one with a hop counter.
    pub async fn deliver_from_peer(&self, forwarded: ForwardedPacket) {
        let destination = forwarded.destination();
        let local = match self.resolve_locally(destination).await {
            Some(session) => Some(session),
            None => self.fronting(destination).await,
        };
        let Some(session) = local else {
            // Normal and expected: the sending relay's copy of the directory
            // is a moment out of date. A steady stream of these means a copy
            // has stopped updating, which is not normal at all.
            debug!(%destination, "dropped packet from a peer: no session for it here");
            metrics::peer_delivered(PeerDelivery::NoSession);
            return;
        };
        if session.try_send(forwarded.packet) {
            metrics::peer_delivered(PeerDelivery::Delivered);
        } else {
            debug!(%destination, session = %session.id(), "dropped packet from a peer: target queue full");
            metrics::packet_dropped(DropReason::QueueFull);
        }
    }

    /// Ends the session serving `address`, if this relay has one.
    ///
    /// Called when another relay has legitimately taken over the address —
    /// the node has moved there, or this relay was cut off long enough to
    /// lose its claim. The one case where a working session is stopped on
    /// purpose. The
    /// session is not torn down from underneath itself: it is asked to stop,
    /// and ends through the same path it takes when its tunnel closes, so
    /// eviction, address release and tunnel shutdown all happen exactly once
    /// and in the usual order. The node's agent then reconnects and is told
    /// where it now lives.
    pub async fn evict_address(&self, address: ScopedAddress) {
        let Some(session) = self.resolve_locally(address).await else {
            return;
        };
        warn!(
            %address,
            session = %session.id(),
            node = %session.node().id,
            "another relay owns this address now; ending the session here"
        );
        session.disconnect(EvictionReason::AddressLost);
    }

    /// Hands a packet sent by `from` to the relay serving its destination,
    /// and tells that relay which network the packet is in.
    pub async fn forward_to_relay(
        &self,
        relay: InstanceId,
        from: &SessionHandle,
        packet: IpPacket,
    ) {
        let Some(cluster) = &self.cluster else {
            return;
        };
        let forwarded = ForwardedPacket {
            network: from.network().id(),
            packet,
        };
        cluster.send(relay, &forwarded).await;
    }

    /// Where a packet sent by `from` for `destination`, an address behind the
    /// connector at `through`, should go.
    ///
    /// Here, it goes to `through`'s session if that session has said it can
    /// deliver there. Elsewhere, to whichever relay serves `through`, which
    /// delivers it the same way. A fronting connector on this relay that has
    /// not said so is a dead end, not a reason to look further.
    pub async fn resolve_behind(
        &self,
        from: &SessionHandle,
        through: OverlayAddress,
        destination: Ipv4Addr,
    ) -> Destination {
        let network = from.network();
        let through = network.scoped(through);
        {
            let router = self.router.lock().await;
            if let Some(fronting) = router.lookup_behind(network.id(), destination)
                && fronting.scoped_address() == through
            {
                return Destination::Session(fronting.clone());
            }
            if router.lookup(through).is_some() {
                return Destination::Unreachable;
            }
        }
        match &self.cluster {
            Some(cluster) => cluster
                .relay_serving(through)
                .map_or(Destination::Unreachable, Destination::Remote),
            None => Destination::Unreachable,
        }
    }

    /// Where a packet crossing into `network`, another than the sender's,
    /// should go: to the connector at `to`, or to `behind`, an address
    /// behind it.
    ///
    /// Only this relay's own sessions are looked at. A crossing is never put
    /// on the link between relays, which is not encrypted; one whose other
    /// end another relay serves is told apart from one nobody serves, so the
    /// drop can say which.
    pub async fn resolve_elsewhere(
        &self,
        network: OverlayNetwork,
        to: OverlayAddress,
        behind: Option<Ipv4Addr>,
    ) -> Destination {
        let to = network.scoped(to);
        {
            let router = self.router.lock().await;
            let here = match behind {
                Some(destination) => router
                    .lookup_behind(network.id(), destination)
                    .filter(|fronting| fronting.scoped_address() == to),
                None => router.lookup(to),
            };
            if let Some(session) = here {
                return Destination::Session(session.clone());
            }
            if router.lookup(to).is_some() {
                return Destination::Unreachable;
            }
        }
        match &self.cluster {
            Some(cluster) if cluster.relay_serving(to).is_some() => Destination::OnAnotherRelay,
            _ => Destination::Unreachable,
        }
    }

    /// Routes exactly `ranges` behind the session's connector to the session,
    /// replacing what it was routed before. They are the ranges it fronts and
    /// has said it can deliver to.
    pub async fn route_behind(&self, session: &SessionHandle, ranges: &[Ipv4Net]) {
        self.router.lock().await.route_behind(session, ranges);
    }

    /// The session this relay serves for `destination`, if it serves one.
    async fn resolve_locally(&self, destination: ScopedAddress) -> Option<SessionHandle> {
        self.router.lock().await.lookup(destination).cloned()
    }

    /// The session here that delivers to `destination`, an address behind a
    /// connector, if one does.
    async fn fronting(&self, destination: ScopedAddress) -> Option<SessionHandle> {
        self.router
            .lock()
            .await
            .lookup_behind(destination.network, destination.address.as_ipv4())
            .cloned()
    }

    pub async fn session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }
}

/// The address ranges this relay will carry for a session: every address in
/// its own customer's network, and nothing of anyone else's. Nodes install
/// their routes from this rather than from a prefix compiled into the agent.
///
/// The whole network, whatever the node may reach in it. A node with no
/// route for an address in its network would send a packet for it out by its
/// default route, unencrypted, where nothing of Chord's could refuse it, count
/// it or tell the sender. With the whole network routed here, every such
/// packet meets the policy check and is refused like any other.
///
/// Beside it, each range behind another connector that the node's `policy`
/// lets it reach, and only those: a range is somebody's ordinary network, and
/// routing more of them into the tunnel than a binding names would take the
/// node's own traffic for them away from where it belongs.
///
/// And the address of each connector in another network that may reach a
/// range behind this one, alone: the answers from that range go back to it
/// through this tunnel.
pub fn carried_routes(network: OverlayNetwork, policy: &ConnectorPolicy) -> Vec<Route> {
    std::iter::once(Route::covering(network))
        .chain(
            policy
                .ranges_reached()
                .into_iter()
                .map(Route::covering_range),
        )
        .chain(
            policy
                .callers_elsewhere()
                .into_iter()
                .map(|caller| Route::new(caller, caller, None)),
        )
        .collect()
}

/// Whom this session's cluster claim is held for.
fn claim_holder(handle: &SessionHandle) -> ClaimHolder {
    ClaimHolder {
        connector: handle.node().id,
        session: handle.id(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::Duration;

    use chord_common::{ConnectorPolicy, Grant, GrantProtocol, OverlayNetwork, icmp};
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
    use tokio::time::timeout;

    use super::*;
    use crate::cluster::{FakeDirectory, PeerLink};
    use crate::documents::{DocumentChange, HeldDocuments};
    use crate::sessions::{Outgoing, SESSION_QUEUE_CAPACITY};

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);
    const NODE_A: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const NODE_B: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
    /// A machine on some other relay, whose packets arrive over the peer link.
    const PEER_NODE: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 9);

    /// Connector A owns 100.96.0.2 and B owns 100.96.0.3.
    fn connector_a() -> ConnectorId {
        ConnectorId::parse("11111111-1111-4111-8111-111111111111").unwrap()
    }

    fn connector_b() -> ConnectorId {
        ConnectorId::parse("22222222-2222-4222-8222-222222222222").unwrap()
    }

    /// The customer both connectors belong to.
    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    /// A relay caught up and sent Acme's two connectors, neither with any
    /// bindings.
    fn acme_documents() -> Arc<HeldDocuments> {
        HeldDocuments::synced_with([
            (
                connector_a(),
                acme(),
                OverlayAddress::new(NODE_A),
                ConnectorPolicy::none(),
            ),
            (
                connector_b(),
                acme(),
                OverlayAddress::new(NODE_B),
                ConnectorPolicy::none(),
            ),
        ])
    }

    fn authenticator() -> ConnectorAuthenticator {
        ConnectorAuthenticator::new(acme_documents())
    }

    /// Another customer, given the very range Acme has. The Management API
    /// never allocates one range twice; the relay keeps customers apart
    /// without relying on that.
    fn globex() -> OverlayNetwork {
        OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.96.0.0/20").unwrap()
    }

    /// Globex's one connector, at the number connector A has in Acme.
    fn globex_connector() -> ConnectorId {
        ConnectorId::parse("44444444-4444-4444-8444-444444444444").unwrap()
    }

    /// Acme's two connectors, and Globex's one sharing A's number.
    fn two_customers() -> ConnectorAuthenticator {
        ConnectorAuthenticator::new(HeldDocuments::synced_with([
            (
                connector_a(),
                acme(),
                OverlayAddress::new(NODE_A),
                ConnectorPolicy::none(),
            ),
            (
                connector_b(),
                acme(),
                OverlayAddress::new(NODE_B),
                ConnectorPolicy::none(),
            ),
            (
                globex_connector(),
                globex(),
                OverlayAddress::new(NODE_A),
                ConnectorPolicy::none(),
            ),
        ]))
    }

    fn overlay() -> Arc<Overlay> {
        Overlay::new(authenticator())
    }

    /// A packet for `destination`, as a relay hands it on for a node in
    /// `network`.
    fn forwarded(network: OverlayNetwork, destination: Ipv4Addr, sequence: u16) -> ForwardedPacket {
        ForwardedPacket {
            network: network.id(),
            packet: icmp::echo_request(PEER_NODE, destination, 7, sequence, b"from a peer"),
        }
    }

    /// One relay in a cluster, as `server.rs` assembles it: an overlay and
    /// the cluster it belongs to. Tests hold both because they stand in for
    /// the server, which owns the task that drains the peer link.
    struct ClusteredRelay {
        overlay: Arc<Overlay>,
        cluster: Arc<Cluster>,
    }

    impl ClusteredRelay {
        fn new(
            authenticator: ConnectorAuthenticator,
            directory: FakeDirectory,
            link: Arc<PeerLink>,
        ) -> Self {
            let cluster = Cluster::new(Arc::new(directory), link);
            Self {
                overlay: Overlay::clustered(authenticator, Arc::clone(&cluster)),
                cluster,
            }
        }

        /// The other step `server.rs` performs for real: take the next
        /// address this relay has stopped owning and end the session for it.
        async fn act_on_lost_addresses(&self) {
            let address = timeout(TEST_TIMEOUT, self.cluster.next_lost_address())
                .await
                .expect("a loss should have been reported within the timeout")
                .expect("the report channel should stay open");
            self.overlay.evict_address(address).await;
        }

        /// The one step `server.rs` performs for real: take the next packet a
        /// peer forwarded and hand it to the overlay.
        async fn receive_from_peer(&self) {
            let forwarded = timeout(TEST_TIMEOUT, self.cluster.next_peer_packet())
                .await
                .expect("a packet should have crossed within the timeout")
                .expect("the peer link should not fail");
            self.overlay.deliver_from_peer(forwarded).await;
        }
    }

    /// Two relays sharing one directory, each reachable by the other, as a
    /// load balancer spreading two machines across two relays would produce.
    async fn two_relays() -> (ClusteredRelay, ClusteredRelay) {
        two_relays_serving(authenticator).await
    }

    /// The same, with both relays given the connector table `table` builds.
    async fn two_relays_serving(
        table: fn() -> ConnectorAuthenticator,
    ) -> (ClusteredRelay, ClusteredRelay) {
        let first_link = PeerLink::loopback().await;
        let second_link = PeerLink::loopback().await;

        let first = FakeDirectory::new(first_link.instance());
        let second = first.shared(second_link.instance());

        (
            ClusteredRelay::new(table(), first, first_link),
            ClusteredRelay::new(table(), second, second_link),
        )
    }

    #[tokio::test]
    async fn admitted_node_is_routable_until_evicted() {
        let overlay = overlay();
        let (handle, _outbound) = overlay.admit(&connector_a()).await.unwrap();

        assert!(matches!(
            overlay.resolve(&handle, NODE_A).await,
            Destination::Session(_)
        ));
        assert!(matches!(
            overlay.resolve(&handle, acme().gateway().as_ipv4()).await,
            Destination::Gateway
        ));
        assert!(matches!(
            overlay.resolve(&handle, NODE_B).await,
            Destination::Unreachable
        ));

        overlay.evict(&handle, EvictionReason::Closed).await;
        assert!(matches!(
            overlay.resolve(&handle, NODE_A).await,
            Destination::Unreachable
        ));
        assert_eq!(overlay.session_count().await, 0);
    }

    /// A session for connector A, admitted with `policy` by a relay of its
    /// own.
    async fn admitted_with(policy: ConnectorPolicy) -> SessionHandle {
        let documents = HeldDocuments::synced_with([(
            connector_a(),
            acme(),
            OverlayAddress::new(NODE_A),
            policy,
        )]);
        let overlay = Overlay::new(ConnectorAuthenticator::new(documents));
        let (session, _outbound) = overlay.admit(&connector_a()).await.unwrap();
        session
    }

    /// Every address in the network is routed to the relay, whatever the
    /// node may reach in it, so that a packet for any of them meets the
    /// policy check instead of leaving by the node's default route.
    #[tokio::test]
    async fn a_session_is_offered_its_whole_network_whatever_its_policy() {
        let db = OverlayAddress::new(NODE_B);
        let reaching_db = ConnectorPolicy::new(
            vec![Grant::new(db, GrantProtocol::Any, vec![]).unwrap()],
            vec![],
        );

        for policy in [ConnectorPolicy::none(), reaching_db] {
            let session = admitted_with(policy).await;
            assert_eq!(
                carried_routes(session.network(), &session.node().policy),
                [Route::covering(acme())]
            );
        }
    }

    /// Beside its network, a session is offered the ranges behind other
    /// connectors that it may reach, and no others.
    #[tokio::test]
    async fn a_session_is_offered_the_ranges_it_may_reach_behind_a_connector() {
        let range = |text: &str| text.parse::<Ipv4Net>().unwrap();
        let behind_b = |text| {
            Grant::behind(
                OverlayAddress::new(NODE_B),
                range(text),
                GrantProtocol::Tcp,
                vec![],
            )
            .unwrap()
        };
        let policy = ConnectorPolicy::new(
            vec![behind_b("10.0.0.0/16"), behind_b("192.168.1.0/24")],
            vec![],
        );

        assert_eq!(
            carried_routes(acme(), &policy),
            [
                Route::covering(acme()),
                Route::covering_range(range("10.0.0.0/16")),
                Route::covering_range(range("192.168.1.0/24")),
            ]
        );
    }

    /// The organization's own network, apart from Acme's.
    fn own() -> OverlayNetwork {
        OverlayNetwork::parse("8c3d1e5f-3a6b-4c7d-8e9f-0a1b2c3d4e5f", "100.64.0.0/24").unwrap()
    }

    /// app-1, the organization's connector, at 100.64.0.5.
    fn app() -> ConnectorId {
        ConnectorId::parse("55555555-5555-4555-8555-555555555555").unwrap()
    }

    const APP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);

    /// app-1 in the organization's own network, and B in Acme's. Neither
    /// session's policy is consulted when resolving, so neither has one.
    fn across_two_networks() -> ConnectorAuthenticator {
        ConnectorAuthenticator::new(HeldDocuments::synced_with([
            (
                app(),
                own(),
                OverlayAddress::new(APP),
                ConnectorPolicy::none(),
            ),
            (
                connector_b(),
                acme(),
                OverlayAddress::new(NODE_B),
                ConnectorPolicy::none(),
            ),
        ]))
    }

    /// B, which lets app-1 reach a range behind it, carries app-1's address
    /// alone beside its own network, so the answers have a way back.
    #[test]
    fn a_session_is_offered_the_address_of_each_connector_elsewhere_that_reaches_it() {
        let range: Ipv4Net = "10.20.0.5/32".parse().unwrap();
        let reached_by_app =
            Grant::behind(OverlayAddress::new(APP), range, GrantProtocol::Tcp, vec![])
                .unwrap()
                .elsewhere(own());
        let policy = ConnectorPolicy::new(vec![], vec![reached_by_app]);

        let app = OverlayAddress::new(APP);
        assert_eq!(
            carried_routes(acme(), &policy),
            [Route::covering(acme()), Route::new(app, app, None)]
        );
    }

    /// A crossing goes to the connector in front, in its own network, on
    /// this relay, and its answer comes back the same way.
    #[tokio::test]
    async fn a_crossing_reaches_a_session_on_this_relay_in_the_other_network() {
        let overlay = Overlay::new(across_two_networks());
        let (app, _outbound_app) = overlay.admit(&app()).await.unwrap();
        let (b, _outbound_b) = overlay.admit(&connector_b()).await.unwrap();
        let through_b = OverlayAddress::new(NODE_B);

        assert!(matches!(
            overlay
                .resolve_elsewhere(acme(), through_b, Some(BEHIND_B))
                .await,
            Destination::Unreachable
        ));
        overlay.route_behind(&b, &behind_b()).await;
        assert!(
            matches!(overlay.resolve_elsewhere(acme(), through_b, Some(BEHIND_B)).await, Destination::Session(found) if found.id() == b.id())
        );
        assert!(
            matches!(overlay.resolve_elsewhere(own(), OverlayAddress::new(APP), None).await, Destination::Session(found) if found.id() == app.id())
        );
        assert!(
            matches!(
                overlay
                    .resolve_elsewhere(own(), through_b, Some(BEHIND_B))
                    .await,
                Destination::Unreachable
            ),
            "B is found only in the network the grant names"
        );
    }

    /// With the other end on another relay, the crossing is not put on the
    /// link between relays, and says why.
    #[tokio::test]
    async fn a_crossing_whose_other_end_is_on_another_relay_goes_no_further() {
        let (first, second) = two_relays_serving(across_two_networks).await;
        let (_app, _outbound_app) = first.overlay.admit(&app()).await.unwrap();
        let (b, _outbound_b) = second.overlay.admit(&connector_b()).await.unwrap();
        second.overlay.route_behind(&b, &behind_b()).await;

        assert!(matches!(
            first
                .overlay
                .resolve_elsewhere(acme(), OverlayAddress::new(NODE_B), Some(BEHIND_B))
                .await,
            Destination::OnAnotherRelay
        ));
    }

    /// A session is in its customer's network: that is the range the relay
    /// offers to carry for it, and where it finds the relay's own address.
    /// Another network's relay address is just an address nobody has.
    #[tokio::test]
    async fn a_session_is_served_within_its_own_network() {
        let initech =
            OverlayNetwork::parse("7b2e1d5f-3c8e-4f9b-8d4a-6e3f2c1b8d75", "100.96.16.0/20")
                .unwrap();
        let in_initech = OverlayAddress::new(Ipv4Addr::new(100, 96, 16, 2));
        let documents = HeldDocuments::synced_with([
            (
                connector_a(),
                acme(),
                OverlayAddress::new(NODE_A),
                ConnectorPolicy::none(),
            ),
            (connector_b(), initech, in_initech, ConnectorPolicy::none()),
        ]);
        let overlay = Overlay::new(ConnectorAuthenticator::new(documents));
        let (a, _outbound_a) = overlay.admit(&connector_a()).await.unwrap();
        let (b, _outbound_b) = overlay.admit(&connector_b()).await.unwrap();

        assert_eq!(a.network(), acme());
        assert_eq!(
            carried_routes(a.network(), &a.node().policy),
            [Route::covering(acme())]
        );
        assert_eq!(b.network(), initech);
        assert_eq!(
            carried_routes(b.network(), &b.node().policy),
            [Route::covering(initech)]
        );

        assert!(matches!(
            overlay.resolve(&b, initech.gateway().as_ipv4()).await,
            Destination::Gateway
        ));
        assert!(matches!(
            overlay.resolve(&a, initech.gateway().as_ipv4()).await,
            Destination::Unreachable
        ));
        assert!(
            matches!(
                overlay.resolve(&a, in_initech.as_ipv4()).await,
                Destination::Unreachable
            ),
            "another customer's machine is not reachable by asking for its number"
        );
    }

    /// The milestone in miniature: two customers whose addresses collide
    /// number for number, on one relay. Each finds its own machines, and
    /// neither can find the other's whatever number it asks for.
    #[tokio::test]
    async fn two_customers_with_the_same_numbers_never_find_each_other() {
        let overlay = Overlay::new(two_customers());
        let (a, _outbound_a) = overlay.admit(&connector_a()).await.unwrap();
        let (b, _outbound_b) = overlay.admit(&connector_b()).await.unwrap();
        let (in_globex, _outbound_globex) = overlay.admit(&globex_connector()).await.unwrap();
        assert_eq!(
            a.address(),
            in_globex.address(),
            "the two customers hold the same number"
        );

        assert!(
            matches!(overlay.resolve(&b, NODE_A).await, Destination::Session(found) if found.id() == a.id()),
            "in Acme the number is Acme's machine"
        );
        assert!(
            matches!(overlay.resolve(&in_globex, NODE_A).await, Destination::Session(found) if found.id() == in_globex.id()),
            "in Globex the same number is Globex's machine"
        );
        assert!(
            matches!(
                overlay.resolve(&in_globex, NODE_B).await,
                Destination::Unreachable
            ),
            "a number assigned only in Acme is nobody's in Globex"
        );

        overlay.evict(&in_globex, EvictionReason::Closed).await;
        assert!(
            matches!(overlay.resolve(&b, NODE_A).await, Destination::Session(found) if found.id() == a.id()),
            "one customer's machine leaving must not disturb the other's"
        );
    }

    /// The same across the cluster. Globex's machine is on the second relay,
    /// at the number A has on the first. Both are admitted, because the
    /// cluster's record keeps the two apart as well, and a packet for that
    /// number goes to the machine in its sender's network, however near the
    /// other customer's machine is.
    #[tokio::test]
    async fn two_customers_with_the_same_numbers_are_kept_apart_across_relays() {
        let (first, second) = two_relays_serving(two_customers).await;
        let (_a, mut outbound_a) = first.overlay.admit(&connector_a()).await.unwrap();
        let (in_globex, _outbound_globex) =
            second.overlay.admit(&globex_connector()).await.unwrap();
        let (b, _outbound_b) = second.overlay.admit(&connector_b()).await.unwrap();

        // B shares a relay with Globex's machine at this number, and is still
        // sent across the cluster for Acme's.
        let Destination::Remote(relay) = second.overlay.resolve(&b, NODE_A).await else {
            unreachable!("in Acme the number belongs to A, on the other relay")
        };
        assert_eq!(relay, first.cluster.instance());
        assert!(
            matches!(second.overlay.resolve(&in_globex, NODE_A).await, Destination::Session(found) if found.id() == in_globex.id()),
            "in Globex the number is Globex's own machine, on this relay"
        );

        let packet = icmp::echo_request(NODE_B, NODE_A, 7, 1, b"for acme");
        second
            .overlay
            .forward_to_relay(relay, &b, packet.clone())
            .await;
        first.receive_from_peer().await;
        let Outgoing::Packet(delivered) = outbound_a.next().await else {
            unreachable!("the forwarded packet should be waiting in A's queue")
        };
        assert_eq!(delivered.as_bytes(), packet.as_bytes());

        // A packet a peer forwards for the same number in Globex is not A's,
        // though A is the only machine at that number here.
        first
            .overlay
            .deliver_from_peer(forwarded(globex(), NODE_A, 2))
            .await;
        assert!(
            timeout(Duration::from_millis(200), outbound_a.next())
                .await
                .is_err(),
            "a packet in one customer's network must not reach another's machine"
        );
    }

    #[tokio::test]
    async fn the_same_connector_coming_back_replaces_its_old_session() {
        let overlay = overlay();
        let (first, mut first_outbound) = overlay.admit(&connector_a()).await.unwrap();
        let (other, _other_outbound) = overlay.admit(&connector_b()).await.unwrap();

        let (second, _outbound) = overlay.admit(&connector_a()).await.unwrap();

        assert_ne!(first.id(), second.id());
        assert!(matches!(
            timeout(TEST_TIMEOUT, first_outbound.next()).await,
            Ok(Outgoing::End(EvictionReason::Replaced))
        ));
        let routed = |address| {
            let overlay = Arc::clone(&overlay);
            async move { overlay.resolve_locally(address).await.map(|held| held.id()) }
        };
        assert_eq!(routed(second.scoped_address()).await, Some(second.id()));
        assert_eq!(routed(other.scoped_address()).await, Some(other.id()));
    }

    /// Only a connector's own certificate replaces its session. Another
    /// connector sent the same address, as an address given out again
    /// before every relay has heard it was freed, is still refused.
    #[tokio::test]
    async fn another_connector_cannot_take_an_address_in_use() {
        let newcomer = ConnectorId::parse("55555555-5555-4555-8555-555555555555").unwrap();
        let overlay = Overlay::new(ConnectorAuthenticator::new(HeldDocuments::synced_with([
            (
                connector_a(),
                acme(),
                OverlayAddress::new(NODE_A),
                ConnectorPolicy::none(),
            ),
            (
                newcomer,
                acme(),
                OverlayAddress::new(NODE_A),
                ConnectorPolicy::none(),
            ),
        ])));
        let (held, mut held_outbound) = overlay.admit(&connector_a()).await.unwrap();

        let error = overlay.admit(&newcomer).await.unwrap_err();

        assert_eq!(error.admission_outcome(), AdmissionOutcome::AddressInUse);
        assert!(
            timeout(Duration::from_millis(200), held_outbound.next())
                .await
                .is_err(),
            "the session holding the address must be left alone"
        );
        assert_eq!(
            overlay
                .resolve_locally(held.scoped_address())
                .await
                .map(|session| session.id()),
            Some(held.id())
        );
    }

    #[tokio::test]
    async fn an_unknown_connector_is_rejected_with_403() {
        let unknown = ConnectorId::parse("33333333-3333-4333-8333-333333333333").unwrap();
        let error = overlay().admit(&unknown).await.unwrap_err();
        assert_eq!(error.http_status(), 403);
        assert_eq!(
            error.admission_outcome(),
            AdmissionOutcome::UnknownConnector
        );
    }

    /// A relay that cannot trust what it holds turns everyone away in a way
    /// the agent retries, because it is the relay that is not ready, not the
    /// connector that is unwelcome. On a paused clock, so the hour is quick.
    #[tokio::test(start_paused = true)]
    async fn a_relay_not_caught_up_or_stale_answers_503() {
        let never_synced =
            Overlay::new(ConnectorAuthenticator::new(Arc::new(HeldDocuments::new())));
        let error = never_synced.admit(&connector_a()).await.unwrap_err();
        assert_eq!(error.http_status(), 503);
        assert_eq!(error.admission_outcome(), AdmissionOutcome::NotSynced);

        let documents = acme_documents();
        let overlay = Overlay::new(ConnectorAuthenticator::new(Arc::clone(&documents)));
        let (connected, mut outbox) = overlay.admit(&connector_a()).await.unwrap();
        documents.mark_control_lost(tokio::time::Instant::now());
        tokio::time::advance(crate::documents::STALE_AFTER + Duration::from_secs(1)).await;

        let error = overlay.admit(&connector_b()).await.unwrap_err();
        assert_eq!(error.http_status(), 503);
        assert_eq!(error.admission_outcome(), AdmissionOutcome::Stale);
        assert!(
            timeout(Duration::from_millis(200), outbox.next())
                .await
                .is_err(),
            "a machine already connected is left alone"
        );
        assert_eq!(overlay.session_count().await, 1);
        overlay.evict(&connected, EvictionReason::Closed).await;
    }

    /// A connected machine's session hears of each newer document, and of
    /// the withdrawal, without anything else having to tell it.
    #[tokio::test]
    async fn a_session_follows_its_connectors_document_until_it_is_withdrawn() {
        let documents = acme_documents();
        let overlay = Overlay::new(ConnectorAuthenticator::new(Arc::clone(&documents)));
        let (_a, mut outbox) = overlay.admit(&connector_a()).await.unwrap();
        assert!(outbox.document_change().is_none());

        let reaching_b = ConnectorPolicy::new(
            vec![Grant::new(OverlayAddress::new(NODE_B), GrantProtocol::Any, vec![]).unwrap()],
            vec![],
        );
        documents.hold_next(
            connector_a(),
            acme(),
            OverlayAddress::new(NODE_A),
            reaching_b.clone(),
        );
        let Outgoing::Document(DocumentChange::Newer(document)) = outbox.next().await else {
            unreachable!("the session should hear of the newer document")
        };
        assert_eq!(document.generation, 2);
        assert_eq!(*document.policy, reaching_b);

        documents.forget(connector_a());
        assert!(matches!(
            outbox.next().await,
            Outgoing::Document(DocumentChange::Withdrawn)
        ));
    }

    /// A node moving relays opens its new tunnel before closing the old one.
    /// The relay it moves to admits it and takes its address; the relay it
    /// left is told, ends its session there, and from then on sends the
    /// node's packets across the cluster.
    #[tokio::test]
    async fn a_node_that_moves_relays_ends_its_session_on_the_old_one() {
        let (first, second) = two_relays().await;
        let (old_session, mut old_outbox) = first.overlay.admit(&connector_a()).await.unwrap();

        let (_new_session, _new_outbox) = second.overlay.admit(&connector_a()).await.unwrap();
        first.act_on_lost_addresses().await;

        // The session is asked to stop rather than torn down: its own
        // forwarding task then ends, which is what evicts the node and closes
        // its tunnel, exactly as a closed tunnel would. It is told why, so the
        // eviction is recorded as this rather than as an ordinary close.
        assert!(
            matches!(
                old_outbox.next().await,
                Outgoing::End(EvictionReason::AddressLost)
            ),
            "the old session's forwarding task must be told to stop, and why"
        );
        first
            .overlay
            .evict(&old_session, EvictionReason::AddressLost)
            .await;

        assert_eq!(first.overlay.session_count().await, 0);
        assert!(
            matches!(first.overlay.resolve(&old_session, NODE_A).await, Destination::Remote(relay) if relay == second.cluster.instance()),
            "the old relay's late cleanup must leave the node findable where it went"
        );
    }

    /// Relays only refuse each other over the same address: an unrelated node
    /// is admitted on either of them.
    #[tokio::test]
    async fn different_nodes_are_admitted_by_different_relays() {
        let (first, second) = two_relays().await;

        let (a, _outbound_a) = first.overlay.admit(&connector_a()).await.unwrap();
        let (b, _outbound_b) = second.overlay.admit(&connector_b()).await.unwrap();

        assert_eq!(a.address(), OverlayAddress::new(NODE_A));
        assert_eq!(b.address(), OverlayAddress::new(NODE_B));
        assert_eq!(first.overlay.session_count().await, 1);
        assert_eq!(second.overlay.session_count().await, 1);
    }

    /// The milestone in miniature: a packet for a machine on another relay is
    /// recognised as belonging there, crosses the link, and is delivered by
    /// the relay that serves it.
    #[tokio::test]
    async fn a_packet_reaches_a_node_on_another_relay() {
        let (first, second) = two_relays().await;
        let (a, _outbound_a) = first.overlay.admit(&connector_a()).await.unwrap();
        let (b, mut outbound_b) = second.overlay.admit(&connector_b()).await.unwrap();

        let packet = icmp::echo_request(NODE_A, NODE_B, 7, 1, b"across the cluster");

        let Destination::Remote(relay) = first.overlay.resolve(&a, NODE_B).await else {
            unreachable!("B is served by the other relay, so its packets must cross")
        };
        assert_eq!(relay, second.cluster.instance());
        first
            .overlay
            .forward_to_relay(relay, &a, packet.clone())
            .await;

        second.receive_from_peer().await;

        let Outgoing::Packet(delivered) = outbound_b.next().await else {
            unreachable!("the forwarded packet should be waiting in B's queue")
        };
        assert_eq!(
            delivered.as_bytes(),
            packet.as_bytes(),
            "a packet must cross between relays unmodified"
        );
        assert_eq!(b.address(), OverlayAddress::new(NODE_B));
    }

    /// A packet that arrived from a peer is never put back on the link, even
    /// if this relay's copy of the directory says someone else serves it.
    /// Otherwise two relays that briefly disagree would pass it back and
    /// forth forever.
    #[tokio::test]
    async fn a_packet_from_a_peer_is_never_forwarded_on() {
        let (first, second) = two_relays().await;
        let (a, _outbound_a) = first.overlay.admit(&connector_a()).await.unwrap();
        let (_b, _outbound_b) = second.overlay.admit(&connector_b()).await.unwrap();

        // The first relay knows B is on the second, and has no session for it
        // itself. A packet for B arriving on its peer link is dropped there.
        assert!(matches!(
            first.overlay.resolve(&a, NODE_B).await,
            Destination::Remote(_)
        ));
        first
            .overlay
            .deliver_from_peer(forwarded(acme(), NODE_B, 2))
            .await;

        let crossed = timeout(
            Duration::from_millis(200),
            second.cluster.next_peer_packet(),
        )
        .await;
        assert!(
            crossed.is_err(),
            "a packet off the peer link must not be put back on it"
        );
    }

    /// A database behind connector B, which runs no agent.
    const BEHIND_B: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);

    fn behind_b() -> Vec<Ipv4Net> {
        vec!["10.0.5.0/24".parse().unwrap()]
    }

    /// A packet for an address behind B goes to B, and only once B has said
    /// it can deliver there. Until then it goes nowhere, here or elsewhere.
    #[tokio::test]
    async fn a_packet_for_a_range_goes_to_the_connector_in_front_once_it_can_deliver() {
        let overlay = overlay();
        let (a, _outbound_a) = overlay.admit(&connector_a()).await.unwrap();
        let (b, _outbound_b) = overlay.admit(&connector_b()).await.unwrap();
        let through_b = OverlayAddress::new(NODE_B);

        assert!(matches!(
            overlay.resolve_behind(&a, through_b, BEHIND_B).await,
            Destination::Unreachable
        ));

        overlay.route_behind(&b, &behind_b()).await;
        assert!(
            matches!(overlay.resolve_behind(&a, through_b, BEHIND_B).await, Destination::Session(found) if found.id() == b.id())
        );
        assert!(
            matches!(
                overlay
                    .resolve_behind(&a, OverlayAddress::new(PEER_NODE), BEHIND_B)
                    .await,
                Destination::Unreachable
            ),
            "the range is B's, not that of whichever connector the sender names"
        );

        overlay.evict(&b, EvictionReason::Closed).await;
        assert!(matches!(
            overlay.resolve_behind(&a, through_b, BEHIND_B).await,
            Destination::Unreachable
        ));
    }

    /// Across the cluster the connector in front is found by its own address,
    /// as any machine is, and the relay serving it delivers the packet.
    #[tokio::test]
    async fn a_packet_for_a_range_crosses_to_the_relay_serving_the_connector_in_front() {
        let (first, second) = two_relays().await;
        let (a, _outbound_a) = first.overlay.admit(&connector_a()).await.unwrap();
        let (b, mut outbound_b) = second.overlay.admit(&connector_b()).await.unwrap();
        second.overlay.route_behind(&b, &behind_b()).await;

        let Destination::Remote(relay) = first
            .overlay
            .resolve_behind(&a, OverlayAddress::new(NODE_B), BEHIND_B)
            .await
        else {
            unreachable!("B is served by the other relay, so the packet must cross")
        };
        assert_eq!(relay, second.cluster.instance());

        let packet = icmp::echo_request(NODE_A, BEHIND_B, 7, 1, b"behind b");
        first
            .overlay
            .forward_to_relay(relay, &a, packet.clone())
            .await;
        second.receive_from_peer().await;
        let Outgoing::Packet(delivered) = outbound_b.next().await else {
            unreachable!("the forwarded packet should be waiting in B's queue")
        };
        assert_eq!(delivered.as_bytes(), packet.as_bytes());
    }

    /// Two customers may each have the same range behind a connector of
    /// their own. A packet for it reaches the one in its own network.
    #[tokio::test]
    async fn two_customers_fronting_the_same_range_never_meet() {
        let overlay = Overlay::new(two_customers());
        let (b, mut outbound_b) = overlay.admit(&connector_b()).await.unwrap();
        let (in_globex, mut outbound_globex) = overlay.admit(&globex_connector()).await.unwrap();
        overlay.route_behind(&b, &behind_b()).await;
        overlay.route_behind(&in_globex, &behind_b()).await;

        overlay
            .deliver_from_peer(forwarded(globex(), BEHIND_B, 1))
            .await;
        assert!(matches!(
            outbound_globex.next().await,
            Outgoing::Packet(packet) if packet.destination() == BEHIND_B
        ));
        assert!(
            timeout(Duration::from_millis(200), outbound_b.next())
                .await
                .is_err(),
            "Globex's packet for the range must not reach Acme's connector"
        );
    }

    /// A relay with no cluster resolves exactly as it always has: its own
    /// nodes or nothing.
    #[tokio::test]
    async fn a_standalone_relay_never_resolves_a_remote() {
        let overlay = overlay();
        let (a, _outbound) = overlay.admit(&connector_a()).await.unwrap();

        assert!(matches!(
            overlay.resolve(&a, NODE_B).await,
            Destination::Unreachable
        ));
    }

    /// Losing an address nobody here is serving is not an event: it happens
    /// whenever a node had already left.
    #[tokio::test]
    async fn losing_an_address_this_relay_does_not_serve_does_nothing() {
        let (first, _second) = two_relays().await;
        first
            .overlay
            .evict_address(acme().scoped(OverlayAddress::new(NODE_B)))
            .await;
        assert_eq!(first.overlay.session_count().await, 0);
    }

    /// A relay that cannot reach the directory refuses to admit anyone, and
    /// says so in a way the agent retries rather than treats as a conflict.
    #[test]
    fn an_unreachable_directory_is_not_a_conflict() {
        let unreachable = AdmitError::Cluster(ClusterError::Unavailable(
            "etcd is not answering".to_owned(),
        ));
        assert_eq!(unreachable.http_status(), 503);

        let taken = AdmitError::Cluster(ClusterError::AddressClaimed {
            address: acme().scoped(OverlayAddress::new(NODE_A)),
            owner: crate::cluster::InstanceId::new("10.0.0.2:7777".parse().unwrap()),
        });
        assert_eq!(taken.http_status(), 409);
    }

    /// The one metrics test worth having: a packet thrown away is counted,
    /// under the reason it was thrown away for, alongside the packets that
    /// were not. Everything else about the metrics is the same wiring.
    #[tokio::test]
    async fn a_packet_dropped_for_a_full_queue_is_counted_with_its_reason() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        // Local to this thread, and a tokio test runs on one thread, so other
        // tests running in parallel record nothing here.
        let _recording = ::metrics::set_default_local_recorder(&recorder);

        let overlay = overlay();
        // The outbox is held but never drained, so B's queue fills up.
        let (_b, _outbox) = overlay.admit(&connector_b()).await.unwrap();
        for sequence in 0..=SESSION_QUEUE_CAPACITY {
            let sequence = u16::try_from(sequence).unwrap();
            overlay
                .deliver_from_peer(forwarded(acme(), NODE_B, sequence))
                .await;
        }

        let series = recorded(&snapshotter);
        assert_eq!(
            series.get("chord_relay_packets_dropped_total{reason=queue_full}"),
            Some(&DebugValue::Counter(1)),
            "the one packet past the queue's capacity must be counted as dropped"
        );
        assert_eq!(
            series.get("chord_relay_peer_delivered_total{outcome=delivered}"),
            Some(&DebugValue::Counter(SESSION_QUEUE_CAPACITY as u64)),
        );
        assert_eq!(
            series.get("chord_relay_admissions_total{outcome=admitted}"),
            Some(&DebugValue::Counter(1)),
        );
        assert_eq!(
            series.get("chord_relay_sessions_active"),
            Some(&DebugValue::Gauge(1.0.into())),
            "one session is connected"
        );
    }

    /// Everything a recorder has seen, keyed as `name{label=value,...}` so a
    /// test can look a series up the way it appears on the metrics page.
    fn recorded(snapshotter: &Snapshotter) -> HashMap<String, DebugValue> {
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _unit, _description, value)| {
                let key = key.key();
                let labels: Vec<String> = key
                    .labels()
                    .map(|label| format!("{}={}", label.key(), label.value()))
                    .collect();
                let series = if labels.is_empty() {
                    key.name().to_owned()
                } else {
                    format!("{}{{{}}}", key.name(), labels.join(","))
                };
                (series, value)
            })
            .collect()
    }
}
