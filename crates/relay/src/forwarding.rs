//! Moves packets between one CONNECT-IP session and the rest of the overlay.
//!
//! One `SessionForwarder` runs per admitted node, for the life of its
//! session. Packets arriving from the node are judged and routed; packets
//! other nodes (or the gateway) queued for this node are sent down its
//! tunnel. When the tunnel ends, the node is evicted from the overlay.
//!
//! This is where the node's policy is enforced. Every packet it sends meets
//! the same checks in the same order, and the first one it fails ends it:
//!
//! ```text
//! 1. it is a well-formed packet                 (before it gets here)
//! 2. its source is the node's own address, or   spoofed_source
//!    one behind it that its document fronts
//! 3. it is for the relay's own address          the relay answers a ping
//! 4. its destination is in the node's network,  outside_network
//!    or behind a connector it may reach
//! 5. a grant permits it, or it is an answer     no_binding, protocol_not_permitted,
//!                                               port_not_permitted, no_conversation
//! 6. somebody holds the destination address,    no_route
//!    or, behind a connector, that connector
//!    has said it can deliver there
//! ```
//!
//! What two nodes send each other to agree keys passes check 5 on any
//! permission between them, in either direction, and what they encrypt is
//! judged by the part of it left readable, which says what each check asks.
//! The relay cannot read the rest, and does nothing more for it.
//!
//! Checks 3 to 5 are the node's [`PacketFilter`], which this task owns. The
//! filter also has to see what is delivered *to* the node, to recognise the
//! node's answers, and this task is the one that delivers it. So one task
//! tells the filter everything, in order, and the filter needs no lock.
//!
//! A packet that check 4 or 5 refuses is thrown away, and the node is told:
//! it is sent a notice that the packet was stopped on purpose, so that its
//! connection fails at once instead of waiting to time out. The session's
//! [`RefusalNotices`] builds them and rations how many are sent.
//!
//! The policy is whatever the node's newest document says. When the control
//! plane sends a newer one, the filter follows it, keeping the conversations
//! it remembers, so a binding added or removed applies to a running machine
//! without it reconnecting. When the control plane withdraws the machine,
//! the session ends.
//!
//! What the node exchanges with hosts in a customer's network is counted
//! here too, once each packet has been handed on: bytes each way per host,
//! protocol and port, handed to the relay's [`ReachedLedger`] every minute
//! for the log both sides read.
//!
//! Ranges behind a connector follow the document too, both ways. The node is
//! told the ranges its policy reaches as routes, and told again when a newer
//! document changes them. A node fronting ranges offers the ones it can
//! deliver to; the relay routes it those its document says it fronts, and
//! ignores the rest of the offer, so a machine can never attract traffic for
//! a range by claiming it.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use chord_common::{
    ConnectorPolicy, IpPacket, IpTunnel, OverlayAddress, PacketFilter, RefusalNotices, Route,
    TransportError, icmp,
};
use ipnet::Ipv4Net;
use tracing::{debug, info, warn};

use crate::documents::DocumentChange;
use crate::masque::{ConnectIpSession, SessionEvent};
use crate::metrics::{self, DropReason, EvictionReason, ForwardedTo};
use crate::overlay::{Destination, Overlay, carried_routes};
use crate::print_traffic::TrafficPrinter;
use crate::reached::{Crossing, ReachedCounts, ReachedLedger};
use crate::sessions::{Outgoing, SessionHandle, SessionOutbox};

/// How often a session hands what its connector reached to the relay's
/// ledger: as often as the ledger is reported.
const HAND_OVER_INTERVAL: Duration = Duration::from_secs(60);

pub struct SessionForwarder {
    overlay: Arc<Overlay>,
    ledger: Arc<ReachedLedger>,
    reached: ReachedCounts,
    /// Shown every packet that passes the checks, if someone asked to look.
    printer: Option<TrafficPrinter>,
    tunnel: ConnectIpSession,
    handle: SessionHandle,
    outbound: SessionOutbox,
    filter: PacketFilter,
    notices: RefusalNotices,
    /// What the node was last told this relay carries for it.
    carried: Vec<Route>,
    /// What the node last said it can deliver to behind it.
    offered: Vec<Route>,
}

impl std::fmt::Debug for SessionForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionForwarder")
            .field("session", &self.handle.id())
            .finish_non_exhaustive()
    }
}

impl SessionForwarder {
    pub fn new(
        overlay: Arc<Overlay>,
        ledger: Arc<ReachedLedger>,
        printer: Option<TrafficPrinter>,
        tunnel: ConnectIpSession,
        handle: SessionHandle,
        outbound: SessionOutbox,
    ) -> Self {
        let filter = filter_for(&handle);
        let notices = RefusalNotices::new(handle.network());
        let carried = carried_routes(handle.network(), &handle.node().policy);
        Self {
            overlay,
            ledger,
            reached: ReachedCounts::default(),
            printer,
            tunnel,
            handle,
            outbound,
            filter,
            notices,
            carried,
            offered: Vec::new(),
        }
    }

    /// Runs until the session ends, then evicts the node.
    pub async fn run(mut self) {
        let reason = match self.forward_until_ended().await {
            Ok(reason) => {
                info!(session = %self.handle.id(), ?reason, "session closed");
                reason
            }
            // A node disconnecting is how most sessions end, and the tunnel
            // reports it as its connection closing. Only anything else is a
            // failure.
            Err(TransportError::ConnectionClosed) => {
                info!(session = %self.handle.id(), "session closed by the node");
                EvictionReason::Closed
            }
            Err(error) => {
                info!(session = %self.handle.id(), %error, "session ended");
                EvictionReason::Error
            }
        };
        self.hand_over_what_was_reached();
        self.overlay.evict(&self.handle, reason).await;
        self.tunnel.close().await;
    }

    fn hand_over_what_was_reached(&mut self) {
        if !self.reached.is_empty() {
            self.ledger
                .deposit(self.handle.node().id, std::mem::take(&mut self.reached));
        }
    }

    /// Forwards in both directions until the relay ends the session, which is
    /// returned with its reason, or the tunnel fails.
    async fn forward_until_ended(&mut self) -> Result<EvictionReason, TransportError> {
        let mut hand_over = tokio::time::interval(HAND_OVER_INTERVAL);
        hand_over.tick().await;
        loop {
            tokio::select! {
                inbound = self.tunnel.next_event() => match inbound? {
                    SessionEvent::Packet(packet) => {
                        // Judged by the newest document, even one that arrived
                        // while the packet was on its way: once a binding is
                        // removed, the very next packet is refused.
                        if let Some(change) = self.outbound.document_change()
                            && let Some(end) = self.follow(change).await?
                        {
                            return Ok(end);
                        }
                        self.handle_inbound(packet).await?;
                    }
                    SessionEvent::RoutesOffered(routes) => {
                        info!(session = %self.handle.id(), connector = %self.handle.node().id, ?routes,
                            "the node offered the ranges behind it that it can deliver to");
                        self.offered = routes;
                        self.route_what_it_can_deliver().await;
                    }
                },
                next = self.outbound.next() => match next {
                    Outgoing::Packet(packet) => {
                        // Whatever checks this packet had to pass, it passed
                        // on the way in, on this relay or another. Here it is
                        // only noted, so the node's answer to it is known
                        // for one when it comes.
                        self.filter.note_delivered(&packet, Instant::now());
                        self.tunnel.send_packet(&packet).await?;
                        self.count_if_from_a_customer(&packet);
                    }
                    Outgoing::Document(change) => {
                        if let Some(end) = self.follow(change).await? {
                            return Ok(end);
                        }
                    }
                    Outgoing::End(reason) => return Ok(reason),
                },
                _ = hand_over.tick() => self.hand_over_what_was_reached(),
            }
        }
    }

    /// Acts on a change to the node's document. Returns why the session must
    /// end, if it must.
    async fn follow(
        &mut self,
        change: DocumentChange,
    ) -> Result<Option<EvictionReason>, TransportError> {
        let session = self.handle.id();
        let connector = self.handle.node().id;
        match change {
            DocumentChange::Withdrawn => {
                info!(%session, %connector, "the control plane withdrew this connector; closing its session");
                Ok(Some(EvictionReason::Withdrawn))
            }
            // A resize grows the network's range, and a document could give
            // the connector another address, though the API never does.
            // Either way the session's address and the routes it advertised
            // were fixed when it was admitted and no longer match. Closing it
            // makes the agent reconnect and be given them afresh.
            DocumentChange::Newer(document)
                if document.network != self.handle.network()
                    || document.address != self.handle.address() =>
            {
                info!(%session, %connector, network = %document.network, address = %document.address,
                    "the connector's newest document changes where it is; closing its session so it reconnects");
                Ok(Some(EvictionReason::PlacementChanged))
            }
            DocumentChange::Newer(document) => {
                info!(%session, %connector, generation = document.generation,
                    may_reach = document.policy.may_reach().len(),
                    reachable_by = document.policy.reachable_by().len(),
                    "following the connector's newest policy");
                self.filter
                    .reconfigure(self.handle.network(), document.policy);
                self.route_what_it_can_deliver().await;
                self.advertise_what_it_may_reach().await?;
                Ok(None)
            }
        }
    }

    /// Routes to the node the ranges behind it that it has offered and its
    /// document says it fronts, and no others. Asked again whenever either
    /// changes: a binding added after the offer is routed once the document
    /// says so, and one removed stops being routed at once.
    async fn route_what_it_can_deliver(&mut self) {
        let deliverable = deliverable(&self.offered, self.filter.policy());
        for route in &deliverable.ignored {
            info!(session = %self.handle.id(), connector = %self.handle.node().id, %route,
                "not routing an offered range: the connector's document does not say it fronts it");
        }
        self.overlay
            .route_behind(&self.handle, &deliverable.ranges)
            .await;
    }

    /// Counts a packet delivered to the node as received from a customer's
    /// host, if that is where it came from: an address behind a connector
    /// in another network.
    fn count_if_from_a_customer(&mut self, packet: &IpPacket) {
        let policy = self.filter.policy();
        let Some(through) = policy.reached_through(packet.source()) else {
            return;
        };
        if let Some(elsewhere) = policy.network_of(through) {
            self.reached.count(
                Crossing::received(elsewhere.id(), packet),
                SystemTime::now(),
            );
        }
    }

    /// Tells the node again what this relay carries for it, if its newest
    /// document changed which ranges behind other connectors it may reach.
    async fn advertise_what_it_may_reach(&mut self) -> Result<(), TransportError> {
        let carried = carried_routes(self.handle.network(), self.filter.policy());
        if carried != self.carried {
            self.tunnel.advertise_routes(&carried).await?;
            self.carried = carried;
        }
        Ok(())
    }

    /// A packet the node sent into the overlay.
    async fn handle_inbound(&mut self, packet: IpPacket) -> Result<(), TransportError> {
        let screened = screen(
            &self.handle,
            &mut self.filter,
            &mut self.notices,
            &packet,
            Instant::now(),
        );
        if let Err(stopped) = screened {
            metrics::packet_dropped(stopped.reason);
            if let Some(notice) = stopped.notice {
                self.tunnel.send_packet(&notice).await?;
            }
            return Ok(());
        }
        if let Some(printer) = &self.printer {
            printer.print(&packet);
        }

        let bytes = packet.len();
        // Only an address outside the network is reached through another
        // connector, so a packet the filter let through for one has it. A
        // connector in another network is found there, and only through a
        // grant naming that network: the one way out of a network.
        let destination = packet.destination();
        let policy = self.filter.policy();
        // The connector the packet is for: the one it is reached through,
        // if it is for an address behind one, or else the address itself.
        let through = policy.reached_through(destination);
        let to = through.unwrap_or(OverlayAddress::new(destination));
        // A host behind a connector in another network is a host in a
        // customer's network: the only kind of grant that names one.
        let crossing = match (policy.network_of(to), through) {
            (Some(elsewhere), Some(_)) => Some(Crossing::sent(elsewhere.id(), &packet)),
            _ => None,
        };
        let resolved = match (policy.network_of(to), through) {
            (Some(elsewhere), _) => {
                self.overlay
                    .resolve_elsewhere(elsewhere, to, through.map(|_| destination))
                    .await
            }
            (None, Some(through)) => {
                self.overlay
                    .resolve_behind(&self.handle, through, destination)
                    .await
            }
            (None, None) => self.overlay.resolve(&self.handle, destination).await,
        };
        match resolved {
            Destination::Gateway => {
                // Counted as delivered whatever it is: it reached the address
                // it was sent to, and the gateway only ever answers pings.
                metrics::packet_forwarded(ForwardedTo::Gateway, bytes);
                if let Some(reply) = icmp::echo_reply(&packet) {
                    debug!(session = %self.handle.id(), "answering ping to gateway");
                    self.tunnel.send_packet(&reply).await?;
                } else {
                    debug!(session = %self.handle.id(), ?packet, "dropped non-ping packet to gateway");
                }
            }
            Destination::Session(target) => {
                if target.try_send(packet) {
                    metrics::packet_forwarded(ForwardedTo::Local, bytes);
                    if let Some(crossing) = crossing {
                        self.reached.count(crossing, SystemTime::now());
                    }
                } else {
                    debug!(session = %self.handle.id(), target = %target.id(), "dropped packet: target queue full");
                    metrics::packet_dropped(DropReason::QueueFull);
                }
            }
            Destination::Remote(relay) => {
                // Every check above ran on this relay, before the packet
                // left it. The relay it goes to trusts its peers, which is
                // the same trusted-network assumption the link itself rests
                // on.
                debug!(session = %self.handle.id(), dst = %packet.destination(), %relay, "forwarding packet to another relay");
                self.overlay
                    .forward_to_relay(relay, &self.handle, packet)
                    .await;
                metrics::packet_forwarded(ForwardedTo::Remote, bytes);
            }
            Destination::Unreachable => {
                debug!(session = %self.handle.id(), dst = %packet.destination(), "dropped packet: no route");
                metrics::packet_dropped(DropReason::NoRoute);
            }
            Destination::OnAnotherRelay => {
                debug!(session = %self.handle.id(), dst = %packet.destination(), "dropped packet: it crosses into another network whose connector is on another relay");
                metrics::packet_dropped(DropReason::ElsewhereOnAnotherRelay);
            }
        }
        Ok(())
    }
}

/// The filter for a newly admitted node: its policy, in its network.
fn filter_for(handle: &SessionHandle) -> PacketFilter {
    PacketFilter::new(handle.network(), Arc::clone(&handle.node().policy))
}

/// What a node's offer of the ranges behind it comes to.
#[derive(Debug, PartialEq, Eq)]
struct Deliverable {
    /// The ranges to route to it.
    ranges: Vec<Ipv4Net>,
    /// What it offered that is not its to offer.
    ignored: Vec<Route>,
}

/// Each offered range is routed whole, or not at all: only if every address
/// in it is behind the node by its `policy`, and for every protocol, since a
/// range is routed as a whole and not by what a packet carries.
fn deliverable(offered: &[Route], policy: &ConnectorPolicy) -> Deliverable {
    let fronted = policy.ranges_fronted();
    let mut deliverable = Deliverable {
        ranges: Vec::new(),
        ignored: Vec::new(),
    };
    for route in offered {
        let prefixes = route.prefixes();
        let all_fronted = prefixes
            .iter()
            .all(|prefix| fronted.iter().any(|range| range.contains(prefix)));
        if route.protocol.is_none() && all_fronted {
            deliverable.ranges.extend(prefixes);
        } else {
            deliverable.ignored.push(*route);
        }
    }
    deliverable
}

/// A packet a node sent that goes no further.
#[derive(Debug)]
struct Stopped {
    /// What it is counted under.
    reason: DropReason,
    /// What to send back to the node, where it is to be told anything.
    notice: Option<IpPacket>,
}

/// Judges a packet a node sent, before anything asks where it should go.
///
/// A packet that may not go on is logged here with the connector that sent
/// it: the count is by reason alone, so the log is where to find out whose
/// packets a rising reason is.
fn screen(
    handle: &SessionHandle,
    filter: &mut PacketFilter,
    notices: &mut RefusalNotices,
    packet: &IpPacket,
    now: Instant,
) -> Result<(), Stopped> {
    let packet_source = packet.source();
    let own_or_fronted =
        packet_source == handle.address().as_ipv4() || filter.policy().fronts(packet_source);
    if !own_or_fronted {
        warn!(session = %handle.id(), %packet_source, assigned = %handle.address(), "dropped packet with spoofed source");
        // A notice goes to the address a packet names as its source, and
        // this one named somebody else's.
        return Err(Stopped {
            reason: DropReason::SpoofedSource,
            notice: None,
        });
    }

    if filter.carries_key_agreement(packet) {
        return Ok(());
    }
    let Err(refusal) = filter.check_sent(packet, now) else {
        return Ok(());
    };
    debug!(
        session = %handle.id(),
        connector = %handle.node().id,
        dst = %packet.destination(),
        protocol = %packet.protocol(),
        transport = ?packet.transport().ok(),
        ?refusal,
        "refused packet"
    );
    let notice = notices.notice_for(packet, now);
    if notice.is_some() {
        info!(
            session = %handle.id(),
            connector = %handle.node().id,
            dst = %packet.destination(),
            ?refusal,
            "told the node its packet was refused"
        );
    }
    Err(Stopped {
        reason: DropReason::from(refusal),
        notice,
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bytes::Bytes;
    use chord_common::{
        ConnectorId, ConnectorPolicy, Grant, GrantProtocol, OverlayAddress, OverlayNetwork,
        PortRange,
    };

    use super::*;
    use crate::auth::AuthenticatedNode;
    use crate::documents::FollowedDocument;
    use crate::sessions::SessionRegistry;

    const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
    const BYSTANDER: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 4);

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    /// A session for `web-1`, which may reach Postgres on `db-1` and may be
    /// reached by it for DNS, and the filter that session is given.
    fn web_session() -> (SessionHandle, PacketFilter) {
        let ports = |port| vec![PortRange::new(port, port).unwrap()];
        let db = OverlayAddress::new(DB);
        session_for(
            WEB,
            ConnectorPolicy::new(
                vec![Grant::new(db, GrantProtocol::Tcp, ports(5432)).unwrap()],
                vec![Grant::new(db, GrantProtocol::Udp, ports(53)).unwrap()],
            ),
        )
    }

    /// A session for the node at `address` with `policy`, and its filter.
    fn session_for(address: Ipv4Addr, policy: ConnectorPolicy) -> (SessionHandle, PacketFilter) {
        let node = AuthenticatedNode {
            id: ConnectorId::parse("11111111-1111-4111-8111-111111111111").unwrap(),
            network: acme(),
            address: OverlayAddress::new(address),
            policy: Arc::new(policy),
        };
        let document = FollowedDocument::unfollowed(&node);
        let (handle, _outbox) = SessionRegistry::new().register(node, document);
        let filter = filter_for(&handle);
        (handle, filter)
    }

    /// A database behind `db-1`, which runs no agent, and an address beside
    /// its range.
    const BEHIND_DB: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);
    const BESIDE_IT: Ipv4Addr = Ipv4Addr::new(10, 0, 6, 1);

    fn range(text: &str) -> Ipv4Net {
        text.parse().unwrap()
    }

    /// `db-1`'s policy once a binding lets `web-1` reach DNS on what is in
    /// 10.0.5.0/24 behind it.
    fn db_fronting_for_web() -> ConnectorPolicy {
        let ports = vec![PortRange::new(53, 53).unwrap()];
        ConnectorPolicy::new(
            vec![],
            vec![
                Grant::behind(
                    OverlayAddress::new(WEB),
                    range("10.0.5.0/24"),
                    GrantProtocol::Udp,
                    ports,
                )
                .unwrap(),
            ],
        )
    }

    /// An IPv4 packet carrying a transport header of `source_port` and
    /// `destination_port`, which is where both TCP and UDP keep them.
    fn packet(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        source_port: u16,
        destination_port: u16,
    ) -> IpPacket {
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40_u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = protocol;
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        bytes[20..22].copy_from_slice(&source_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&destination_port.to_be_bytes());
        IpPacket::parse(Bytes::from(bytes)).unwrap()
    }

    const TCP: u8 = 6;
    const UDP: u8 = 17;

    /// What becomes of `packet` when `web-1` sends it.
    fn stopped(packet: &IpPacket) -> Result<(), Stopped> {
        let (handle, mut filter) = web_session();
        let mut notices = RefusalNotices::new(handle.network());
        screen(&handle, &mut filter, &mut notices, packet, Instant::now())
    }

    /// The reason `packet` is counted under when `web-1` sends it.
    fn screened(packet: &IpPacket) -> Result<(), DropReason> {
        stopped(packet).map_err(|stopped| stopped.reason)
    }

    #[test]
    fn a_packet_a_grant_permits_goes_on() {
        assert_eq!(screened(&packet(WEB, DB, TCP, 40_000, 5432)), Ok(()));
    }

    /// Each way a packet can fail is thrown away under its own reason, which
    /// is what makes the count say what is missing.
    #[test]
    fn a_refused_packet_is_thrown_away_under_the_reason_it_was_refused_for() {
        let elsewhere = Ipv4Addr::new(10, 0, 0, 5);
        for (refused, reason) in [
            (
                packet(BYSTANDER, DB, TCP, 40_000, 5432),
                DropReason::SpoofedSource,
            ),
            (
                packet(WEB, elsewhere, TCP, 40_000, 5432),
                DropReason::OutsideNetwork,
            ),
            (
                packet(WEB, BYSTANDER, TCP, 40_000, 5432),
                DropReason::NoBinding,
            ),
            (
                packet(WEB, DB, UDP, 40_000, 5432),
                DropReason::ProtocolNotPermitted,
            ),
            (
                packet(WEB, DB, TCP, 40_000, 5433),
                DropReason::PortNotPermitted,
            ),
            (packet(WEB, DB, UDP, 53, 40_000), DropReason::NoConversation),
        ] {
            assert_eq!(screened(&refused), Err(reason), "{refused:?}");
        }
    }

    /// The source is checked before the policy is asked anything, so a
    /// machine cannot borrow another's permissions by borrowing its address.
    #[test]
    fn a_spoofed_source_is_refused_even_where_the_real_owner_would_be_permitted() {
        let as_db = packet(DB, WEB, UDP, 40_000, 53);

        assert_eq!(screened(&as_db), Err(DropReason::SpoofedSource));
    }

    /// The names are an interface: dashboards and alerts are built on them.
    #[test]
    fn each_refusal_is_counted_under_the_name_its_reason_goes_by() {
        use std::collections::BTreeSet;

        use chord_common::Refusal;
        use metrics_util::debugging::DebuggingRecorder;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        // Local to this thread, so tests running beside this one record
        // nothing here.
        let _recording = ::metrics::set_default_local_recorder(&recorder);

        for refusal in [
            Refusal::Malformed,
            Refusal::OutsideNetwork,
            Refusal::NoBinding,
            Refusal::ProtocolNotPermitted,
            Refusal::PortNotPermitted,
            Refusal::NoConversation,
        ] {
            metrics::packet_dropped(DropReason::from(refusal));
        }

        let counted: BTreeSet<String> = snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _unit, _description, _value)| {
                let key = key.key();
                let reason = key.labels().next().map(|label| label.value().to_owned());
                format!("{}{{reason={}}}", key.name(), reason.unwrap_or_default())
            })
            .collect();
        let expected: BTreeSet<String> = [
            "malformed",
            "outside_network",
            "no_binding",
            "protocol_not_permitted",
            "port_not_permitted",
            "no_conversation",
        ]
        .iter()
        .map(|reason| format!("chord_relay_packets_dropped_total{{reason={reason}}}"))
        .collect();
        assert_eq!(counted, expected);
    }

    /// What the forwarder sends down the tunnel it also tells the filter, and
    /// that is what lets the node's answer out.
    #[test]
    fn an_answer_goes_on_once_what_it_answers_was_delivered() {
        let (handle, mut filter) = web_session();
        let mut notices = RefusalNotices::new(handle.network());
        let now = Instant::now();
        let answer = packet(WEB, DB, UDP, 53, 40_000);
        let unprompted = screen(&handle, &mut filter, &mut notices, &answer, now).unwrap_err();
        assert_eq!(unprompted.reason, DropReason::NoConversation);

        filter.note_delivered(&packet(DB, WEB, UDP, 40_000, 53), now);

        assert!(screen(&handle, &mut filter, &mut notices, &answer, now).is_ok());
    }

    /// Without this a refused connection waits until it times out, which
    /// looks the same as a network fault.
    #[test]
    fn a_node_whose_packet_is_refused_is_told_from_the_relays_own_address() {
        let relay = acme().gateway().as_ipv4();
        let refused = packet(WEB, DB, TCP, 40_000, 5433);

        let notice = stopped(&refused).unwrap_err().notice;

        assert_eq!(
            notice,
            icmp::administratively_prohibited(&refused, relay),
            "the notice says the packet was stopped on purpose, and quotes it"
        );
        assert_eq!(notice.map(|notice| notice.destination()), Some(WEB));
    }

    /// A notice goes to the address a packet names as its source. A packet
    /// naming somebody else's address must not have one sent there.
    #[test]
    fn nobody_is_told_about_a_packet_with_a_spoofed_source() {
        let as_bystander = stopped(&packet(BYSTANDER, DB, TCP, 40_000, 5432)).unwrap_err();

        assert_eq!(as_bystander.reason, DropReason::SpoofedSource);
        assert_eq!(as_bystander.notice, None);
    }

    /// How many is the business of `RefusalNotices`. Here it matters that a
    /// refusal past the limit is counted like any other.
    #[test]
    fn a_node_sending_refused_packets_without_pause_is_told_of_some_and_all_are_counted() {
        let (handle, mut filter) = web_session();
        let mut notices = RefusalNotices::new(handle.network());
        let now = Instant::now();
        let refused = packet(WEB, DB, TCP, 40_000, 5433);

        let outcomes: Vec<Stopped> = (0..100)
            .map(|_| screen(&handle, &mut filter, &mut notices, &refused, now).unwrap_err())
            .collect();

        assert!(
            outcomes
                .iter()
                .all(|stopped| stopped.reason == DropReason::PortNotPermitted)
        );
        let told = outcomes
            .iter()
            .filter(|stopped| stopped.notice.is_some())
            .count();
        assert!(
            0 < told && told < outcomes.len(),
            "told of {told} of {}",
            outcomes.len()
        );
    }

    /// A node may send from an address behind it only where its document
    /// says it fronts that address. Anywhere else it is pretending to be
    /// somebody it is not.
    #[test]
    fn a_node_sends_from_behind_it_only_where_its_document_fronts() {
        let (gateway, mut filter) = session_for(DB, db_fronting_for_web());
        let mut notices = RefusalNotices::new(gateway.network());
        let now = Instant::now();
        let mut screened = |packet: &IpPacket| {
            screen(&gateway, &mut filter, &mut notices, packet, now)
                .map_err(|stopped| stopped.reason)
        };

        assert_eq!(
            screened(&packet(BESIDE_IT, WEB, UDP, 53, 40_000)),
            Err(DropReason::SpoofedSource)
        );
        assert_eq!(
            screened(&packet(BEHIND_DB, WEB, UDP, 53, 40_000)),
            Err(DropReason::NoConversation),
            "an address it fronts is its own, and judged as an answer like any other"
        );

        let (web, mut web_filter) = web_session();
        let mut web_notices = RefusalNotices::new(acme());
        assert_eq!(
            screen(
                &web,
                &mut web_filter,
                &mut web_notices,
                &packet(BEHIND_DB, DB, UDP, 53, 40_000),
                now
            )
            .map_err(|stopped| stopped.reason),
            Err(DropReason::SpoofedSource),
            "an address behind another connector is not one this node may send from"
        );
    }

    /// An offer is routed as far as the node's document says it fronts, a
    /// range at a time, and the rest of it is ignored.
    #[test]
    fn an_offer_is_routed_only_where_the_document_fronts_it() {
        let policy = db_fronting_for_web();
        let offered = [
            Route::covering_range(range("10.0.5.0/24")),
            Route::covering_range(range("10.0.5.128/25")),
            Route::covering_range(range("10.0.0.0/16")),
            Route::covering_range(range("192.168.1.0/24")),
            Route::new(
                OverlayAddress::new(BEHIND_DB),
                OverlayAddress::new(BEHIND_DB),
                Some(chord_common::IpProtocol::Udp),
            ),
        ];

        assert_eq!(
            deliverable(&offered, &policy),
            Deliverable {
                ranges: vec![range("10.0.5.0/24"), range("10.0.5.128/25")],
                ignored: offered[2..].to_vec(),
            }
        );
        assert_eq!(
            deliverable(&offered, &ConnectorPolicy::none()),
            Deliverable {
                ranges: vec![],
                ignored: offered.to_vec(),
            },
            "a node fronting nothing is routed nothing, whatever it offers"
        );
    }
}
