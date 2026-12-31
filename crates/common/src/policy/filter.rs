//! Applying a connector's policy to its packets.
//!
//! A [`PacketFilter`] belongs to one connector. It is told two things: each
//! packet the connector sends, which it judges, and each packet delivered to
//! the connector, which it only notes. The relay holds one per session and
//! its judgement is the one that counts. The agent holds one for its own
//! machine, so that a packet which would be refused never leaves it.
//!
//! A packet the connector sends may pass for one of two reasons:
//!
//! ```text
//! it reaches     a grant in `may_reach` covers its destination, protocol and port
//! it answers     the destination is a machine allowed to call, the packet comes
//!                from the port that machine was allowed to reach, and it is an
//!                answer rather than a new conversation
//! ```
//!
//! How an answer is told from a new conversation depends on the protocol. TCP
//! marks the packet that opens a connection, so refusing that one is enough
//! and nothing need be remembered. UDP and ping mark nothing, so the filter
//! remembers which conversations were opened with its connector, and lets
//! back only what answers one of them.
//!
//! A connector may pass traffic on to a range of addresses behind it. A
//! packet sent from inside the overlay network is from the connector itself,
//! since the caller has checked its source; one sent from outside it is from
//! a machine behind the connector, and is judged as that machine's answer.
//! Which of the connector's addresses a conversation was opened with is part
//! of what is remembered, so an answer from one machine behind it cannot ride
//! a conversation opened with another.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;

use super::{AtDestination, ConnectorPolicy, Coverage};
use crate::icmp::IcmpMessage;
use crate::ip::{OverlayAddress, OverlayNetwork};
use crate::packet::{IpPacket, IpProtocol, Transport};
use crate::protocol::key_agreement::KeyAgreement;

/// How long a conversation that marks neither its start nor its end is
/// remembered after its last packet, in either direction. Long enough for an
/// answer that takes its time, short enough that a machine cannot go on
/// sending to another that stopped talking to it minutes ago.
pub const CONVERSATION_LIFETIME: Duration = Duration::from_secs(120);

/// The most conversations one filter remembers. A machine with more than
/// this open at once has its least recently used ones forgotten early, which
/// costs it the answers to those and nothing else.
const MOST_CONVERSATIONS: usize = 4096;

/// Why a packet was refused. A connector's log says it in these words, so
/// they are for the person whose packet it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Refusal {
    /// It is too short to hold the header its protocol says it has, or is a
    /// piece of a split packet placed to rewrite one.
    #[error("the packet is malformed")]
    Malformed,
    /// Its destination is not in the connector's own network, nor a
    /// connector in another that a grant names, nor behind a connector.
    #[error("that address is not in this network, and no permission leads to it")]
    OutsideNetwork,
    /// Nothing lets the connector reach that address at all.
    #[error("no permission lets this machine reach that address")]
    NoBinding,
    /// It may reach that address, but not with this protocol.
    #[error("a permission lets this machine reach that address, but not with this protocol")]
    ProtocolNotPermitted,
    /// It may reach that address with this protocol, but not on this port.
    #[error("a permission lets this machine reach that address, but not on this port")]
    PortNotPermitted,
    /// It has the shape of an answer to a machine allowed to call, but no
    /// conversation it answers is remembered: none was opened, or the last
    /// was too long ago.
    #[error("it looks like an answer, but nothing it answers is remembered")]
    NoConversation,
}

/// One connector's policy applied to its packets, with the memory of the
/// conversations opened with it.
///
/// Owned by whatever moves that connector's packets, and by nothing else: it
/// is told about packets in the order they pass, so it needs no lock.
#[derive(Debug)]
pub struct PacketFilter {
    network: OverlayNetwork,
    policy: Arc<ConnectorPolicy>,
    conversations: Conversations,
}

impl PacketFilter {
    /// A filter for the connector in `network` whose policy this is.
    pub fn new(network: OverlayNetwork, policy: Arc<ConnectorPolicy>) -> Self {
        Self {
            network,
            policy,
            conversations: Conversations::default(),
        }
    }

    /// Judges by `policy` in `network` from now on, as a newer configuration
    /// says, and keeps every conversation it remembers. Keeping them is safe:
    /// an answer must still have the shape of one under the policy in force,
    /// so none outlives the binding behind it.
    pub fn reconfigure(&mut self, network: OverlayNetwork, policy: Arc<ConnectorPolicy>) {
        self.network = network;
        self.policy = policy;
    }

    /// The policy the filter judges by: the newest it was given.
    pub fn policy(&self) -> &ConnectorPolicy {
        &self.policy
    }

    /// Judges a packet the connector sent. That its source is the connector's
    /// own address, or one behind it, is for the caller to have checked.
    ///
    /// The relay's own address needs no grant. A machine pings it to check
    /// its tunnel, and it is the relay that answers, not another machine.
    pub fn check_sent(&mut self, packet: &IpPacket, now: Instant) -> Result<(), Refusal> {
        let destination = OverlayAddress::new(packet.destination());
        if destination == self.network.gateway() {
            return Ok(());
        }
        // A connector in another network that a grant names is judged as
        // one in this network is. It is only ever answered: a grant into
        // another network is for a range there, never the connector itself.
        let to_a_connector =
            self.network.contains(destination) || self.policy.network_of(destination).is_some();
        if !to_a_connector && !self.policy.reaches_behind(packet.destination()) {
            return Err(Refusal::OutsideNetwork);
        }
        let transport = packet.transport().map_err(|_| Refusal::Malformed)?;
        let compared = Compared::from(transport);

        // A machine behind the connector only ever answers. A binding lets
        // the connector open conversations from its own address, never from
        // the network it passes traffic on to.
        let from_behind = !self.network.contains(OverlayAddress::new(packet.source()));
        if from_behind {
            return match self.answer(destination, packet.source(), transport, now) {
                Answers::Yes => Ok(()),
                Answers::NothingRemembered => Err(Refusal::NoConversation),
                Answers::No => Err(Refusal::NoBinding),
            };
        }

        let reaching = if to_a_connector {
            self.policy
                .reaching(destination, compared.protocol, compared.sent_to)
        } else {
            self.policy
                .reaching_behind(packet.destination(), compared.protocol, compared.sent_to)
        };
        let short_of_reaching = match reaching {
            Coverage::Covers => return Ok(()),
            Coverage::WrongPort => Refusal::PortNotPermitted,
            Coverage::WrongProtocol => Refusal::ProtocolNotPermitted,
            Coverage::NoGrant => Refusal::NoBinding,
        };
        // Nothing behind a connector opens a conversation with a machine in
        // the network, so a packet for behind one answers nothing.
        if !to_a_connector {
            return Err(short_of_reaching);
        }
        match self.answer(destination, packet.source(), transport, now) {
            Answers::Yes => Ok(()),
            Answers::NothingRemembered => Err(Refusal::NoConversation),
            Answers::No => Err(short_of_reaching),
        }
    }

    /// Whether `packet`, which the connector sent, is a message agreeing keys
    /// with another connector that it shares a permission with, whichever of
    /// the two may reach the other. Such a message needs no permission of its
    /// own: without it, nothing the two are permitted to send could be
    /// encrypted.
    ///
    /// Only the relay asks. What a program on the machine sends on the same
    /// protocol number is judged by [`Self::check_sent`] like any packet, on
    /// the machine itself. That the source is the connector's own address, or
    /// one behind it, is for the caller to have checked.
    pub fn carries_key_agreement(&self, packet: &IpPacket) -> bool {
        KeyAgreement::is_in(packet)
            && self.network.contains(OverlayAddress::new(packet.source()))
            && self
                .policy
                .has_a_grant_with(OverlayAddress::new(packet.destination()))
    }

    /// Told each packet delivered to the connector, so that its answer can
    /// be recognised when the connector sends it.
    ///
    /// Only a machine allowed to call starts a conversation, and only on
    /// what it was allowed to reach. Anything else delivered here is an
    /// answer to something the connector itself sent, and is not remembered.
    pub fn note_delivered(&mut self, packet: &IpPacket, now: Instant) {
        if KeyAgreement::is_in(packet) {
            return;
        }
        let caller = OverlayAddress::new(packet.source());
        let Ok(transport) = packet.transport() else {
            return;
        };
        let compared = Compared::from(transport);
        let at = self.at(packet.destination());
        let allowed_to_call =
            self.policy
                .reached_by(caller, at, compared.protocol, compared.sent_to)
                == Coverage::Covers;
        if !allowed_to_call {
            return;
        }
        let exchange = match transport {
            Transport::Udp {
                source_port,
                destination_port,
            } => Exchange::Udp {
                peer_port: source_port,
                own_port: destination_port,
            },
            Transport::Icmp(IcmpMessage::EchoRequest { identifier }) => {
                Exchange::Ping { identifier }
            }
            Transport::Other { protocol } => Exchange::Other { protocol },
            // TCP is told apart by its own flags, a later piece of a split
            // packet belongs to a conversation its first piece opened, and
            // no other ICMP message asks for an answer.
            Transport::Tcp { .. } | Transport::LaterFragment(_) | Transport::Icmp(_) => return,
        };
        self.conversations.remember(
            Conversation {
                peer: caller,
                own: packet.destination(),
                exchange,
            },
            now,
        );
    }

    /// Which of the connector's addresses `address` is: its own, if it is in
    /// the network, or else one behind it.
    fn at(&self, address: Ipv4Addr) -> AtDestination {
        if self.network.contains(OverlayAddress::new(address)) {
            AtDestination::Itself
        } else {
            AtDestination::Behind(address)
        }
    }

    /// Whether a packet the connector sent to `caller`, from `from`, its own
    /// address or one behind it, answers a conversation that machine was
    /// allowed to open.
    fn answer(
        &mut self,
        caller: OverlayAddress,
        from: Ipv4Addr,
        transport: Transport,
        now: Instant,
    ) -> Answers {
        // An answer comes *from* the port the caller was allowed to reach.
        let compared = Compared::from(transport);
        let has_the_shape_of_one =
            self.policy
                .reached_by(caller, self.at(from), compared.protocol, compared.sent_from)
                == Coverage::Covers;
        let remembered = |exchange| Conversation {
            peer: caller,
            own: from,
            exchange,
        };

        match transport {
            // A report that something could not be delivered answers no
            // conversation in particular, so its shape is not asked about.
            // It may go to any machine the connector has a grant with, in
            // either direction: that machine sent the packet being reported
            // on, and this is how its tools learn what became of it.
            Transport::Icmp(IcmpMessage::Error) => {
                if self.policy.has_a_grant_with(caller) {
                    Answers::Yes
                } else {
                    Answers::No
                }
            }
            _ if !has_the_shape_of_one => Answers::No,
            Transport::Tcp {
                opens_connection: true,
                ..
            }
            | Transport::Icmp(IcmpMessage::EchoRequest { .. } | IcmpMessage::Other) => Answers::No,
            // Every other TCP segment belongs to a connection the caller
            // opened, or to none, in which case the caller's machine discards
            // it. A later piece of a split packet is no use to anyone without
            // the first piece, which was judged in full.
            Transport::Tcp { .. } | Transport::LaterFragment(_) => Answers::Yes,
            Transport::Udp {
                source_port,
                destination_port,
            } => self.remembered(
                remembered(Exchange::Udp {
                    peer_port: destination_port,
                    own_port: source_port,
                }),
                now,
            ),
            Transport::Icmp(IcmpMessage::EchoReply { identifier }) => {
                self.remembered(remembered(Exchange::Ping { identifier }), now)
            }
            Transport::Other { protocol } => {
                self.remembered(remembered(Exchange::Other { protocol }), now)
            }
        }
    }

    fn remembered(&mut self, conversation: Conversation, now: Instant) -> Answers {
        if self.conversations.renew(conversation, now) {
            Answers::Yes
        } else {
            Answers::NothingRemembered
        }
    }
}

/// Whether a packet the connector sent answers a conversation a machine was
/// allowed to open with it.
enum Answers {
    Yes,
    /// It has the shape of an answer, and nothing it would answer is
    /// remembered.
    NothingRemembered,
    No,
}

/// What of a packet is compared with a grant: its protocol, and the port at
/// each end where it has ports.
struct Compared {
    protocol: IpProtocol,
    sent_from: Option<u16>,
    sent_to: Option<u16>,
}

impl From<Transport> for Compared {
    fn from(transport: Transport) -> Self {
        let without_ports = |protocol| Self {
            protocol,
            sent_from: None,
            sent_to: None,
        };
        match transport {
            Transport::Tcp {
                source_port,
                destination_port,
                ..
            } => Self {
                protocol: IpProtocol::Tcp,
                sent_from: Some(source_port),
                sent_to: Some(destination_port),
            },
            Transport::Udp {
                source_port,
                destination_port,
            } => Self {
                protocol: IpProtocol::Udp,
                sent_from: Some(source_port),
                sent_to: Some(destination_port),
            },
            Transport::Icmp(_) => without_ports(IpProtocol::Icmp),
            Transport::LaterFragment(protocol) => without_ports(protocol),
            Transport::Other { protocol } => without_ports(IpProtocol::Other(protocol)),
        }
    }
}

/// One conversation another machine opened with the connector, as much of it
/// as tells its answers from anything else: who opened it, with which of the
/// connector's addresses, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Conversation {
    peer: OverlayAddress,
    own: Ipv4Addr,
    exchange: Exchange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Exchange {
    Udp {
        peer_port: u16,
        own_port: u16,
    },
    Ping {
        identifier: u16,
    },
    /// A protocol with no ports to tell one conversation from another.
    Other {
        protocol: u8,
    },
}

/// The conversations a filter remembers, each with when it was last used.
///
/// They are kept in two halves, `recent` and `older`. Every so often `older`
/// is thrown away and `recent` takes its place. A conversation still in use
/// is put back in `recent` each time it is used, so only those nobody has
/// used since the last turn are lost. Forgetting is therefore one move of a
/// map, however many conversations there are: nothing is ever searched for
/// the oldest, which a machine opening conversations as fast as it can would
/// otherwise make the relay do for every packet.
#[derive(Debug, Default)]
struct Conversations {
    recent: HashMap<Conversation, Instant>,
    older: HashMap<Conversation, Instant>,
    /// When `recent` last took `older`'s place. `None` until the first
    /// conversation is remembered.
    turned_over: Option<Instant>,
}

impl Conversations {
    fn remember(&mut self, conversation: Conversation, now: Instant) {
        self.turn_over_if_due(now);
        self.recent.insert(conversation, now);
    }

    /// Whether `conversation` is remembered and was used within its lifetime.
    /// One that was has just been used again, so it is remembered afresh.
    fn renew(&mut self, conversation: Conversation, now: Instant) -> bool {
        let last_used = self
            .recent
            .get(&conversation)
            .or_else(|| self.older.get(&conversation));
        let alive = last_used.is_some_and(|last_used| {
            now.saturating_duration_since(*last_used) <= CONVERSATION_LIFETIME
        });
        if alive {
            self.remember(conversation, now);
        }
        alive
    }

    /// Throws `older` away and starts a new `recent`, once a lifetime has
    /// passed since the last turn or `recent` holds half of all that may be
    /// remembered. After a lifetime, everything in `older` has expired
    /// anyway. Before one, a turn forgets the least recently used half early,
    /// which is what keeps the two halves within [`MOST_CONVERSATIONS`].
    fn turn_over_if_due(&mut self, now: Instant) {
        let Some(turned_over) = self.turned_over else {
            // The first conversation: there is nothing yet to throw away.
            self.turned_over = Some(now);
            return;
        };
        let since_last_turn = now.saturating_duration_since(turned_over);
        if since_last_turn >= CONVERSATION_LIFETIME || self.recent.len() >= MOST_CONVERSATIONS / 2 {
            self.older = std::mem::take(&mut self.recent);
            self.turned_over = Some(now);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.recent.len() + self.older.len()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bytes::Bytes;

    use super::*;
    use crate::icmp;
    use crate::policy::{Grant, GrantProtocol, PortRange};
    use crate::protocol::key_agreement::KEY_AGREEMENT_PROTOCOL;

    const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
    const BYSTANDER: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 4);
    const RELAY: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);

    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const RST: u8 = 0x04;

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    fn grant(address: Ipv4Addr, protocol: GrantProtocol, ports: &[(u16, u16)]) -> Grant {
        let ports = ports
            .iter()
            .map(|(first, last)| PortRange::new(*first, *last).unwrap())
            .collect();
        Grant::new(OverlayAddress::new(address), protocol, ports).unwrap()
    }

    fn filter(may_reach: Vec<Grant>, reachable_by: Vec<Grant>) -> PacketFilter {
        PacketFilter::new(
            acme(),
            Arc::new(ConnectorPolicy::new(may_reach, reachable_by)),
        )
    }

    /// The two filters one binding makes: `web` may reach `protocol` on
    /// `ports` at `db`, and `db` may answer it.
    fn bound(protocol: GrantProtocol, ports: &[(u16, u16)]) -> (PacketFilter, PacketFilter) {
        (
            filter(vec![grant(DB, protocol, ports)], vec![]),
            filter(vec![], vec![grant(WEB, protocol, ports)]),
        )
    }

    /// An IPv4 packet carrying `payload`. `fragment` is the header's flags
    /// and fragment offset: zero for a whole packet.
    fn ipv4(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        fragment: u16,
        payload: &[u8],
    ) -> IpPacket {
        let total = 20 + payload.len();
        let mut bytes = vec![0u8; 20];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
        bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = protocol;
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        bytes.extend_from_slice(payload);
        IpPacket::parse(Bytes::from(bytes)).unwrap()
    }

    fn tcp(
        source: Ipv4Addr,
        source_port: u16,
        destination: Ipv4Addr,
        destination_port: u16,
        flags: u8,
    ) -> IpPacket {
        let mut segment = vec![0u8; 20];
        segment[0..2].copy_from_slice(&source_port.to_be_bytes());
        segment[2..4].copy_from_slice(&destination_port.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = flags;
        ipv4(source, destination, TCP, 0, &segment)
    }

    fn udp(
        source: Ipv4Addr,
        source_port: u16,
        destination: Ipv4Addr,
        destination_port: u16,
    ) -> IpPacket {
        let mut datagram = vec![0u8; 8];
        datagram[0..2].copy_from_slice(&source_port.to_be_bytes());
        datagram[2..4].copy_from_slice(&destination_port.to_be_bytes());
        datagram.extend_from_slice(b"query");
        ipv4(source, destination, UDP, 0, &datagram)
    }

    fn ping(source: Ipv4Addr, destination: Ipv4Addr, identifier: u16) -> IpPacket {
        icmp::echo_request(source, destination, identifier, 1, b"ping")
    }

    /// A report that something could not be delivered: ICMP type 3.
    fn unreachable(source: Ipv4Addr, destination: Ipv4Addr) -> IpPacket {
        ipv4(source, destination, 1, 0, &[3, 1, 0, 0, 0, 0, 0, 0])
    }

    /// A later piece of a split packet, starting `offset_units * 8` bytes in.
    fn later_fragment(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: u8,
        offset_units: u16,
    ) -> IpPacket {
        ipv4(source, destination, protocol, offset_units, &[0u8; 16])
    }

    fn start() -> Instant {
        Instant::now()
    }

    #[test]
    fn a_grant_permits_its_address_protocol_and_ports_and_nothing_beside_them() {
        let (mut web, _db) = bound(GrantProtocol::Tcp, &[(5432, 5432), (8000, 8099)]);
        let now = start();
        let to_db = |port, flags| tcp(WEB, 40_000, DB, port, flags);

        assert_eq!(web.check_sent(&to_db(5432, SYN), now), Ok(()));
        assert_eq!(web.check_sent(&to_db(5432, ACK), now), Ok(()));
        assert_eq!(web.check_sent(&to_db(8000, SYN), now), Ok(()));
        assert_eq!(web.check_sent(&to_db(8099, SYN), now), Ok(()));

        assert_eq!(
            web.check_sent(&to_db(5433, SYN), now),
            Err(Refusal::PortNotPermitted),
            "the next port"
        );
        assert_eq!(
            web.check_sent(&to_db(8100, SYN), now),
            Err(Refusal::PortNotPermitted),
            "the port after a range"
        );
        assert_eq!(
            web.check_sent(&udp(WEB, 40_000, DB, 5432), now),
            Err(Refusal::ProtocolNotPermitted),
            "another protocol on the same port"
        );
        assert_eq!(
            web.check_sent(&ping(WEB, DB, 7), now),
            Err(Refusal::ProtocolNotPermitted)
        );
        assert_eq!(
            web.check_sent(&tcp(WEB, 40_000, BYSTANDER, 5432, SYN), now),
            Err(Refusal::NoBinding),
            "the next address"
        );
    }

    /// A grant that names no ports is of every port of its protocol, and of
    /// nothing else; and the machine it lets call answers from whichever
    /// port was called.
    #[test]
    fn a_grant_with_no_ports_permits_every_port_of_its_protocol() {
        let (mut web, mut db) = bound(GrantProtocol::Tcp, &[]);
        let now = start();

        assert_eq!(web.check_sent(&tcp(WEB, 40_000, DB, 22, SYN), now), Ok(()));
        assert_eq!(
            web.check_sent(&tcp(WEB, 40_000, DB, 65_535, SYN), now),
            Ok(())
        );
        assert_eq!(
            web.check_sent(&udp(WEB, 40_000, DB, 53), now),
            Err(Refusal::ProtocolNotPermitted)
        );
        assert_eq!(db.check_sent(&tcp(DB, 22, WEB, 40_000, ACK), now), Ok(()));
        assert_eq!(
            db.check_sent(&tcp(DB, 22, WEB, 40_000, SYN), now),
            Err(Refusal::NoBinding),
            "still only an answer"
        );
    }

    #[test]
    fn a_connector_with_no_bindings_reaches_only_the_relays_own_address() {
        let mut nobody = filter(vec![], vec![]);
        let now = start();

        assert_eq!(nobody.check_sent(&ping(WEB, RELAY, 1), now), Ok(()));
        assert_eq!(
            nobody.check_sent(&ping(WEB, DB, 1), now),
            Err(Refusal::NoBinding)
        );
        assert_eq!(
            nobody.check_sent(&tcp(WEB, 40_000, DB, 22, SYN), now),
            Err(Refusal::NoBinding)
        );
    }

    #[test]
    fn a_destination_outside_the_connectors_network_is_refused_whatever_is_granted() {
        let (mut web, _db) = bound(GrantProtocol::Any, &[]);
        let elsewhere = Ipv4Addr::new(10, 0, 0, 5);

        assert_eq!(
            web.check_sent(&ping(WEB, elsewhere, 1), start()),
            Err(Refusal::OutsideNetwork)
        );
    }

    /// TCP by shape: the answering machine may send anything but the one
    /// segment that would open a connection of its own.
    #[test]
    fn a_tcp_answer_passes_and_an_opening_packet_the_other_way_does_not() {
        let (_web, mut db) = bound(GrantProtocol::Tcp, &[(5432, 5432)]);
        let now = start();
        let from_db = |port, flags| tcp(DB, port, WEB, 40_000, flags);

        assert_eq!(db.check_sent(&from_db(5432, SYN | ACK), now), Ok(()));
        assert_eq!(db.check_sent(&from_db(5432, ACK), now), Ok(()));
        assert_eq!(db.check_sent(&from_db(5432, RST), now), Ok(()));

        assert_eq!(
            db.check_sent(&from_db(5432, SYN), now),
            Err(Refusal::NoBinding),
            "db-1 may answer web-1, not connect to it"
        );
        assert_eq!(
            db.check_sent(&from_db(5433, ACK), now),
            Err(Refusal::NoBinding),
            "an answer comes from the port that was reached"
        );
        assert_eq!(
            db.check_sent(&tcp(DB, 5432, BYSTANDER, 40_000, ACK), now),
            Err(Refusal::NoBinding),
            "and goes to the machine that reached it"
        );
    }

    /// Nothing about TCP is remembered, so a connection carries on through a
    /// relay restart: a new filter judges its packets exactly as the old did.
    #[test]
    fn a_tcp_answer_needs_nothing_to_have_been_seen_first() {
        let (_web, mut db) = bound(GrantProtocol::Tcp, &[(5432, 5432)]);

        assert_eq!(
            db.check_sent(&tcp(DB, 5432, WEB, 40_000, ACK), start()),
            Ok(())
        );
    }

    #[test]
    fn a_udp_answer_passes_only_while_its_conversation_is_remembered() {
        let (_web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let now = start();
        let answer = udp(DB, 53, WEB, 40_000);

        assert_eq!(
            db.check_sent(&answer, now),
            Err(Refusal::NoConversation),
            "unprompted"
        );

        db.note_delivered(&udp(WEB, 40_000, DB, 53), now);
        assert_eq!(db.check_sent(&answer, now), Ok(()));
        assert_eq!(
            db.check_sent(&udp(DB, 53, WEB, 40_001), now),
            Err(Refusal::NoConversation),
            "to a port web-1 never called from"
        );
        assert_eq!(
            db.check_sent(&udp(DB, 54, WEB, 40_000), now),
            Err(Refusal::NoBinding),
            "from a port web-1 may not reach"
        );

        let after_a_lifetime = now + CONVERSATION_LIFETIME + Duration::from_secs(1);
        assert_eq!(
            db.check_sent(&answer, after_a_lifetime),
            Err(Refusal::NoConversation),
            "long after the last packet"
        );
    }

    /// A conversation lasts as long as it is used: each packet either way
    /// gives it a full lifetime more.
    #[test]
    fn a_conversation_in_use_is_not_forgotten() {
        let (_web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let most_of_a_lifetime = CONVERSATION_LIFETIME.saturating_sub(Duration::from_secs(1));
        let mut now = start();
        db.note_delivered(&udp(WEB, 40_000, DB, 53), now);

        for _ in 0..5 {
            now += most_of_a_lifetime;
            assert_eq!(db.check_sent(&udp(DB, 53, WEB, 40_000), now), Ok(()));
        }
        now += most_of_a_lifetime;
        db.note_delivered(&udp(WEB, 40_000, DB, 53), now);
        now += most_of_a_lifetime;
        assert_eq!(db.check_sent(&udp(DB, 53, WEB, 40_000), now), Ok(()));
    }

    /// Agreeing keys needs a permission between the two connectors and asks
    /// no more of it. It is for the connectors themselves, never for a host
    /// behind one, and it opens the way for nothing else.
    #[test]
    fn key_agreement_passes_only_between_connectors_with_a_permission() {
        let hello = |source, destination| {
            ipv4(
                source,
                destination,
                KEY_AGREEMENT_PROTOCOL.into(),
                0,
                b"hello",
            )
        };
        let (mut web, mut db) = bound(GrantProtocol::Tcp, &[(5432, 5432)]);
        assert!(web.carries_key_agreement(&hello(WEB, DB)));
        assert!(db.carries_key_agreement(&hello(DB, WEB)), "the other way");
        assert!(!web.carries_key_agreement(&hello(WEB, BYSTANDER)));
        assert!(!web.carries_key_agreement(&ping(WEB, DB, 1)));
        let an_envelope = hello(WEB, DB).envelope(b"sealed").unwrap();
        assert!(
            !web.carries_key_agreement(&an_envelope),
            "an envelope is judged by the grants"
        );

        let host = Ipv4Addr::new(10, 0, 5, 20);
        let behind = Grant::behind(
            OverlayAddress::new(DB),
            "10.0.5.0/24".parse().unwrap(),
            GrantProtocol::Any,
            vec![],
        )
        .unwrap();
        let web_past_db = filter(vec![behind], vec![]);
        assert!(web_past_db.carries_key_agreement(&hello(WEB, DB)));
        assert!(!web_past_db.carries_key_agreement(&hello(WEB, host)));
        let behind = Grant::behind(
            OverlayAddress::new(WEB),
            "10.0.5.0/24".parse().unwrap(),
            GrantProtocol::Any,
            vec![],
        )
        .unwrap();
        let db_fronting = filter(vec![], vec![behind]);
        assert!(db_fronting.carries_key_agreement(&hello(DB, WEB)));
        assert!(!db_fronting.carries_key_agreement(&hello(host, WEB)));

        // A program on the machine is still held to the grants, and a hello
        // delivered is no conversation for it to answer.
        let now = start();
        assert_eq!(
            web.check_sent(&hello(WEB, DB), now),
            Err(Refusal::ProtocolNotPermitted)
        );
        let (_, mut db_any) = bound(GrantProtocol::Any, &[]);
        db_any.note_delivered(&hello(WEB, DB), now);
        assert_eq!(
            db_any.check_sent(&hello(DB, WEB), now),
            Err(Refusal::NoConversation)
        );
        assert_eq!(db.check_sent(&hello(DB, WEB), now), Err(Refusal::NoBinding));
    }

    /// A newer policy takes effect at once, and what is remembered survives
    /// it: an answer still passes while its binding stands, and stops the
    /// moment it does not.
    #[test]
    fn a_new_policy_keeps_what_is_remembered_and_no_more_than_it_permits() {
        let (_web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let now = start();
        let answer = udp(DB, 53, WEB, 40_000);
        db.note_delivered(&udp(WEB, 40_000, DB, 53), now);

        let also_reaching_bystander = ConnectorPolicy::new(
            vec![grant(BYSTANDER, GrantProtocol::Any, &[])],
            vec![grant(WEB, GrantProtocol::Udp, &[(53, 53)])],
        );
        db.reconfigure(acme(), Arc::new(also_reaching_bystander));
        assert_eq!(db.check_sent(&answer, now), Ok(()), "still remembered");
        assert_eq!(
            db.check_sent(&ping(DB, BYSTANDER, 1), now),
            Ok(()),
            "a new grant counts at once"
        );

        db.reconfigure(acme(), Arc::new(ConnectorPolicy::none()));
        assert_eq!(
            db.check_sent(&answer, now),
            Err(Refusal::NoBinding),
            "remembered, but the binding behind it has gone"
        );
    }

    /// Only a machine allowed to call opens a conversation. A packet from
    /// anyone else, or to a port it may not reach, is not remembered, so it
    /// earns no answer.
    #[test]
    fn a_packet_that_was_not_allowed_to_call_starts_no_conversation() {
        let (_web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let now = start();

        db.note_delivered(&udp(BYSTANDER, 40_000, DB, 53), now);
        db.note_delivered(&udp(WEB, 40_000, DB, 54), now);

        assert_eq!(
            db.check_sent(&udp(DB, 53, BYSTANDER, 40_000), now),
            Err(Refusal::NoBinding)
        );
        assert_eq!(
            db.check_sent(&udp(DB, 54, WEB, 40_000), now),
            Err(Refusal::NoBinding)
        );
    }

    #[test]
    fn a_ping_is_answered_and_an_answer_to_no_ping_is_not() {
        let (mut web, mut db) = bound(GrantProtocol::Icmp, &[]);
        let now = start();
        let request = ping(WEB, DB, 7);
        let answer = icmp::echo_reply(&request).unwrap();

        assert_eq!(web.check_sent(&request, now), Ok(()));
        assert_eq!(
            db.check_sent(&answer, now),
            Err(Refusal::NoConversation),
            "nothing was asked"
        );

        db.note_delivered(&request, now);
        assert_eq!(db.check_sent(&answer, now), Ok(()));
        assert_eq!(
            db.check_sent(&icmp::echo_reply(&ping(WEB, DB, 8)).unwrap(), now),
            Err(Refusal::NoConversation),
            "an answer to a different ping"
        );
        assert_eq!(
            db.check_sent(&ping(DB, WEB, 7), now),
            Err(Refusal::NoBinding),
            "db-1 may answer web-1's ping, not ping it"
        );
    }

    /// A report that something could not be delivered goes back to whoever
    /// sent it, and to nobody the connector has nothing to do with.
    #[test]
    fn a_delivery_report_may_go_to_any_machine_the_connector_has_a_grant_with() {
        let (mut web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let now = start();

        assert_eq!(db.check_sent(&unreachable(DB, WEB), now), Ok(()));
        assert_eq!(web.check_sent(&unreachable(WEB, DB), now), Ok(()));
        assert_eq!(
            db.check_sent(&unreachable(DB, BYSTANDER), now),
            Err(Refusal::NoBinding)
        );
    }

    /// Only the first piece of a split packet has ports. A later piece is
    /// judged on its address and protocol, and is no use to whoever receives
    /// it without the first piece, which was judged in full.
    #[test]
    fn a_later_piece_of_a_split_packet_passes_where_its_address_and_protocol_are_granted() {
        let (mut web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let now = start();

        assert_eq!(
            web.check_sent(&later_fragment(WEB, DB, UDP, 3), now),
            Ok(())
        );
        assert_eq!(db.check_sent(&later_fragment(DB, WEB, UDP, 3), now), Ok(()));

        assert_eq!(
            web.check_sent(&later_fragment(WEB, DB, TCP, 3), now),
            Err(Refusal::ProtocolNotPermitted)
        );
        assert_eq!(
            web.check_sent(&later_fragment(WEB, BYSTANDER, UDP, 3), now),
            Err(Refusal::NoBinding)
        );
    }

    /// A piece placed inside the TCP header would replace the flags its
    /// first piece was judged on, turning an answer into a connection.
    #[test]
    fn a_piece_placed_to_rewrite_a_tcp_header_is_malformed() {
        let (mut web, mut db) = bound(GrantProtocol::Tcp, &[(5432, 5432)]);
        let now = start();

        for inside_the_header in [1, 2] {
            assert_eq!(
                db.check_sent(&later_fragment(DB, WEB, TCP, inside_the_header), now),
                Err(Refusal::Malformed)
            );
            assert_eq!(
                web.check_sent(&later_fragment(WEB, DB, TCP, inside_the_header), now),
                Err(Refusal::Malformed)
            );
        }
        assert_eq!(db.check_sent(&later_fragment(DB, WEB, TCP, 3), now), Ok(()));
    }

    #[test]
    fn a_packet_too_short_for_the_header_its_protocol_has_is_malformed() {
        let (mut web, _db) = bound(GrantProtocol::Any, &[]);
        let now = start();

        for (protocol, too_few) in [(TCP, 19), (UDP, 7), (1, 7)] {
            let truncated = ipv4(WEB, DB, protocol, 0, &vec![0u8; too_few]);
            assert_eq!(
                web.check_sent(&truncated, now),
                Err(Refusal::Malformed),
                "protocol {protocol} with {too_few} bytes"
            );
        }
    }

    /// `any` covers every protocol and every port, and its answers are told
    /// apart as each protocol's are.
    #[test]
    fn a_grant_of_any_protocol_covers_them_all() {
        let (mut web, mut db) = bound(GrantProtocol::Any, &[]);
        let now = start();
        let gre = |source, destination| ipv4(source, destination, 47, 0, &[0u8; 8]);

        assert_eq!(web.check_sent(&tcp(WEB, 40_000, DB, 22, SYN), now), Ok(()));
        assert_eq!(web.check_sent(&udp(WEB, 40_000, DB, 53), now), Ok(()));
        assert_eq!(web.check_sent(&ping(WEB, DB, 1), now), Ok(()));
        assert_eq!(web.check_sent(&gre(WEB, DB), now), Ok(()));

        assert_eq!(db.check_sent(&tcp(DB, 22, WEB, 40_000, ACK), now), Ok(()));
        assert_eq!(
            db.check_sent(&tcp(DB, 22, WEB, 40_000, SYN), now),
            Err(Refusal::NoBinding)
        );
        assert_eq!(
            db.check_sent(&gre(DB, WEB), now),
            Err(Refusal::NoConversation)
        );
        db.note_delivered(&gre(WEB, DB), now);
        assert_eq!(db.check_sent(&gre(DB, WEB), now), Ok(()));
    }

    /// Two bindings, one each way. What `web-1` sends `db-1` on a port it
    /// was not granted is still an answer if `db-1` asked.
    #[test]
    fn a_connector_bound_both_ways_may_reach_and_answer() {
        let mut web = filter(
            vec![grant(DB, GrantProtocol::Tcp, &[(5432, 5432)])],
            vec![grant(DB, GrantProtocol::Udp, &[(53, 53)])],
        );
        let now = start();

        assert_eq!(
            web.check_sent(&tcp(WEB, 40_000, DB, 5432, SYN), now),
            Ok(())
        );
        assert_eq!(
            web.check_sent(&udp(WEB, 53, DB, 40_000), now),
            Err(Refusal::NoConversation)
        );
        web.note_delivered(&udp(DB, 40_000, WEB, 53), now);
        assert_eq!(web.check_sent(&udp(WEB, 53, DB, 40_000), now), Ok(()));
    }

    /// A machine opening conversations as fast as it can costs the filter a
    /// bounded amount of memory, and loses only its least recently used.
    #[test]
    fn the_memory_of_conversations_is_bounded() {
        let (_web, mut db) = bound(GrantProtocol::Udp, &[(53, 53)]);
        let now = start();
        let ports = 10_000..20_000_u16;

        for port in ports.clone() {
            db.note_delivered(&udp(WEB, port, DB, 53), now);
        }

        assert!(
            db.conversations.len() <= MOST_CONVERSATIONS,
            "{} remembered",
            db.conversations.len()
        );
        assert_eq!(
            db.check_sent(&udp(DB, 53, WEB, ports.end - 1), now),
            Ok(()),
            "the newest is remembered"
        );
        assert_eq!(
            db.check_sent(&udp(DB, 53, WEB, ports.start), now),
            Err(Refusal::NoConversation),
            "the oldest is not"
        );
    }

    /// A database behind `db-1`, which runs no agent, and its neighbour.
    const BEHIND: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);
    const BESIDE_IT: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 21);

    fn grant_behind(
        range: &str,
        protocol: GrantProtocol,
        ports: &[(u16, u16)],
        peer: Ipv4Addr,
    ) -> Grant {
        let ports = ports
            .iter()
            .map(|(first, last)| PortRange::new(*first, *last).unwrap())
            .collect();
        Grant::behind(
            OverlayAddress::new(peer),
            range.parse().unwrap(),
            protocol,
            ports,
        )
        .unwrap()
    }

    /// The two filters a binding to a range behind `db-1` makes: `web` may
    /// reach the range through `db-1`, and `db-1` may let its answers out.
    fn bound_behind(
        range: &str,
        protocol: GrantProtocol,
        ports: &[(u16, u16)],
    ) -> (PacketFilter, PacketFilter) {
        (
            filter(vec![grant_behind(range, protocol, ports, DB)], vec![]),
            filter(vec![], vec![grant_behind(range, protocol, ports, WEB)]),
        )
    }

    #[test]
    fn a_grant_behind_a_connector_permits_its_range_protocol_and_ports() {
        let (mut web, _db) = bound_behind("10.0.0.0/16", GrantProtocol::Tcp, &[(5432, 5432)]);
        let now = start();

        assert_eq!(
            web.check_sent(&tcp(WEB, 40_000, BEHIND, 5432, SYN), now),
            Ok(())
        );
        assert_eq!(
            web.check_sent(&tcp(WEB, 40_000, BEHIND, 22, SYN), now),
            Err(Refusal::PortNotPermitted)
        );
        assert_eq!(
            web.check_sent(&udp(WEB, 40_000, BEHIND, 5432), now),
            Err(Refusal::ProtocolNotPermitted)
        );
        assert_eq!(
            web.check_sent(
                &tcp(WEB, 40_000, Ipv4Addr::new(192, 168, 1, 1), 5432, SYN),
                now
            ),
            Err(Refusal::OutsideNetwork),
            "nothing behind any connector is granted there"
        );
        assert_eq!(
            web.check_sent(&tcp(WEB, 40_000, DB, 5432, SYN), now),
            Err(Refusal::NoBinding),
            "reaching the range is not reaching the connector it is behind"
        );
    }

    /// The machine behind the connector answers from its own address, and
    /// only a conversation opened with that very address lets it.
    #[test]
    fn a_machine_behind_a_connector_answers_only_its_own_conversations() {
        let (mut web, mut db) = bound_behind("10.0.0.0/16", GrantProtocol::Udp, &[(53, 53)]);
        let now = start();

        let query = udp(WEB, 40_000, BEHIND, 53);
        assert_eq!(web.check_sent(&query, now), Ok(()));
        db.note_delivered(&query, now);

        assert_eq!(db.check_sent(&udp(BEHIND, 53, WEB, 40_000), now), Ok(()));
        assert_eq!(
            db.check_sent(&udp(BESIDE_IT, 53, WEB, 40_000), now),
            Err(Refusal::NoConversation),
            "its neighbour may not answer a question put to it"
        );
        assert_eq!(
            db.check_sent(&udp(DB, 53, WEB, 40_000), now),
            Err(Refusal::NoBinding),
            "nor may the connector, which was never asked"
        );
        assert_eq!(
            db.check_sent(&udp(BEHIND, 53, BYSTANDER, 40_000), now),
            Err(Refusal::NoBinding)
        );
    }

    #[test]
    fn an_answer_over_tcp_comes_from_behind_only_where_the_binding_reaches() {
        let (_web, mut db) = bound_behind("10.0.5.20/32", GrantProtocol::Tcp, &[(5432, 5432)]);
        let now = start();

        assert_eq!(
            db.check_sent(&tcp(BEHIND, 5432, WEB, 40_000, ACK), now),
            Ok(())
        );
        assert_eq!(
            db.check_sent(&tcp(BESIDE_IT, 5432, WEB, 40_000, ACK), now),
            Err(Refusal::NoBinding)
        );
        assert_eq!(
            db.check_sent(&tcp(BEHIND, 5432, WEB, 40_000, SYN), now),
            Err(Refusal::NoBinding),
            "a machine behind a connector opens nothing with the network"
        );
    }

    /// app-1, at `100.64.0.5` in the organization's own network, may reach
    /// TCP 5432 at `10.20.0.5` behind acme-gw in Acme's network. Each end
    /// judges the other as a peer, though it is in another network.
    #[test]
    fn a_grant_into_another_network_permits_its_range_and_the_answers_only() {
        const APP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
        const HOST: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 5);
        let own =
            OverlayNetwork::parse("8c3d1e5f-3a6b-4c7d-8e9f-0a1b2c3d4e5f", "100.64.0.0/24").unwrap();
        let postgres = |peer, network| {
            Grant::behind(
                OverlayAddress::new(peer),
                "10.20.0.5/32".parse().unwrap(),
                GrantProtocol::Tcp,
                vec![PortRange::new(5432, 5432).unwrap()],
            )
            .unwrap()
            .elsewhere(network)
        };
        let mut app = PacketFilter::new(
            own,
            Arc::new(ConnectorPolicy::new(vec![postgres(DB, acme())], vec![])),
        );
        let mut gw = PacketFilter::new(
            acme(),
            Arc::new(ConnectorPolicy::new(vec![], vec![postgres(APP, own)])),
        );
        let now = start();

        assert_eq!(
            app.check_sent(&tcp(APP, 40_000, HOST, 5432, SYN), now),
            Ok(())
        );
        assert_eq!(
            app.check_sent(&tcp(APP, 40_000, HOST, 22, SYN), now),
            Err(Refusal::PortNotPermitted)
        );
        assert_eq!(
            app.check_sent(
                &tcp(APP, 40_000, Ipv4Addr::new(10, 20, 0, 6), 5432, SYN),
                now
            ),
            Err(Refusal::OutsideNetwork)
        );
        assert_eq!(
            app.check_sent(&tcp(APP, 40_000, DB, 5432, SYN), now),
            Err(Refusal::NoBinding),
            "acme-gw itself is not reached, only what is behind it"
        );

        assert_eq!(
            gw.check_sent(&tcp(HOST, 5432, APP, 40_000, ACK), now),
            Ok(()),
            "the host answers app-1"
        );
        assert_eq!(
            gw.check_sent(&tcp(HOST, 5432, APP, 40_000, SYN), now),
            Err(Refusal::NoBinding),
            "the host does not open a connection to app-1"
        );
        assert_eq!(
            gw.check_sent(&tcp(DB, 40_000, APP, 22, SYN), now),
            Err(Refusal::NoBinding),
            "nor does acme-gw itself"
        );
    }

    /// A binding the connector holds is for the connector's own address. It
    /// gives nothing to the machines it passes traffic on to.
    #[test]
    fn what_a_connector_may_reach_is_not_reached_from_behind_it() {
        let mut db = filter(
            vec![grant(WEB, GrantProtocol::Any, &[])],
            vec![grant_behind("10.0.0.0/16", GrantProtocol::Any, &[], WEB)],
        );
        let now = start();

        assert_eq!(db.check_sent(&tcp(DB, 40_000, WEB, 22, SYN), now), Ok(()));
        assert_eq!(
            db.check_sent(&tcp(BEHIND, 40_000, WEB, 22, SYN), now),
            Err(Refusal::NoBinding)
        );
        assert_eq!(
            db.check_sent(&udp(BEHIND, 40_000, WEB, 53), now),
            Err(Refusal::NoConversation)
        );
    }

    /// Packets arrive from machines Chord does not control. Whatever they
    /// hold, the filter must answer, never panic.
    #[test]
    fn no_packet_makes_the_filter_panic() {
        let (mut web, mut db) = bound(GrantProtocol::Any, &[]);
        let now = start();

        for protocol in [1, TCP, UDP, 47] {
            for fragment in [0, 1, 2, 3, 0x2000, 0x2001, 0x1fff] {
                for payload_len in 0..40 {
                    for fill in [0x00, 0x08, 0x45, 0xff] {
                        let payload = vec![fill; payload_len];
                        let sent = ipv4(WEB, DB, protocol, fragment, &payload);
                        let _ = web.check_sent(&sent, now);
                        db.note_delivered(&sent, now);
                        let answered = ipv4(DB, WEB, protocol, fragment, &payload);
                        let _ = db.check_sent(&answered, now);
                    }
                }
            }
        }
    }
}
