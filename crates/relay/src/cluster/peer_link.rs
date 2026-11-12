//! The link that carries forwarded packets between relay processes.
//!
//! The directory in this module's sibling answers *which* relay serves an
//! address; this is how the packet's bytes get there. It is a plain UDP
//! socket, one datagram per packet, with a short header in front that says
//! which customer's network the packet is in.
//!
//! UDP rather than a connection-oriented transport because the overlay MTU
//! (1280 bytes) means a forwarded packet always fits one datagram, and because
//! the overlay promises no more than UDP does: a packet lost between relays is
//! handled by the machines at either end exactly as any lost packet is. TCP
//! would make one retransmission stall every other node's traffic on the same
//! link to redeliver a packet the overlay was happy to lose.
//!
//! No agent ever touches this socket and no agent knows it exists. Traffic on
//! it is unencrypted and unauthenticated, so relays must sit on a trusted
//! network (`docs/public/architecture.md`, on what a relay can see). This
//! module is the seam where that changes: nothing above it knows what the
//! link is made of.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use chord_common::{
    IpPacket, MAX_PACKET_SIZE, OverlayAddress, OverlayNetworkId, ScopedAddress, TransportError,
};
use tokio::net::UdpSocket;
use tracing::debug;

use crate::cluster::InstanceId;
use crate::metrics::{self, InvalidPeerDatagram, PeerDirection};

/// A packet on its way between two relays, and the customer's network it is
/// in.
///
/// A packet names its destination by number alone, and the same number can be
/// two machines in two customers' networks. The relay a node sent the packet
/// to knows which network that node is in; the relay delivering it does not,
/// unless it is told. Carrying the network with the packet is what lets the
/// receiving relay look in that network and no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedPacket {
    pub network: OverlayNetworkId,
    pub packet: IpPacket,
}

impl ForwardedPacket {
    /// Whom the packet is for: its destination, in its network.
    pub fn destination(&self) -> ScopedAddress {
        ScopedAddress {
            network: self.network,
            address: OverlayAddress::new(self.packet.destination()),
        }
    }
}

/// Every datagram on this link starts with these twenty-one bytes:
///
/// ```text
/// ┌──────────────┬─────────┬────────────┬────────────────────────┐
/// │ magic "CHRD" │ version │ network id │ IPv4 packet            │
/// │ 4 bytes      │ 1 byte  │ 16 bytes   │ raw, ≤ MAX_PACKET_SIZE │
/// └──────────────┴─────────┴────────────┴────────────────────────┘
/// ```
///
/// The magic is there so a datagram that is not one of ours — a port scanner,
/// somebody's `--peer-advertise` pointing at the wrong box — is rejected with
/// a clear log line instead of being parsed as an IP packet.
///
/// This is a format we invented rather than one an RFC defines, and no agent
/// will ever see it, so it lives here rather than in `common/protocol.rs`,
/// and nothing outside this module knows its shape.
const MAGIC: [u8; 4] = *b"CHRD";

/// Version 1 had no network id. A relay still sending it is refused here, one
/// datagram at a time, which is why a cluster's relays are upgraded together.
const VERSION: u8 = 2;
const HEADER_LEN: usize = MAGIC.len() + 1 + OverlayNetworkId::BYTE_LEN;

#[derive(Debug)]
pub struct PeerLink {
    /// One socket serves every peer: UDP is connectionless, so the
    /// destination is named per datagram and there is nothing per-peer to
    /// keep.
    socket: UdpSocket,

    /// What other relays send to, which is also this relay's identity in the
    /// cluster.
    instance: InstanceId,
}

impl PeerLink {
    /// Binds the socket other relays will send forwarded packets to.
    ///
    /// The two addresses are different things. `listen` is what this process
    /// binds locally and is usually `0.0.0.0:7777`. `advertise` is what peers
    /// must send to, so it has to be an address they can reach — nobody can
    /// send a packet to `0.0.0.0`.
    pub async fn bind(
        listen: SocketAddr,
        advertise: SocketAddr,
    ) -> Result<Arc<Self>, TransportError> {
        let socket = UdpSocket::bind(listen)
            .await
            .map_err(|source| TransportError::Bind {
                address: listen.to_string(),
                source,
            })?;

        Ok(Arc::new(Self {
            socket,
            instance: InstanceId::new(advertise),
        }))
    }

    /// Which relay this is, as its peers address it.
    pub fn instance(&self) -> InstanceId {
        self.instance
    }

    /// The address actually bound, which differs from the configured one when
    /// the port was left to the operating system.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.socket.local_addr().map_err(TransportError::Interface)
    }

    /// A link on a loopback port the operating system picks, advertising
    /// exactly where it listens.
    ///
    /// Tests elsewhere in this crate need two relays that can genuinely reach
    /// each other, which `bind` cannot give them: the advertised address has
    /// to be known before the socket exists, and a port chosen by the
    /// operating system is not known until afterwards.
    #[cfg(test)]
    pub(crate) async fn loopback() -> Arc<Self> {
        let socket = UdpSocket::bind::<SocketAddr>("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let instance = InstanceId::new(socket.local_addr().unwrap());
        Arc::new(Self { socket, instance })
    }

    /// Sends one packet to another relay: one datagram, no acknowledgement,
    /// no ordering. The overlay promises no more than that either.
    pub async fn send(
        &self,
        to: InstanceId,
        forwarded: &ForwardedPacket,
    ) -> Result<(), TransportError> {
        self.socket
            .send_to(&encode(forwarded), to.peer_address())
            .await
            .map_err(|error| TransportError::Send(error.to_string()))?;
        metrics::peer_datagram(PeerDirection::Sent);
        Ok(())
    }

    /// Waits for the next packet a peer relay sent us.
    ///
    /// Anything that is not one of our datagrams is dropped and the wait
    /// resumes, so a caller only ever sees packets it can act on. This socket
    /// faces the network and will be sent junk, so nothing in this path may
    /// panic: every field is checked before it is used, and `IpPacket::parse`
    /// already refuses malformed input without panicking.
    ///
    /// Only a failure of the socket itself is an error worth returning.
    pub async fn recv(&self) -> Result<ForwardedPacket, TransportError> {
        let mut buffer = vec![0_u8; HEADER_LEN + MAX_PACKET_SIZE];
        loop {
            let (len, from) = self
                .socket
                .recv_from(&mut buffer)
                .await
                .map_err(|error| TransportError::Receive(error.to_string()))?;

            match decode(&buffer[..len]) {
                Ok(forwarded) => {
                    metrics::peer_datagram(PeerDirection::Received);
                    return Ok(forwarded);
                }
                Err(rejected) => {
                    debug!(%from, len, reason = rejected.describe(), "dropped datagram on the peer link");
                    metrics::peer_datagram_invalid(rejected.into());
                }
            }
        }
    }
}

/// Why a datagram that arrived on the peer port is not one of ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rejected {
    TooShort,
    BadMagic,
    BadVersion,
    NotAnIpPacket,
}

impl Rejected {
    fn describe(self) -> &'static str {
        match self {
            Self::TooShort => "shorter than the peer-link header",
            Self::BadMagic => "not a peer-link datagram",
            Self::BadVersion => "unsupported peer-link version",
            Self::NotAnIpPacket => "not a valid IPv4 packet",
        }
    }
}

/// Spelled out rather than shared: the reasons belong to this link's wire
/// format, which milestone 15 replaces, and the metric's label values must not
/// change just because this enum does.
impl From<Rejected> for InvalidPeerDatagram {
    fn from(rejected: Rejected) -> Self {
        match rejected {
            Rejected::TooShort => Self::TooShort,
            Rejected::BadMagic => Self::BadMagic,
            Rejected::BadVersion => Self::BadVersion,
            Rejected::NotAnIpPacket => Self::Unparseable,
        }
    }
}

/// Writes one packet as the datagram that carries it.
fn encode(forwarded: &ForwardedPacket) -> Vec<u8> {
    let mut datagram = Vec::with_capacity(HEADER_LEN + forwarded.packet.len());
    datagram.extend_from_slice(&MAGIC);
    datagram.push(VERSION);
    datagram.extend_from_slice(&forwarded.network.to_bytes());
    datagram.extend_from_slice(forwarded.packet.as_bytes());
    datagram
}

/// Reads one datagram, or says why it is not one of ours.
///
/// Each field is checked before the next is read, so a datagram is refused
/// for the first thing wrong with it: somebody else's protocol is not ours
/// however long it is, and an older relay's datagram is an unsupported
/// version rather than a short one.
fn decode(datagram: &[u8]) -> Result<ForwardedPacket, Rejected> {
    let (magic, rest) = datagram
        .split_at_checked(MAGIC.len())
        .ok_or(Rejected::TooShort)?;
    if magic != MAGIC {
        return Err(Rejected::BadMagic);
    }
    let (version, rest) = rest.split_first().ok_or(Rejected::TooShort)?;
    if *version != VERSION {
        return Err(Rejected::BadVersion);
    }
    let (network, payload) = rest
        .split_first_chunk::<{ OverlayNetworkId::BYTE_LEN }>()
        .ok_or(Rejected::TooShort)?;

    let packet =
        IpPacket::parse(Bytes::copy_from_slice(payload)).map_err(|_| Rejected::NotAnIpPacket)?;
    Ok(ForwardedPacket {
        network: OverlayNetworkId::from_bytes(*network),
        packet,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use chord_common::icmp;
    use tokio::time::timeout;

    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    fn acme() -> OverlayNetworkId {
        OverlayNetworkId::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20").unwrap()
    }

    /// A ping between two of Acme's machines, as one relay hands it to another.
    fn ping(sequence: u16) -> ForwardedPacket {
        ForwardedPacket {
            network: acme(),
            packet: icmp::echo_request(
                "100.96.0.2".parse().unwrap(),
                "100.96.0.3".parse().unwrap(),
                1,
                sequence,
                b"peer link",
            ),
        }
    }

    #[tokio::test]
    async fn a_packet_crosses_between_two_relays() {
        let sender = PeerLink::loopback().await;
        let receiver = PeerLink::loopback().await;

        let forwarded = ping(1);
        sender.send(receiver.instance(), &forwarded).await.unwrap();

        let arrived = timeout(TEST_TIMEOUT, receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            arrived.packet.as_bytes(),
            forwarded.packet.as_bytes(),
            "a forwarded packet must arrive byte for byte"
        );
        assert_eq!(
            arrived.network,
            acme(),
            "and say which customer's network it is in"
        );
        assert_eq!(
            arrived.destination().to_string(),
            format!("100.96.0.3 in {}", acme())
        );
    }

    /// The socket is on the network, so it will be sent things that are not
    /// ours. None of them may stop it carrying the next real packet.
    #[tokio::test]
    async fn junk_is_dropped_without_disturbing_the_next_packet() {
        let sender = PeerLink::loopback().await;
        let receiver = PeerLink::loopback().await;
        let target = receiver.instance().peer_address();

        let junk: [&[u8]; 5] = [
            b"",                           // empty datagram
            b"EV",                         // shorter than the magic
            b"HTTP/1.1 200 OK\r\n",        // somebody else's protocol
            b"CHRD\x09still-not-a-packet", // our magic, a version we do not speak
            b"CHRD\x02acme",               // our version, cut off inside the network id
        ];
        for datagram in junk {
            sender.socket.send_to(datagram, target).await.unwrap();
        }
        // Our header, but the payload is not an IPv4 packet.
        let mut malformed = encode(&ping(0));
        malformed.truncate(HEADER_LEN + 8);
        sender.socket.send_to(&malformed, target).await.unwrap();

        let forwarded = ping(2);
        sender.send(receiver.instance(), &forwarded).await.unwrap();

        let arrived = timeout(TEST_TIMEOUT, receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(icmp::echo_identity(&arrived.packet), Some((1, 2)));
    }

    #[test]
    fn a_datagram_is_refused_for_the_first_thing_wrong_with_it() {
        let genuine = encode(&ping(1));
        assert_eq!(decode(&genuine), Ok(ping(1)));

        assert_eq!(decode(b"EV"), Err(Rejected::TooShort));
        assert_eq!(
            decode(b"HTTP/1.1 200 OK\r\n"),
            Err(Rejected::BadMagic),
            "somebody else's protocol, though shorter than our header"
        );
        assert_eq!(
            decode(&genuine[..HEADER_LEN - 1]),
            Err(Rejected::TooShort),
            "cut off inside the network id"
        );
        assert_eq!(
            decode(&genuine[..HEADER_LEN + 8]),
            Err(Rejected::NotAnIpPacket)
        );
    }

    /// A relay from before packets named their network sends the packet
    /// straight after the version. Delivering it would mean guessing whose it
    /// is, so it is refused.
    #[test]
    fn a_datagram_from_before_packets_named_their_network_is_refused() {
        let mut version_one = Vec::from(MAGIC);
        version_one.push(1);
        version_one.extend_from_slice(ping(1).packet.as_bytes());

        assert_eq!(decode(&version_one), Err(Rejected::BadVersion));
    }
}
