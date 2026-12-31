//! A parsed IPv4 packet.
//!
//! Every layer of the system passes packets around, so the header fields the
//! system cares about (source, destination, protocol) are parsed once here and
//! the raw bytes are kept alongside for forwarding unchanged. Parsing is the
//! only place that inspects byte offsets; nothing else should index into the
//! header.
//!
//! [`IpPacket::transport`] reads a little further, for whoever decides
//! whether a packet may pass: which ports it runs between, and whether it
//! opens a connection. That is as far as anything looks. What an application
//! sent is never read.
//!
//! What an encrypted packet looks like from outside is in [`envelope`].

mod envelope;

use std::fmt;
use std::net::Ipv4Addr;

use bytes::Bytes;

use crate::error::PacketError;
use crate::icmp::{self, IcmpMessage};
use crate::ip::OverlayAddress;

pub use envelope::{INTERFACE_MTU, SEALING_OVERHEAD};

/// Largest packet the system accepts anywhere, matching a standard Ethernet
/// MTU. Anything larger from a peer is rejected before parsing.
pub const MAX_PACKET_SIZE: usize = 1500;

/// MTU of the overlay: the largest packet that fits in one HTTP Datagram.
///
/// QUIC datagrams must fit in a single UDP payload, which quiche caps at
/// 1350 bytes, minus QUIC and HTTP/3 framing. 1280 leaves comfortable margin
/// and matches the IPv6 minimum MTU, which applications already tolerate.
/// A connector's machine is told a smaller one, [`INTERFACE_MTU`], because
/// encrypting a packet makes it longer.
pub const OVERLAY_MTU: usize = 1280;

/// Length of an IPv4 header with no options.
const MIN_IPV4_HEADER_LEN: usize = 20;
/// The time to live of a packet built here.
pub(crate) const DEFAULT_TTL: u8 = 64;

/// IPv4 says where a piece of a split packet belongs in units of eight bytes.
const FRAGMENT_OFFSET_UNIT: usize = 8;
const MORE_FRAGMENTS: u16 = 0x2000;
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

/// Length of a TCP header with no options. Its flags are inside it.
const MIN_TCP_HEADER_LEN: usize = 20;
const TCP_FLAGS_OFFSET: usize = 13;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

const UDP_HEADER_LEN: usize = 8;

/// The transport protocol named in the IPv4 header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpProtocol {
    Icmp,
    Tcp,
    Udp,
    Other(u8),
}

impl From<u8> for IpProtocol {
    fn from(number: u8) -> Self {
        match number {
            1 => Self::Icmp,
            6 => Self::Tcp,
            17 => Self::Udp,
            other => Self::Other(other),
        }
    }
}

impl From<IpProtocol> for u8 {
    fn from(protocol: IpProtocol) -> Self {
        match protocol {
            IpProtocol::Icmp => 1,
            IpProtocol::Tcp => 6,
            IpProtocol::Udp => 17,
            IpProtocol::Other(number) => number,
        }
    }
}

impl fmt::Display for IpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Icmp => write!(f, "icmp"),
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
            Self::Other(number) => write!(f, "proto-{number}"),
        }
    }
}

/// What a packet carries above IP, as far as deciding whether it may pass
/// needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp {
        source_port: u16,
        destination_port: u16,
        /// True for the one segment that asks to open a connection. Every
        /// other segment belongs to a connection someone already opened, or
        /// to none.
        opens_connection: bool,
    },
    Udp {
        source_port: u16,
        destination_port: u16,
    },
    Icmp(IcmpMessage),
    /// A later piece of a packet that was split in transit. Only the first
    /// piece carries the ports, so this says no more than whose protocol the
    /// pieces belong to.
    LaterFragment(IpProtocol),
    /// A protocol this system reads nothing further of.
    Other {
        protocol: u8,
    },
}

/// A complete, validated IPv4 packet.
///
/// Constructing one through [`IpPacket::parse`] guarantees the header is
/// well-formed and the length fields are consistent, so downstream code can
/// read the addresses without further checks.
#[derive(Clone, PartialEq, Eq)]
pub struct IpPacket {
    bytes: Bytes,
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: IpProtocol,
}

impl IpPacket {
    /// Builds a packet of `protocol` around `payload`, with no IP options.
    pub fn between(
        source: Ipv4Addr,
        destination: Ipv4Addr,
        protocol: IpProtocol,
        payload: &[u8],
    ) -> Result<Self, PacketError> {
        let len = MIN_IPV4_HEADER_LEN + payload.len();
        let declared = u16::try_from(len).map_err(|_| PacketError::TooLarge {
            len,
            max: MAX_PACKET_SIZE,
        })?;
        let mut bytes = Vec::with_capacity(len);
        bytes.extend_from_slice(&[0x45, 0x00]);
        bytes.extend_from_slice(&declared.to_be_bytes());
        bytes.extend_from_slice(&[0x00, 0x00, 0x40, 0x00]); // identification 0, don't fragment
        bytes.extend_from_slice(&[DEFAULT_TTL, protocol.into(), 0x00, 0x00]);
        bytes.extend_from_slice(&source.octets());
        bytes.extend_from_slice(&destination.octets());
        write_checksum(&mut bytes, 10);
        bytes.extend_from_slice(payload);
        Self::parse(Bytes::from(bytes))
    }

    /// Validates `bytes` as an IPv4 packet. Never panics on malformed input.
    pub fn parse(bytes: Bytes) -> Result<Self, PacketError> {
        let len = bytes.len();
        if len < MIN_IPV4_HEADER_LEN {
            return Err(PacketError::TooShort {
                len,
                min: MIN_IPV4_HEADER_LEN,
            });
        }
        if len > MAX_PACKET_SIZE {
            return Err(PacketError::TooLarge {
                len,
                max: MAX_PACKET_SIZE,
            });
        }

        let version = bytes[0] >> 4;
        if version != 4 {
            return Err(PacketError::UnsupportedVersion { version });
        }

        let ihl = bytes[0] & 0x0f;
        if ihl < 5 {
            return Err(PacketError::InvalidHeaderLength { ihl });
        }

        // The total length field is authoritative for the packet size. A
        // mismatch means either truncation or trailing garbage, and forwarding
        // either would let a peer inject bytes the kernel never intended.
        let declared = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if declared != len {
            return Err(PacketError::LengthMismatch {
                declared,
                actual: len,
            });
        }

        Ok(Self {
            source: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]),
            destination: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
            protocol: IpProtocol::from(bytes[9]),
            bytes,
        })
    }

    pub fn source(&self) -> Ipv4Addr {
        self.source
    }

    pub fn destination(&self) -> Ipv4Addr {
        self.destination
    }

    pub fn protocol(&self) -> IpProtocol {
        self.protocol
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// True if this packet is one piece of a larger fragmented packet
    /// (either the more-fragments flag is set or the offset is non-zero).
    pub fn is_fragment(&self) -> bool {
        self.flags_and_fragment_offset() & MORE_FRAGMENTS != 0 || self.fragment_offset() != 0
    }

    /// How many bytes into the packet it was split from this piece begins.
    /// Zero for a whole packet, and for the first piece of a split one.
    fn fragment_offset(&self) -> usize {
        usize::from(self.flags_and_fragment_offset() & FRAGMENT_OFFSET_MASK) * FRAGMENT_OFFSET_UNIT
    }

    fn flags_and_fragment_offset(&self) -> u16 {
        u16::from_be_bytes([self.bytes[6], self.bytes[7]])
    }

    /// What the packet carries above IP. Never panics on malformed input.
    ///
    /// A packet too short to hold the header its protocol says it has is an
    /// error, not something to guess at: whoever is deciding whether it may
    /// pass has nothing to decide on.
    pub fn transport(&self) -> Result<Transport, PacketError> {
        let offset = self.fragment_offset();
        if offset != 0 {
            // Whoever receives the pieces puts them back together, and a
            // piece that lands inside the TCP header would replace the flags
            // the first piece was judged on: a harmless-looking segment could
            // be turned into one that opens a connection. Such a piece has no
            // honest use, so it is not a packet.
            if self.protocol == IpProtocol::Tcp && offset < MIN_TCP_HEADER_LEN {
                return Err(PacketError::FragmentInsideHeader { offset });
            }
            return Ok(Transport::LaterFragment(self.protocol));
        }

        let payload = self.payload();
        let truncated = |needed| PacketError::TruncatedHeader {
            protocol: self.protocol,
            len: payload.len(),
            needed,
        };
        let port_at = |at: usize| u16::from_be_bytes([payload[at], payload[at + 1]]);
        match self.protocol {
            IpProtocol::Tcp => {
                if payload.len() < MIN_TCP_HEADER_LEN {
                    return Err(truncated(MIN_TCP_HEADER_LEN));
                }
                let flags = payload[TCP_FLAGS_OFFSET];
                Ok(Transport::Tcp {
                    source_port: port_at(0),
                    destination_port: port_at(2),
                    opens_connection: flags & TCP_SYN != 0 && flags & TCP_ACK == 0,
                })
            }
            IpProtocol::Udp => {
                if payload.len() < UDP_HEADER_LEN {
                    return Err(truncated(UDP_HEADER_LEN));
                }
                Ok(Transport::Udp {
                    source_port: port_at(0),
                    destination_port: port_at(2),
                })
            }
            IpProtocol::Icmp => icmp::classify(payload)
                .map(Transport::Icmp)
                .ok_or_else(|| truncated(icmp::HEADER_LEN)),
            IpProtocol::Other(protocol) => Ok(Transport::Other { protocol }),
        }
    }

    /// Length of the IPv4 header including options.
    pub fn header_len(&self) -> usize {
        usize::from(self.bytes[0] & 0x0f) * 4
    }

    /// The transport payload after the IPv4 header. Empty if the header
    /// length field claims more bytes than the packet has.
    pub fn payload(&self) -> &[u8] {
        self.bytes.get(self.header_len()..).unwrap_or(&[])
    }

    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }

    /// Rejects the packet unless its source is exactly `assigned`. The relay
    /// applies this to every packet a session sends so one node can never
    /// impersonate another.
    pub fn require_source(&self, assigned: OverlayAddress) -> Result<(), PacketError> {
        if self.source == assigned.as_ipv4() {
            Ok(())
        } else {
            Err(PacketError::SpoofedSource {
                packet_source: self.source,
                assigned: assigned.as_ipv4(),
            })
        }
    }
}

/// Computes the Internet checksum (RFC 1071) over `bytes` and stores it at
/// `offset`, treating the checksum field as zero during the computation.
pub(crate) fn write_checksum(bytes: &mut [u8], offset: usize) {
    bytes[offset] = 0;
    bytes[offset + 1] = 0;

    let mut sum: u32 = 0;
    for chunk in bytes.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // After folding, `sum` fits in 16 bits by construction.
    let checksum = !u16::try_from(sum).unwrap_or(u16::MAX);
    bytes[offset..offset + 2].copy_from_slice(&checksum.to_be_bytes());
}

impl fmt::Debug for IpPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IpPacket")
            .field("src", &self.source)
            .field("dst", &self.destination)
            .field("protocol", &self.protocol)
            .field("len", &self.bytes.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal IPv4 packet with `payload_len` bytes of zero payload.
    fn ipv4_packet(
        source: [u8; 4],
        destination: [u8; 4],
        protocol: u8,
        payload_len: usize,
    ) -> Vec<u8> {
        let total_len = MIN_IPV4_HEADER_LEN + payload_len;
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&u16::try_from(total_len).unwrap().to_be_bytes());
        packet[8] = 64;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet
    }

    #[test]
    fn parses_addresses_and_protocol() {
        let bytes = ipv4_packet([100, 96, 0, 2], [100, 96, 0, 3], 1, 64);
        let packet = IpPacket::parse(Bytes::from(bytes)).unwrap();

        assert_eq!(packet.source(), Ipv4Addr::new(100, 96, 0, 2));
        assert_eq!(packet.destination(), Ipv4Addr::new(100, 96, 0, 3));
        assert_eq!(packet.protocol(), IpProtocol::Icmp);
        assert_eq!(packet.len(), 84);
    }

    #[test]
    fn rejects_short_packets() {
        let result = IpPacket::parse(Bytes::from_static(&[0x45; 19]));
        assert_eq!(result, Err(PacketError::TooShort { len: 19, min: 20 }));
    }

    #[test]
    fn rejects_oversized_packets() {
        let bytes = vec![0x45u8; MAX_PACKET_SIZE + 1];
        let result = IpPacket::parse(Bytes::from(bytes));
        assert_eq!(
            result,
            Err(PacketError::TooLarge {
                len: 1501,
                max: 1500
            })
        );
    }

    #[test]
    fn rejects_ipv6() {
        let mut bytes = ipv4_packet([1, 1, 1, 1], [2, 2, 2, 2], 6, 0);
        bytes[0] = 0x60;
        let result = IpPacket::parse(Bytes::from(bytes));
        assert_eq!(result, Err(PacketError::UnsupportedVersion { version: 6 }));
    }

    #[test]
    fn rejects_invalid_header_length() {
        let mut bytes = ipv4_packet([1, 1, 1, 1], [2, 2, 2, 2], 6, 0);
        bytes[0] = 0x44;
        let result = IpPacket::parse(Bytes::from(bytes));
        assert_eq!(result, Err(PacketError::InvalidHeaderLength { ihl: 4 }));
    }

    #[test]
    fn rejects_total_length_mismatch() {
        let mut bytes = ipv4_packet([1, 1, 1, 1], [2, 2, 2, 2], 17, 10);
        bytes[3] = 20;
        let result = IpPacket::parse(Bytes::from(bytes));
        assert_eq!(
            result,
            Err(PacketError::LengthMismatch {
                declared: 20,
                actual: 30
            })
        );
    }

    #[test]
    fn detects_fragments() {
        let mut bytes = ipv4_packet([1, 1, 1, 1], [2, 2, 2, 2], 1, 8);
        assert!(
            !IpPacket::parse(Bytes::from(bytes.clone()))
                .unwrap()
                .is_fragment()
        );

        bytes[6] = 0x20; // more fragments
        assert!(
            IpPacket::parse(Bytes::from(bytes.clone()))
                .unwrap()
                .is_fragment()
        );

        bytes[6] = 0x00;
        bytes[7] = 0x05; // offset 5
        assert!(IpPacket::parse(Bytes::from(bytes)).unwrap().is_fragment());
    }

    #[test]
    fn detects_spoofed_source() {
        let bytes = ipv4_packet([100, 96, 0, 9], [100, 96, 0, 3], 6, 0);
        let packet = IpPacket::parse(Bytes::from(bytes)).unwrap();
        let assigned = OverlayAddress(Ipv4Addr::new(100, 96, 0, 2));

        assert_eq!(
            packet.require_source(assigned),
            Err(PacketError::SpoofedSource {
                packet_source: Ipv4Addr::new(100, 96, 0, 9),
                assigned: Ipv4Addr::new(100, 96, 0, 2),
            })
        );
        assert_eq!(
            packet.require_source(OverlayAddress(Ipv4Addr::new(100, 96, 0, 9))),
            Ok(())
        );
    }

    /// A packet of `protocol` whose bytes after the IP header are `payload`,
    /// with `fragment` as the header's flags and fragment offset.
    fn carrying(protocol: u8, fragment: u16, payload: &[u8]) -> IpPacket {
        let mut bytes = ipv4_packet([100, 96, 0, 2], [100, 96, 0, 3], protocol, payload.len());
        bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
        bytes[MIN_IPV4_HEADER_LEN..].copy_from_slice(payload);
        IpPacket::parse(Bytes::from(bytes)).unwrap()
    }

    /// A TCP header from port 40000 to port 5432 with `flags` set.
    fn tcp_header(flags: u8) -> Vec<u8> {
        let mut header = vec![0u8; MIN_TCP_HEADER_LEN];
        header[0..2].copy_from_slice(&40_000_u16.to_be_bytes());
        header[2..4].copy_from_slice(&5432_u16.to_be_bytes());
        header[TCP_FLAGS_OFFSET] = flags;
        header
    }

    #[test]
    fn a_tcp_packet_says_its_ports_and_whether_it_opens_a_connection() {
        const RST: u8 = 0x04;
        for (flags, opens_connection) in [
            (TCP_SYN, true),
            (TCP_SYN | TCP_ACK, false),
            (TCP_ACK, false),
            (RST, false),
            (0, false),
        ] {
            assert_eq!(
                carrying(6, 0, &tcp_header(flags)).transport(),
                Ok(Transport::Tcp {
                    source_port: 40_000,
                    destination_port: 5432,
                    opens_connection,
                }),
                "flags {flags:#04x}"
            );
        }
    }

    #[test]
    fn a_udp_packet_says_its_ports() {
        let mut header = vec![0u8; UDP_HEADER_LEN];
        header[0..2].copy_from_slice(&40_000_u16.to_be_bytes());
        header[2..4].copy_from_slice(&53_u16.to_be_bytes());

        assert_eq!(
            carrying(17, 0, &header).transport(),
            Ok(Transport::Udp {
                source_port: 40_000,
                destination_port: 53,
            })
        );
    }

    #[test]
    fn an_icmp_packet_says_what_kind_of_message_it_is() {
        let message = |kind: u8| vec![kind, 0, 0, 0, 0x12, 0x34, 0, 1];

        for (kind, expected) in [
            (8, IcmpMessage::EchoRequest { identifier: 0x1234 }),
            (0, IcmpMessage::EchoReply { identifier: 0x1234 }),
            (3, IcmpMessage::Error),
            (11, IcmpMessage::Error),
            (12, IcmpMessage::Error),
            (5, IcmpMessage::Other),
        ] {
            assert_eq!(
                carrying(1, 0, &message(kind)).transport(),
                Ok(Transport::Icmp(expected)),
                "type {kind}"
            );
        }
    }

    #[test]
    fn a_protocol_with_nothing_more_to_read_says_only_which_it_is() {
        assert_eq!(
            carrying(47, 0, &[]).transport(),
            Ok(Transport::Other { protocol: 47 })
        );
    }

    /// Only the first piece of a split packet carries the ports. It is read
    /// like any packet; a later piece says whose protocol it belongs to.
    #[test]
    fn only_the_first_piece_of_a_split_packet_has_ports() {
        let first = carrying(6, MORE_FRAGMENTS, &tcp_header(TCP_SYN));
        assert!(matches!(first.transport(), Ok(Transport::Tcp { .. })));

        let later = carrying(17, 5, &[0u8; 32]);
        assert_eq!(
            later.transport(),
            Ok(Transport::LaterFragment(IpProtocol::Udp))
        );
        let last_of_tcp = carrying(6, 3, &[0u8; 32]);
        assert_eq!(
            last_of_tcp.transport(),
            Ok(Transport::LaterFragment(IpProtocol::Tcp))
        );
    }

    #[test]
    fn a_piece_placed_inside_a_tcp_header_is_not_a_packet() {
        for (offset_units, offset) in [(1, 8), (2, 16)] {
            assert_eq!(
                carrying(6, offset_units, &[0u8; 32]).transport(),
                Err(PacketError::FragmentInsideHeader { offset })
            );
        }
        // UDP's header is eight bytes, so the earliest later piece is past it.
        assert!(carrying(17, 1, &[0u8; 32]).transport().is_ok());
    }

    #[test]
    fn a_packet_too_short_for_its_header_cannot_be_read() {
        for (protocol, name, needed) in [
            (6, IpProtocol::Tcp, 20),
            (17, IpProtocol::Udp, 8),
            (1, IpProtocol::Icmp, 8),
        ] {
            let short = vec![0u8; needed - 1];
            assert_eq!(
                carrying(protocol, 0, &short).transport(),
                Err(PacketError::TruncatedHeader {
                    protocol: name,
                    len: needed - 1,
                    needed,
                })
            );
        }
    }

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        for len in 0..64 {
            for fill in [0x00u8, 0x45, 0x4f, 0xff] {
                let _ = IpPacket::parse(Bytes::from(vec![fill; len]));
            }
        }
    }
}
