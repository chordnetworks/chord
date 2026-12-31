//! A packet encrypted from one connector to another: an *envelope*.
//!
//! The whole packet is sealed so that only the other connector can open it.
//! In front goes a copy of what a relay needs to judge it by, and no more:
//!
//! ```text
//! IPv4 header (20)  | TCP 20, UDP 8, ICMP 8, else nothing | sealed packet
//! ------------- readable part ----------------------------  - opaque ----
//! ```
//!
//! So an envelope is itself a well-formed IPv4 packet from and to the same
//! addresses, on the same protocol and ports, and a relay judges and routes
//! it exactly as it would the packet inside.
//!
//! **Telling one from a readable packet** never rests on what the bytes look
//! like. An envelope sets the first of the three flag bits in its IPv4
//! header, which RFC 791 reserves and requires to be zero, so no operating
//! system sends a packet with it set and no router acts on it. A connector
//! that cannot encrypt therefore never sends one, for any protocol and for
//! any piece of a split packet.
//!
//! **The readable part cannot be altered unnoticed.** Whoever opens an
//! envelope builds the readable part again from the packet inside, with the
//! same function that made it, and compares ([`IpPacket::is_envelope_of`]).
//!
//! What a readable header says of the contents is left out. A checksum is
//! worked out from them, so it is sent as zero; a relay checks none.

use bytes::Bytes;

use super::{
    IpPacket, IpProtocol, MIN_IPV4_HEADER_LEN, MIN_TCP_HEADER_LEN, OVERLAY_MTU, TCP_FLAGS_OFFSET,
    UDP_HEADER_LEN, write_checksum,
};
use crate::error::PacketError;
use crate::icmp;

/// The reserved flag bit of an IPv4 header (RFC 791 §3.1), as it sits in the
/// first of the two bytes that hold the flags and the fragment offset.
const RESERVED_FLAG: u8 = 0x80;
const FLAGS_OFFSET: usize = 6;
const TOTAL_LENGTH_OFFSET: usize = 2;
const HEADER_CHECKSUM_OFFSET: usize = 10;

/// A first byte that says IPv4 with no options.
const VERSION_4_NO_OPTIONS: u8 = 0x45;
/// A TCP header length of 20 bytes, in the field's units of four.
const TCP_NO_OPTIONS: u8 = 0x50;
const TCP_DATA_OFFSET: usize = 12;

/// Bytes sealing adds to what it seals: `WireGuard`'s message header and its
/// authentication tag.
pub const SEALING_OVERHEAD: usize = 32;

/// The longest packet a connector's machine may send. Sealed, with the
/// longest readable part in front, it is exactly [`OVERLAY_MTU`].
pub const INTERFACE_MTU: usize =
    OVERLAY_MTU - MIN_IPV4_HEADER_LEN - MIN_TCP_HEADER_LEN - SEALING_OVERHEAD;

impl IpPacket {
    /// Whether this is an envelope, rather than a packet a machine sent.
    pub fn is_envelope(&self) -> bool {
        self.bytes[FLAGS_OFFSET] & RESERVED_FLAG != 0
    }

    /// The envelope that carries this packet, `sealed` being this packet
    /// encrypted. Fails for a packet too short for the header its protocol
    /// says it has, which a relay would refuse, and for one too long to be
    /// carried once sealed.
    pub fn envelope(&self, sealed: &[u8]) -> Result<IpPacket, PacketError> {
        // Refuses what a relay would call malformed.
        self.transport()?;
        let mut bytes = self.readable_part();
        bytes.extend_from_slice(sealed);
        if bytes.len() > OVERLAY_MTU {
            return Err(PacketError::TooLarge {
                len: bytes.len(),
                max: OVERLAY_MTU,
            });
        }
        let total_length = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
        bytes[TOTAL_LENGTH_OFFSET..TOTAL_LENGTH_OFFSET + 2]
            .copy_from_slice(&total_length.to_be_bytes());
        write_checksum(&mut bytes[..MIN_IPV4_HEADER_LEN], HEADER_CHECKSUM_OFFSET);
        IpPacket::parse(Bytes::from(bytes))
    }

    /// The sealed packet inside this envelope, still sealed. Empty if the
    /// envelope is too short to hold any.
    pub fn sealed_packet(&self) -> &[u8] {
        let readable = self.header_len() + self.readable_transport_len();
        self.bytes.get(readable..).unwrap_or(&[])
    }

    /// Whether `self` is what [`IpPacket::envelope`] makes of `inside` and
    /// the sealed bytes `self` carries: that nobody altered what is readable.
    pub fn is_envelope_of(&self, inside: &IpPacket) -> bool {
        inside
            .envelope(self.sealed_packet())
            .is_ok_and(|expected| expected == *self)
    }

    /// The packet in `opened`, which may be followed by the zeros sealing
    /// pads with. How long the packet is, it says itself.
    pub fn parse_padded(mut opened: Bytes) -> Result<IpPacket, PacketError> {
        if let Some(length) = opened.get(TOTAL_LENGTH_OFFSET..TOTAL_LENGTH_OFFSET + 2) {
            opened.truncate(usize::from(u16::from_be_bytes([length[0], length[1]])));
        }
        IpPacket::parse(opened)
    }

    /// The headers a relay reads, with everything it has no use for as zero.
    /// The total length and checksum are the envelope's to fill in.
    fn readable_part(&self) -> Vec<u8> {
        let mut readable = Vec::with_capacity(OVERLAY_MTU);
        readable.extend_from_slice(&self.bytes[..MIN_IPV4_HEADER_LEN]);
        readable[0] = VERSION_4_NO_OPTIONS;
        readable[FLAGS_OFFSET] |= RESERVED_FLAG;

        let length = self.readable_transport_len();
        let header = self.payload().get(..length).unwrap_or(&[]);
        match self.protocol {
            IpProtocol::Tcp if length > 0 => {
                // The ports, and the sequence number: a machine believes a
                // report that its packet was refused only if the packet
                // quoted has the number of one it sent.
                readable.extend_from_slice(header.get(..8).unwrap_or(&[]));
                readable.resize(MIN_IPV4_HEADER_LEN + length, 0);
                readable[MIN_IPV4_HEADER_LEN + TCP_DATA_OFFSET] = TCP_NO_OPTIONS;
                readable[MIN_IPV4_HEADER_LEN + TCP_FLAGS_OFFSET] =
                    header.get(TCP_FLAGS_OFFSET).copied().unwrap_or_default();
            }
            _ => {
                readable.extend_from_slice(header);
                // Where the checksum is in a UDP header, and in an ICMP one.
                // `envelope` has checked that the whole header is there.
                let checksum = match self.protocol {
                    IpProtocol::Udp => 6,
                    _ => 2,
                };
                if length > 0 {
                    readable[MIN_IPV4_HEADER_LEN + checksum..][..2].fill(0);
                }
            }
        }
        readable
    }

    /// How many bytes after the IPv4 header a relay reads. A later piece of a
    /// split packet has no header of its own to read.
    fn readable_transport_len(&self) -> usize {
        if self.fragment_offset() != 0 {
            return 0;
        }
        match self.protocol {
            IpProtocol::Tcp => MIN_TCP_HEADER_LEN,
            IpProtocol::Udp => UDP_HEADER_LEN,
            IpProtocol::Icmp => icmp::HEADER_LEN,
            IpProtocol::Other(_) => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Instant;

    use super::*;
    use crate::{
        ConnectorPolicy, Grant, GrantProtocol, OverlayAddress, OverlayNetwork, PacketFilter,
        PortRange,
    };

    const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
    const MORE_PIECES: u16 = 0x2000;

    /// A packet from web to db with `transport` after its IPv4 header and
    /// `fragment` as its flags and fragment offset.
    fn packet(protocol: IpProtocol, fragment: u16, transport: &[u8]) -> IpPacket {
        let whole = IpPacket::between(WEB, DB, protocol, transport).unwrap();
        let mut bytes = whole.as_bytes().to_vec();
        bytes[FLAGS_OFFSET..FLAGS_OFFSET + 2].copy_from_slice(&fragment.to_be_bytes());
        write_checksum(&mut bytes[..MIN_IPV4_HEADER_LEN], HEADER_CHECKSUM_OFFSET);
        IpPacket::parse(Bytes::from(bytes)).unwrap()
    }

    fn tcp(port: u16, flags: u8, contents: &[u8]) -> Vec<u8> {
        let mut segment = vec![0x11; MIN_TCP_HEADER_LEN];
        segment[..2].copy_from_slice(&40_000_u16.to_be_bytes());
        segment[2..4].copy_from_slice(&port.to_be_bytes());
        segment[TCP_DATA_OFFSET] = TCP_NO_OPTIONS;
        segment[TCP_FLAGS_OFFSET] = flags;
        segment.extend_from_slice(contents);
        segment
    }

    fn udp(port: u16, contents: &[u8]) -> Vec<u8> {
        let mut datagram = Vec::new();
        for field in [
            40_000,
            port,
            8 + u16::try_from(contents.len()).unwrap(),
            0x2222,
        ] {
            datagram.extend_from_slice(&field.to_be_bytes());
        }
        datagram.extend_from_slice(contents);
        datagram
    }

    fn ping(contents: &[u8]) -> Vec<u8> {
        let mut message = vec![8, 0, 0x33, 0x33, 0, 7, 0, 1];
        message.extend_from_slice(contents);
        message
    }

    /// One of everything a machine sends: each protocol, a segment that opens
    /// a TCP connection and one that does not, and both pieces of a split
    /// packet.
    fn one_of_each(contents: &[u8]) -> Vec<(&'static str, IpPacket)> {
        use IpProtocol::{Icmp, Other, Tcp, Udp};
        vec![
            ("opening TCP", packet(Tcp, 0, &tcp(5432, 0x02, contents))),
            ("TCP", packet(Tcp, 0, &tcp(5432, 0x10, contents))),
            ("refused TCP", packet(Tcp, 0, &tcp(22, 0x02, contents))),
            ("UDP", packet(Udp, 0, &udp(53, contents))),
            ("ping", packet(Icmp, 0, &ping(contents))),
            ("another protocol", packet(Other(47), 0, contents)),
            (
                "a first piece",
                packet(Udp, MORE_PIECES, &udp(53, contents)),
            ),
            ("a later piece", packet(Udp, 3, contents)),
        ]
    }

    const SEALED: &[u8] = &[0xee; 80];

    /// Each envelope keeps the mark, and the mark is on nothing else, so
    /// neither can be taken for the other.
    #[test]
    fn an_envelope_is_told_from_a_readable_packet_for_every_protocol() {
        for (name, readable) in one_of_each(b"select 1") {
            let envelope = readable.envelope(SEALED).unwrap();
            assert!(!readable.is_envelope(), "{name}");
            assert!(envelope.is_envelope(), "{name}");
            assert_eq!(envelope.sealed_packet(), SEALED, "{name}");
        }
    }

    #[test]
    fn a_relay_judges_an_envelope_as_it_judges_the_packet_inside() {
        let port = |port| vec![PortRange::new(port, port).unwrap()];
        let db = OverlayAddress::new(DB);
        let policy = Arc::new(ConnectorPolicy::new(
            vec![
                Grant::new(db, GrantProtocol::Tcp, port(5432)).unwrap(),
                Grant::new(db, GrantProtocol::Udp, port(53)).unwrap(),
            ],
            vec![],
        ));
        let network =
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap();

        let mut permitted = 0;
        for (name, readable) in one_of_each(b"select 1") {
            let envelope = readable.envelope(SEALED).unwrap();
            assert_eq!(envelope.source(), readable.source(), "{name}");
            assert_eq!(envelope.destination(), readable.destination(), "{name}");
            assert_eq!(envelope.transport(), readable.transport(), "{name}");
            let judged = |packet: &IpPacket| {
                PacketFilter::new(network, Arc::clone(&policy)).check_sent(packet, Instant::now())
            };
            assert_eq!(judged(&envelope), judged(&readable), "{name}");
            permitted += usize::from(judged(&envelope).is_ok());
        }
        assert_eq!(permitted, 5, "some of each kind passed and some did not");
    }

    /// Two packets that differ only in what they say, checksums included,
    /// look the same from outside.
    #[test]
    fn the_readable_part_says_nothing_of_the_contents() {
        let altered = |(_, packet): &(&str, IpPacket)| {
            let mut bytes = packet.as_bytes().to_vec();
            let checksum = match packet.protocol() {
                IpProtocol::Tcp => 16,
                IpProtocol::Udp => 6,
                _ => 2,
            };
            if packet.readable_transport_len() > 0 {
                bytes[MIN_IPV4_HEADER_LEN + checksum] ^= 0xff;
            }
            IpPacket::parse(Bytes::from(bytes)).unwrap()
        };
        let yes = one_of_each(b"yes");
        let no = one_of_each(b"no!");
        for (yes, no) in yes.iter().zip(&no) {
            assert_eq!(
                yes.1.envelope(SEALED),
                altered(no).envelope(SEALED),
                "{}",
                yes.0
            );
        }
    }

    #[test]
    fn a_change_to_any_readable_byte_is_noticed() {
        for (name, readable) in one_of_each(b"select 1") {
            let envelope = readable.envelope(SEALED).unwrap();
            assert!(envelope.is_envelope_of(&readable), "{name}");
            let length = envelope.len() - SEALED.len();
            for at in 0..length {
                let mut bytes = envelope.as_bytes().to_vec();
                bytes[at] ^= 0x01;
                // One no longer a packet at all is noticed sooner.
                if let Ok(changed) = IpPacket::parse(Bytes::from(bytes)) {
                    assert!(!changed.is_envelope_of(&readable), "{name}, byte {at}");
                }
            }
        }
    }

    /// The longest packet a machine may send still fits the tunnel sealed,
    /// and one byte more does not.
    #[test]
    fn the_longest_packet_fits_once_sealed() {
        let of_length = |length: usize| {
            let contents = vec![0; length - MIN_IPV4_HEADER_LEN - MIN_TCP_HEADER_LEN];
            packet(IpProtocol::Tcp, 0, &tcp(5432, 0x10, &contents))
        };
        let longest = of_length(INTERFACE_MTU);
        let sealed = vec![0; INTERFACE_MTU + SEALING_OVERHEAD];
        assert_eq!(longest.envelope(&sealed).unwrap().len(), OVERLAY_MTU);

        let sealed = vec![0; INTERFACE_MTU + 1 + SEALING_OVERHEAD];
        assert!(of_length(INTERFACE_MTU + 1).envelope(&sealed).is_err());
    }

    #[test]
    fn padding_is_taken_off_and_a_packet_with_too_little_is_refused() {
        let (_, packet) = one_of_each(b"select 1").remove(0);
        let mut padded = packet.as_bytes().to_vec();
        padded.extend_from_slice(&[0; 8]);
        assert_eq!(IpPacket::parse_padded(Bytes::from(padded)), Ok(packet));

        for length in 0..24 {
            assert!(IpPacket::parse_padded(Bytes::from(vec![0x45; length])).is_err());
        }
    }
}
