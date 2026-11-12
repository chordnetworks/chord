//! Just enough ICMP to build echo requests, answer them, tell one kind of
//! message from another, and report that a packet was stopped on purpose.
//!
//! The agent uses this to verify a freshly established tunnel, and the relay
//! uses it to answer pings to its gateway address so a single node can check
//! connectivity before any other node exists. Whoever decides whether a
//! packet may pass uses [`classify`] to tell a ping from its answer, and
//! either from a report that something could not be delivered, and
//! [`administratively_prohibited`] to tell the sender of a packet it refused.

use std::net::Ipv4Addr;

use bytes::Bytes;

use crate::packet::{IpPacket, Transport};

const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_DESTINATION_UNREACHABLE: u8 = 3;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_TIME_EXCEEDED: u8 = 11;
const ICMP_PARAMETER_PROBLEM: u8 = 12;
const ICMP_PROTOCOL: u8 = 1;
/// Every ICMP message starts with these eight bytes.
pub(crate) const HEADER_LEN: usize = 8;

/// The code that, under "destination unreachable", says the packet was
/// stopped on purpose by whoever decides what may pass (RFC 1812 §5.2.7.1).
const ICMP_ADMINISTRATIVELY_PROHIBITED: u8 = 13;

/// The longest report built here, IPv4 header included. Every host must
/// accept a packet this long, so a report quotes as much of the packet it is
/// about as fits within it and no more (RFC 1812 §4.3.2.3).
const LONGEST_REPORT: usize = 576;

/// What kind of ICMP message a packet carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpMessage {
    /// A ping. The identifier is how its answer is matched to it.
    EchoRequest {
        identifier: u16,
    },
    EchoReply {
        identifier: u16,
    },
    /// A report that something sent earlier could not be delivered:
    /// destination unreachable, time exceeded, or a parameter problem.
    Error,
    Other,
}

/// Reads the kind of an ICMP message from its bytes, or `None` if there are
/// too few of them to be one.
pub fn classify(message: &[u8]) -> Option<IcmpMessage> {
    if message.len() < HEADER_LEN {
        return None;
    }
    let identifier = u16::from_be_bytes([message[4], message[5]]);
    Some(match message[0] {
        ICMP_ECHO_REQUEST => IcmpMessage::EchoRequest { identifier },
        ICMP_ECHO_REPLY => IcmpMessage::EchoReply { identifier },
        ICMP_DESTINATION_UNREACHABLE | ICMP_TIME_EXCEEDED | ICMP_PARAMETER_PROBLEM => {
            IcmpMessage::Error
        }
        _ => IcmpMessage::Other,
    })
}
const IPV4_HEADER_LEN: usize = 20;
const DEFAULT_TTL: u8 = 64;

/// Builds a complete IPv4 packet carrying an ICMP echo request.
pub fn echo_request(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> IpPacket {
    let mut icmp = Vec::with_capacity(HEADER_LEN + payload.len());
    icmp.extend_from_slice(&[ICMP_ECHO_REQUEST, 0, 0, 0]);
    icmp.extend_from_slice(&identifier.to_be_bytes());
    icmp.extend_from_slice(&sequence.to_be_bytes());
    icmp.extend_from_slice(payload);
    write_checksum(&mut icmp, 2);

    wrap_in_ipv4(source, destination, &icmp)
}

/// If `packet` is an ICMP echo request, builds the matching echo reply with
/// source and destination swapped. Anything else yields `None`, including
/// fragments: answering one piece of a large ping would produce a truncated
/// reply, and the gateway is a diagnostic aid, not a full IP stack.
pub fn echo_reply(packet: &IpPacket) -> Option<IpPacket> {
    if packet.protocol() != crate::packet::IpProtocol::Icmp || packet.is_fragment() {
        return None;
    }
    let request = packet.payload();
    if request.len() < HEADER_LEN || request[0] != ICMP_ECHO_REQUEST {
        return None;
    }

    let mut reply = request.to_vec();
    reply[0] = ICMP_ECHO_REPLY;
    reply[1] = 0;
    write_checksum(&mut reply, 2);

    Some(wrap_in_ipv4(packet.destination(), packet.source(), &reply))
}

/// Reads the identifier and sequence number of an ICMP echo message, if the
/// packet is one.
pub fn echo_identity(packet: &IpPacket) -> Option<(u16, u16)> {
    if packet.protocol() != crate::packet::IpProtocol::Icmp {
        return None;
    }
    let icmp = packet.payload();
    if icmp.len() < HEADER_LEN || !matches!(icmp[0], ICMP_ECHO_REQUEST | ICMP_ECHO_REPLY) {
        return None;
    }
    let identifier = u16::from_be_bytes([icmp[4], icmp[5]]);
    let sequence = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some((identifier, sequence))
}

/// Builds the report that tells the sender of `refused` its packet was
/// stopped on purpose: "destination unreachable, communication
/// administratively prohibited", sent from `from`. A machine that receives
/// one fails the connection the packet belonged to at once, where silence
/// would leave it waiting to time out.
///
/// The report quotes the start of the packet it is about, which is how the
/// sender's machine finds the connection to fail.
///
/// Yields `None` for a packet that must never be reported on; see
/// [`may_be_reported_on`]. The report goes to the source the packet names,
/// so that the packet really came from there is for the caller to have
/// checked.
pub fn administratively_prohibited(refused: &IpPacket, from: Ipv4Addr) -> Option<IpPacket> {
    if !may_be_reported_on(refused) {
        return None;
    }
    let room_for_quote = LONGEST_REPORT - IPV4_HEADER_LEN - HEADER_LEN;
    let quoted = &refused.as_bytes()[..refused.len().min(room_for_quote)];

    let mut report = Vec::with_capacity(HEADER_LEN + quoted.len());
    // The type, the code, a checksum filled in below, and four bytes this
    // kind of report leaves unused.
    report.extend_from_slice(&[
        ICMP_DESTINATION_UNREACHABLE,
        ICMP_ADMINISTRATIVELY_PROHIBITED,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    report.extend_from_slice(quoted);
    write_checksum(&mut report, 2);

    Some(wrap_in_ipv4(from, refused.source(), &report))
}

/// Whether an ICMP error may be sent about `packet`. The Internet's rules
/// (RFC 1122 §3.2.2) forbid one about:
///
/// - another ICMP error, or two machines could go on answering each other;
/// - any piece of a split packet but the first, or one packet would be
///   answered once for every piece of it;
/// - a packet addressed to many machines at once, where every one of them
///   answering would be a flood.
///
/// A packet too short to say what it carries may be any of these, so none
/// is sent about that either.
fn may_be_reported_on(packet: &IpPacket) -> bool {
    let destination = packet.destination();
    if destination.is_multicast() || destination.is_broadcast() {
        return false;
    }
    !matches!(
        packet.transport(),
        Err(_) | Ok(Transport::LaterFragment(_) | Transport::Icmp(IcmpMessage::Error))
    )
}

fn wrap_in_ipv4(source: Ipv4Addr, destination: Ipv4Addr, payload: &[u8]) -> IpPacket {
    let total_len = IPV4_HEADER_LEN + payload.len();
    let mut bytes = Vec::with_capacity(total_len);
    bytes.extend_from_slice(&[0x45, 0x00]);
    // Callers only build small diagnostic packets; a payload that large
    // would already violate MAX_PACKET_SIZE.
    let total_len_field = u16::try_from(total_len).unwrap_or(u16::MAX);
    bytes.extend_from_slice(&total_len_field.to_be_bytes());
    bytes.extend_from_slice(&[0x00, 0x00, 0x40, 0x00]); // identification 0, don't fragment
    bytes.extend_from_slice(&[DEFAULT_TTL, ICMP_PROTOCOL, 0x00, 0x00]);
    bytes.extend_from_slice(&source.octets());
    bytes.extend_from_slice(&destination.octets());
    write_checksum(&mut bytes[..IPV4_HEADER_LEN], 10);
    bytes.extend_from_slice(payload);

    // The header was built here with consistent lengths, so parsing cannot
    // fail; falling back to an empty parse error would hide a bug, so this
    // is one of the few places an expect is justified.
    #[allow(clippy::expect_used)]
    IpPacket::parse(Bytes::from(bytes)).expect("locally built IPv4 header is valid")
}

/// Computes the Internet checksum (RFC 1071) over `bytes` and stores it at
/// `offset`, treating the checksum field as zero during the computation.
fn write_checksum(bytes: &mut [u8], offset: usize) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_checksum(bytes: &[u8]) -> bool {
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
        sum == 0xffff
    }

    #[test]
    fn echo_request_is_well_formed() {
        let packet = echo_request(
            Ipv4Addr::new(100, 96, 0, 2),
            Ipv4Addr::new(100, 96, 0, 1),
            0x1234,
            7,
            b"hello",
        );

        assert_eq!(packet.source(), Ipv4Addr::new(100, 96, 0, 2));
        assert_eq!(packet.destination(), Ipv4Addr::new(100, 96, 0, 1));
        assert_eq!(packet.len(), 20 + 8 + 5);
        assert!(
            verify_checksum(&packet.as_bytes()[..20]),
            "ipv4 header checksum"
        );
        assert!(verify_checksum(packet.payload()), "icmp checksum");
        assert_eq!(echo_identity(&packet), Some((0x1234, 7)));
    }

    #[test]
    fn echo_reply_swaps_addresses_and_keeps_identity() {
        let request = echo_request(
            Ipv4Addr::new(100, 96, 0, 2),
            Ipv4Addr::new(100, 96, 0, 1),
            9,
            1,
            b"payload",
        );
        let reply = echo_reply(&request).unwrap();

        assert_eq!(reply.source(), Ipv4Addr::new(100, 96, 0, 1));
        assert_eq!(reply.destination(), Ipv4Addr::new(100, 96, 0, 2));
        assert_eq!(reply.payload()[0], ICMP_ECHO_REPLY);
        assert_eq!(&reply.payload()[8..], b"payload");
        assert!(verify_checksum(reply.payload()));
        assert_eq!(echo_identity(&reply), Some((9, 1)));
    }

    #[test]
    fn fragments_are_not_answered() {
        let request = echo_request(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(2, 2, 2, 2),
            1,
            1,
            b"",
        );
        let mut bytes = request.as_bytes().to_vec();
        bytes[6] = 0x20;
        let fragment = IpPacket::parse(Bytes::from(bytes)).unwrap();
        assert!(echo_reply(&fragment).is_none());
    }

    #[test]
    fn only_echo_requests_get_replies() {
        let request = echo_request(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(2, 2, 2, 2),
            1,
            1,
            b"",
        );
        let reply = echo_reply(&request).unwrap();
        assert!(echo_reply(&reply).is_none(), "a reply is not answered");

        let mut udp = request.as_bytes().to_vec();
        udp[9] = 17;
        let udp = IpPacket::parse(Bytes::from(udp)).unwrap();
        assert!(echo_reply(&udp).is_none());
    }

    const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
    const RELAY: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);

    const TCP: u8 = 6;
    const UDP: u8 = 17;

    /// A packet of `protocol` from `WEB` to `destination` carrying `payload`,
    /// with `fragment` as its header's flags and fragment offset: zero for a
    /// whole packet.
    fn packet(protocol: u8, destination: Ipv4Addr, fragment: u16, payload: &[u8]) -> IpPacket {
        let mut bytes = vec![0u8; IPV4_HEADER_LEN];
        bytes[0] = 0x45;
        let total_len = u16::try_from(IPV4_HEADER_LEN + payload.len()).unwrap();
        bytes[2..4].copy_from_slice(&total_len.to_be_bytes());
        bytes[6..8].copy_from_slice(&fragment.to_be_bytes());
        bytes[8] = DEFAULT_TTL;
        bytes[9] = protocol;
        bytes[12..16].copy_from_slice(&WEB.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        bytes.extend_from_slice(payload);
        IpPacket::parse(Bytes::from(bytes)).unwrap()
    }

    #[test]
    fn a_refused_packet_is_reported_to_its_sender_with_the_packet_quoted() {
        let refused = packet(TCP, DB, 0, &[0xab; 24]);

        let report = administratively_prohibited(&refused, RELAY).unwrap();

        assert_eq!(report.source(), RELAY);
        assert_eq!(report.destination(), WEB, "it goes back to the sender");
        assert_eq!(
            report.payload()[..2],
            [
                ICMP_DESTINATION_UNREACHABLE,
                ICMP_ADMINISTRATIVELY_PROHIBITED
            ]
        );
        assert_eq!(
            &report.payload()[HEADER_LEN..],
            refused.as_bytes(),
            "the sender's machine finds the connection to fail by what is quoted"
        );
        assert!(
            verify_checksum(&report.as_bytes()[..IPV4_HEADER_LEN]),
            "ipv4 header checksum"
        );
        assert!(verify_checksum(report.payload()), "icmp checksum");
    }

    #[test]
    fn a_long_packet_is_quoted_only_as_far_as_fits_in_a_report_every_host_accepts() {
        let refused = packet(UDP, DB, 0, &[7; 1400]);

        let report = administratively_prohibited(&refused, RELAY).unwrap();

        assert_eq!(report.len(), LONGEST_REPORT);
        let quoted = &report.payload()[HEADER_LEN..];
        assert_eq!(quoted, &refused.as_bytes()[..quoted.len()]);
        assert!(verify_checksum(report.payload()), "icmp checksum");
    }

    #[test]
    fn a_ping_and_the_first_piece_of_a_split_packet_are_reported_on() {
        const MORE_PIECES_FOLLOW: u16 = 0x2000;

        let ping = echo_request(WEB, DB, 1, 1, b"");
        assert!(administratively_prohibited(&ping, RELAY).is_some());

        let first_piece = packet(UDP, DB, MORE_PIECES_FOLLOW, &[0; 16]);
        assert!(administratively_prohibited(&first_piece, RELAY).is_some());
    }

    #[test]
    fn some_packets_are_never_reported_on() {
        let a_report = administratively_prohibited(&packet(TCP, DB, 0, &[0; 20]), RELAY).unwrap();
        let to_a_group = Ipv4Addr::new(224, 0, 0, 251);

        for (packet, what_it_is) in [
            (a_report, "a report that something was not delivered"),
            (
                packet(UDP, DB, 3, &[0; 16]),
                "a later piece of a split packet",
            ),
            (
                packet(UDP, to_a_group, 0, &[0; 16]),
                "a packet to a group of machines",
            ),
            (
                packet(UDP, Ipv4Addr::BROADCAST, 0, &[0; 16]),
                "a packet to every machine",
            ),
            (
                packet(TCP, DB, 0, &[0; 4]),
                "a packet too short to say what it carries",
            ),
        ] {
            assert!(
                administratively_prohibited(&packet, RELAY).is_none(),
                "{what_it_is}"
            );
        }
    }
}
