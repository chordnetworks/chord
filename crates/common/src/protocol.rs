//! RFC 9484 (CONNECT-IP) and RFC 9297 (HTTP Datagrams and Capsules) wire
//! definitions.
//!
//! This module owns every protocol constant and codec so that RFC details
//! never leak into overlay or transport code. It knows nothing about the
//! HTTP/3 library: headers are plain name/value pairs and datagrams are byte
//! slices. See `docs/masque.md` for the wire formats.
//!
//! What two connectors send each other to agree keys is Chord's own format,
//! not one of those RFCs', and is in [`key_agreement`].

pub mod key_agreement;

use std::net::Ipv4Addr;

use bytes::Bytes;

use crate::error::ProtocolError;
use crate::varint;

/// Value of the `:protocol` pseudo-header for CONNECT-IP (RFC 9484 §4.1).
pub const CONNECT_IP_PROTOCOL: &str = "connect-ip";

/// Name and value of the header both peers send to signal capsule support
/// (RFC 9297 §3.1). The value is a structured-field boolean true.
pub const CAPSULE_PROTOCOL_HEADER: &str = "capsule-protocol";
pub const CAPSULE_PROTOCOL_HEADER_VALUE: &str = "?1";

/// The HTTP Datagram context id that carries raw IP packets (RFC 9484 §6).
/// Every datagram payload starts with this id as a QUIC varint.
pub const IP_PACKET_CONTEXT_ID: u64 = 0;

/// Capsule type codes registered by RFC 9484 §4.7.
pub mod capsule_type {
    pub const ADDRESS_ASSIGN: u64 = 0x01;
    pub const ADDRESS_REQUEST: u64 = 0x02;
    pub const ROUTE_ADVERTISEMENT: u64 = 0x03;
}

/// Largest capsule payload we are willing to buffer from a peer.
pub const MAX_CAPSULE_PAYLOAD: usize = 16 * 1024;

/// Bytes one route takes in a `ROUTE_ADVERTISEMENT` capsule: the IP version,
/// the first and last address of the range, and the protocol (RFC 9484
/// §4.7.3).
const ROUTE_ENTRY_LEN: usize = 10;

/// Prefix length of a single host address (RFC 9484 §4.7.1). An assignment
/// with any other length delegates a whole subnet, which this overlay does
/// not do.
pub const HOST_PREFIX_LEN: u8 = 32;

/// Request id of an assignment sent without being asked. RFC 9484 §4.7.1:
/// "If this address assignment is in response to an Address Request, then
/// this field SHALL contain the value of the corresponding field in the
/// request. Otherwise, this field SHALL be zero."
pub const UNPROMPTED_REQUEST_ID: u64 = 0;

/// The first request id an endpoint may use. RFC 9484 §4.7.2 requires request
/// ids to be non-zero and never reused, so a peer that asks once per stream
/// uses this one.
pub const FIRST_REQUEST_ID: u64 = 1;

const IP_VERSION_4: u8 = 4;

/// HTTP/3's "no error" code (RFC 9114 §8.1), used when a connection is
/// closed on purpose rather than because something went wrong.
pub const H3_NO_ERROR: u64 = 0x100;

/// The status a relay refuses a CONNECT-IP request with when it holds no
/// document for the connector asking. The choice is Chord's, not the RFC's.
/// A connector tells this refusal from the others, because one that was only
/// just added may simply have asked before the relay heard of it.
pub const UNKNOWN_CONNECTOR_STATUS: u16 = 403;

/// The reason phrase a relay puts on the close it sends as it stops. It is
/// for logs and packet captures: what a connector acts on is the HTTP/3
/// GOAWAY the relay sends a moment before, which tokio-quiche hands up,
/// whereas the phrase of a QUIC close it does not.
pub const RELAY_SHUTTING_DOWN: &str = "relay shutting down";

// ---------------------------------------------------------------------------
// CONNECT-IP request and response headers
// ---------------------------------------------------------------------------

/// Builds the headers of a CONNECT-IP request (RFC 9484 §4.1). Returned as
/// plain pairs so the caller can convert them to whatever header type its
/// HTTP/3 library uses.
///
/// There is no credential among them: the connector is identified by the
/// certificate it presented in the TLS handshake, never by a header.
pub fn connect_ip_request_headers(authority: &str) -> Vec<(String, String)> {
    vec![
        (":method".to_owned(), "CONNECT".to_owned()),
        (":protocol".to_owned(), CONNECT_IP_PROTOCOL.to_owned()),
        (":scheme".to_owned(), "https".to_owned()),
        (":authority".to_owned(), authority.to_owned()),
        (":path".to_owned(), "/".to_owned()),
        (
            CAPSULE_PROTOCOL_HEADER.to_owned(),
            CAPSULE_PROTOCOL_HEADER_VALUE.to_owned(),
        ),
    ]
}

/// Headers of a successful CONNECT-IP response (RFC 9484 §4.2).
pub fn connect_ip_accepted_headers() -> Vec<(String, String)> {
    vec![
        (":status".to_owned(), "200".to_owned()),
        (
            CAPSULE_PROTOCOL_HEADER.to_owned(),
            CAPSULE_PROTOCOL_HEADER_VALUE.to_owned(),
        ),
    ]
}

/// A CONNECT-IP request the relay has checked and may act on. It carries
/// nothing yet: who is asking comes from the connection, not the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectIpRequest;

/// Checks that a request is a well-formed CONNECT-IP request. The caller
/// has already established that `:method` is `CONNECT` and `:protocol` is
/// `connect-ip`; this enforces the rest of RFC 9484 §4.1.
pub fn validate_connect_ip_request<'a>(
    headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<ConnectIpRequest, ProtocolError> {
    let capsule_protocol = headers
        .into_iter()
        .find(|(name, _)| *name == CAPSULE_PROTOCOL_HEADER.as_bytes())
        .map(|(_, value)| value);

    match capsule_protocol {
        Some(value) if value == CAPSULE_PROTOCOL_HEADER_VALUE.as_bytes() => Ok(ConnectIpRequest),
        Some(_) => Err(ProtocolError::RejectedRequest {
            reason: "capsule-protocol header must be ?1".to_owned(),
        }),
        None => Err(ProtocolError::RejectedRequest {
            reason: "capsule-protocol header is required".to_owned(),
        }),
    }
}

/// Checks a CONNECT-IP response. Any 2xx status accepts the tunnel; the
/// response must confirm capsule support.
pub fn validate_connect_ip_response<'a>(
    headers: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<(), ProtocolError> {
    let mut status = None;
    let mut capsule_protocol = false;

    for (name, value) in headers {
        match name {
            b":status" => {
                status = std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse::<u16>().ok());
            }
            b"capsule-protocol" => capsule_protocol = value == b"?1",
            _ => {}
        }
    }

    match status {
        Some(200..=299) if capsule_protocol => Ok(()),
        Some(200..=299) => Err(ProtocolError::RejectedRequest {
            reason: "relay accepted the tunnel without capsule-protocol: ?1".to_owned(),
        }),
        Some(UNKNOWN_CONNECTOR_STATUS) => Err(ProtocolError::UnknownConnector),
        Some(status) => Err(ProtocolError::RejectedRequest {
            reason: format!("relay answered {status}"),
        }),
        None => Err(ProtocolError::RejectedRequest {
            reason: "response has no :status".to_owned(),
        }),
    }
}

// ---------------------------------------------------------------------------
// HTTP Datagram payloads
// ---------------------------------------------------------------------------

/// Wraps an IP packet as a CONNECT-IP datagram payload: the context id
/// followed by the packet bytes. The HTTP/3 layer adds the quarter stream id
/// in front of this.
pub fn encode_ip_datagram(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 1);
    varint::encode(IP_PACKET_CONTEXT_ID, &mut out);
    out.extend_from_slice(packet);
    out
}

/// Strips the context id from a datagram payload, yielding the IP packet.
/// Datagrams on any other context id are reserved for extensions we do not
/// implement and are rejected.
pub fn decode_ip_datagram(payload: &[u8]) -> Result<&[u8], ProtocolError> {
    let (context_id, consumed) = varint::decode(payload)?;
    if context_id != IP_PACKET_CONTEXT_ID {
        return Err(ProtocolError::UnexpectedContextId { context_id });
    }
    Ok(&payload[consumed..])
}

// ---------------------------------------------------------------------------
// Capsules
// ---------------------------------------------------------------------------

/// One address entry from an `ADDRESS_ASSIGN` or `ADDRESS_REQUEST` capsule
/// (RFC 9484 §4.7.1). Only IPv4 is supported.
///
/// The wire form is three loosely related fields; [`AssignedAddress::meaning`]
/// turns them into the three things they can actually say, so callers never
/// compare prefix lengths or check for the all-zero address themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssignedAddress {
    /// Lets a peer correlate an assignment with an earlier request.
    pub request_id: u64,
    pub address: Ipv4Addr,
    pub prefix_len: u8,
}

/// What one entry of an `ADDRESS_ASSIGN` capsule tells its receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assignment {
    /// A single address the receiver may configure on an interface.
    Host(Ipv4Addr),
    /// RFC 9484 §4.7.2's way of saying "I cannot satisfy that request": the
    /// all-zero address with the maximum prefix length.
    Unsatisfiable,
    /// A prefix wider than one host: a delegated subnet.
    Subnet { address: Ipv4Addr, prefix_len: u8 },
}

impl AssignedAddress {
    /// One host address, assigned in answer to `request_id` (or
    /// [`UNPROMPTED_REQUEST_ID`] when nobody asked).
    pub fn host(request_id: u64, address: Ipv4Addr) -> Self {
        Self {
            request_id,
            address,
            prefix_len: HOST_PREFIX_LEN,
        }
    }

    /// A request for any IPv4 address at all: the all-zero address with a
    /// zero prefix length (RFC 9484 §4.7.2).
    pub fn any_ipv4(request_id: u64) -> Self {
        Self {
            request_id,
            address: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        }
    }

    /// The answer to a request that will not be satisfied: the all-zero
    /// address with the maximum prefix length (RFC 9484 §4.7.2).
    pub fn unsatisfiable(request_id: u64) -> Self {
        Self::host(request_id, Ipv4Addr::UNSPECIFIED)
    }

    /// Read as an entry of an `ADDRESS_REQUEST`: the particular address it
    /// asks for, or `None` if it asks for any. The all-zero address means no
    /// preference (RFC 9484 §4.7.2).
    pub fn requested_address(&self) -> Option<Ipv4Addr> {
        (!self.address.is_unspecified()).then_some(self.address)
    }

    /// Reads the entry as the assignment it represents.
    pub fn meaning(&self) -> Assignment {
        match (self.prefix_len, self.address.is_unspecified()) {
            (HOST_PREFIX_LEN, false) => Assignment::Host(self.address),
            (HOST_PREFIX_LEN, true) => Assignment::Unsatisfiable,
            (prefix_len, _) => Assignment::Subnet {
                address: self.address,
                prefix_len,
            },
        }
    }
}

/// One route entry from a `ROUTE_ADVERTISEMENT` capsule (RFC 9484 §4.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvertisedRoute {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    /// IP protocol number the route applies to; 0 means any.
    pub protocol: u8,
}

/// A decoded capsule from the CONNECT-IP stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capsule {
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<AssignedAddress>),
    RouteAdvertisement(Vec<AdvertisedRoute>),
    /// RFC 9297 §3.2 requires unknown capsule types to be skipped, not
    /// treated as errors, so they are surfaced rather than dropped silently.
    Unknown {
        capsule_type: u64,
        payload: Bytes,
    },
}

impl Capsule {
    /// Serialises the capsule as `type (varint) | length (varint) | payload`.
    pub fn encode(&self) -> Bytes {
        let (capsule_type, payload) = match self {
            Self::AddressAssign(addresses) => {
                (capsule_type::ADDRESS_ASSIGN, encode_addresses(addresses))
            }
            Self::AddressRequest(addresses) => {
                (capsule_type::ADDRESS_REQUEST, encode_addresses(addresses))
            }
            Self::RouteAdvertisement(routes) => {
                (capsule_type::ROUTE_ADVERTISEMENT, encode_routes(routes))
            }
            Self::Unknown {
                capsule_type,
                payload,
            } => (*capsule_type, payload.to_vec()),
        };

        let mut out = Vec::with_capacity(payload.len() + 16);
        varint::encode(capsule_type, &mut out);
        varint::encode(payload.len() as u64, &mut out);
        out.extend_from_slice(&payload);
        Bytes::from(out)
    }

    /// Decodes one capsule from the front of `input`, returning it together
    /// with the number of bytes consumed. Returns
    /// [`ProtocolError::TruncatedCapsule`] when more bytes are needed, which
    /// callers use to wait for more stream data.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), ProtocolError> {
        let (capsule_type, type_len) = varint::decode(input)?;
        let (payload_len, len_len) = varint::decode(&input[type_len..])?;

        let payload_len = usize::try_from(payload_len)
            .ok()
            .filter(|len| *len <= MAX_CAPSULE_PAYLOAD)
            .ok_or_else(|| ProtocolError::InvalidCapsule {
                capsule_type,
                reason: format!("payload length {payload_len} exceeds {MAX_CAPSULE_PAYLOAD}"),
            })?;

        let header_len = type_len + len_len;
        let payload = input
            .get(header_len..header_len + payload_len)
            .ok_or(ProtocolError::TruncatedCapsule)?;

        let capsule = match capsule_type {
            capsule_type::ADDRESS_ASSIGN => {
                Self::AddressAssign(decode_addresses(capsule_type, payload)?)
            }
            capsule_type::ADDRESS_REQUEST => {
                Self::AddressRequest(decode_addresses(capsule_type, payload)?)
            }
            capsule_type::ROUTE_ADVERTISEMENT => {
                Self::RouteAdvertisement(decode_routes(capsule_type, payload)?)
            }
            _ => Self::Unknown {
                capsule_type,
                payload: Bytes::copy_from_slice(payload),
            },
        };
        Ok((capsule, header_len + payload_len))
    }
}

/// Reassembles capsules from a byte stream that arrives in arbitrary
/// chunks. Feed it stream data; it yields every complete capsule and keeps
/// any partial tail for the next chunk.
#[derive(Debug, Default)]
pub struct CapsuleDecoder {
    pending: Vec<u8>,
}

impl CapsuleDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `chunk` and decodes as many capsules as are now complete.
    /// A malformed capsule poisons the stream: the error is returned and the
    /// caller should close the session, since resynchronising is impossible.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Capsule>, ProtocolError> {
        if self.pending.len() + chunk.len() > MAX_CAPSULE_PAYLOAD * 2 {
            return Err(ProtocolError::InvalidCapsule {
                capsule_type: 0,
                reason: "capsule stream exceeds buffer limit".to_owned(),
            });
        }
        self.pending.extend_from_slice(chunk);

        let mut capsules = Vec::new();
        let mut consumed_total = 0;
        loop {
            match Capsule::decode(&self.pending[consumed_total..]) {
                Ok((capsule, consumed)) => {
                    capsules.push(capsule);
                    consumed_total += consumed;
                }
                Err(ProtocolError::TruncatedCapsule) => break,
                Err(error) => return Err(error),
            }
        }
        self.pending.drain(..consumed_total);
        Ok(capsules)
    }
}

fn encode_addresses(addresses: &[AssignedAddress]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in addresses {
        varint::encode(entry.request_id, &mut out);
        out.push(IP_VERSION_4);
        out.extend_from_slice(&entry.address.octets());
        out.push(entry.prefix_len);
    }
    out
}

fn decode_addresses(
    capsule_type: u64,
    mut payload: &[u8],
) -> Result<Vec<AssignedAddress>, ProtocolError> {
    let invalid = |reason: &str| ProtocolError::InvalidCapsule {
        capsule_type,
        reason: reason.to_owned(),
    };
    let mut entries = Vec::new();

    while !payload.is_empty() {
        let (request_id, consumed) =
            varint::decode(payload).map_err(|_| invalid("truncated request id"))?;
        payload = &payload[consumed..];

        let version = *payload
            .first()
            .ok_or_else(|| invalid("missing ip version"))?;
        if version != IP_VERSION_4 {
            return Err(invalid(&format!("ip version {version} is not supported")));
        }
        let octets: [u8; 4] = payload
            .get(1..5)
            .and_then(|slice| slice.try_into().ok())
            .ok_or_else(|| invalid("truncated address"))?;
        let prefix_len = *payload
            .get(5)
            .ok_or_else(|| invalid("missing prefix length"))?;
        if prefix_len > 32 {
            return Err(invalid(&format!("prefix length {prefix_len} exceeds 32")));
        }

        entries.push(AssignedAddress {
            request_id,
            address: Ipv4Addr::from(octets),
            prefix_len,
        });
        payload = &payload[6..];
    }
    Ok(entries)
}

fn encode_routes(routes: &[AdvertisedRoute]) -> Vec<u8> {
    let mut out = Vec::new();
    for route in routes {
        out.push(IP_VERSION_4);
        out.extend_from_slice(&route.start.octets());
        out.extend_from_slice(&route.end.octets());
        out.push(route.protocol);
    }
    out
}

fn decode_routes(
    capsule_type: u64,
    mut payload: &[u8],
) -> Result<Vec<AdvertisedRoute>, ProtocolError> {
    let invalid = |reason: &str| ProtocolError::InvalidCapsule {
        capsule_type,
        reason: reason.to_owned(),
    };
    let mut routes = Vec::new();

    while !payload.is_empty() {
        let entry = payload
            .get(..ROUTE_ENTRY_LEN)
            .ok_or_else(|| invalid("truncated route"))?;
        if entry[0] != IP_VERSION_4 {
            return Err(invalid(&format!(
                "ip version {} is not supported",
                entry[0]
            )));
        }
        let start = Ipv4Addr::new(entry[1], entry[2], entry[3], entry[4]);
        let end = Ipv4Addr::new(entry[5], entry[6], entry[7], entry[8]);
        if start > end {
            return Err(invalid("route start is after its end"));
        }
        routes.push(AdvertisedRoute {
            start,
            end,
            protocol: entry[9],
        });
        payload = &payload[ROUTE_ENTRY_LEN..];
    }
    Ok(routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&'static str, &'static str)]) -> Vec<(&'static [u8], &'static [u8])> {
        list.iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            .collect()
    }

    #[test]
    fn request_headers_round_trip_through_validation() {
        let headers = connect_ip_request_headers("relay.example");
        let borrowed: Vec<(&[u8], &[u8])> = headers
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
            .collect();

        assert_eq!(validate_connect_ip_request(borrowed), Ok(ConnectIpRequest));
    }

    /// The connector is named by its certificate. A request header claiming
    /// to be somebody must have nowhere to go.
    #[test]
    fn request_headers_carry_no_credential() {
        let headers = connect_ip_request_headers("relay.example");
        assert!(
            headers.iter().all(|(name, _)| name != "authorization"),
            "a CONNECT-IP request must not carry a credential"
        );
    }

    #[test]
    fn request_without_capsule_protocol_is_rejected() {
        let error =
            validate_connect_ip_request(pairs(&[("content-type", "text/plain")])).unwrap_err();
        assert!(matches!(error, ProtocolError::RejectedRequest { .. }));

        let error = validate_connect_ip_request(pairs(&[("capsule-protocol", "?0")])).unwrap_err();
        assert!(matches!(error, ProtocolError::RejectedRequest { .. }));
    }

    #[test]
    fn response_validation() {
        assert_eq!(
            validate_connect_ip_response(pairs(&[(":status", "200"), ("capsule-protocol", "?1")])),
            Ok(())
        );
        assert!(validate_connect_ip_response(pairs(&[(":status", "200")])).is_err());
        assert!(
            validate_connect_ip_response(pairs(&[(":status", "401"), ("capsule-protocol", "?1")]))
                .is_err()
        );
        assert_eq!(
            validate_connect_ip_response(pairs(&[(":status", "403")])),
            Err(ProtocolError::UnknownConnector)
        );
        assert!(validate_connect_ip_response(pairs(&[])).is_err());
    }

    #[test]
    fn datagram_payload_round_trip() {
        let packet = [0x45u8, 0x00, 0x00, 0x14];
        let encoded = encode_ip_datagram(&packet);
        assert_eq!(encoded, vec![0x00, 0x45, 0x00, 0x00, 0x14]);
        assert_eq!(decode_ip_datagram(&encoded), Ok(&packet[..]));
    }

    #[test]
    fn datagram_with_other_context_is_rejected() {
        assert_eq!(
            decode_ip_datagram(&[0x01, 0x45]),
            Err(ProtocolError::UnexpectedContextId { context_id: 1 })
        );
        assert_eq!(
            decode_ip_datagram(&[]),
            Err(ProtocolError::TruncatedCapsule)
        );
    }

    #[test]
    fn an_entry_says_one_of_three_things() {
        let host = AssignedAddress::host(1, Ipv4Addr::new(100, 96, 0, 2));
        assert_eq!(
            host.meaning(),
            Assignment::Host(Ipv4Addr::new(100, 96, 0, 2))
        );

        // A relay that cannot satisfy a request answers with the all-zero
        // address at the maximum prefix length, not with an error.
        let refused = AssignedAddress::unsatisfiable(1);
        assert_eq!(refused.meaning(), Assignment::Unsatisfiable);

        // The same entries read as requests: one names an address, one does not.
        let wanted = Ipv4Addr::new(100, 96, 0, 9);
        assert_eq!(
            AssignedAddress::host(1, wanted).requested_address(),
            Some(wanted)
        );
        assert_eq!(AssignedAddress::any_ipv4(1).requested_address(), None);

        let subnet = AssignedAddress {
            request_id: 1,
            address: Ipv4Addr::new(10, 0, 0, 0),
            prefix_len: 8,
        };
        assert_eq!(
            subnet.meaning(),
            Assignment::Subnet {
                address: Ipv4Addr::new(10, 0, 0, 0),
                prefix_len: 8
            }
        );

        // "Any IPv4 address" is a request, never a usable assignment.
        assert_eq!(
            AssignedAddress::any_ipv4(FIRST_REQUEST_ID).meaning(),
            Assignment::Subnet {
                address: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0
            }
        );
    }

    #[test]
    fn address_assign_capsule_round_trip() {
        let capsule = Capsule::AddressAssign(vec![AssignedAddress {
            request_id: 7,
            address: Ipv4Addr::new(100, 96, 0, 2),
            prefix_len: 32,
        }]);
        let encoded = capsule.encode();
        assert_eq!(&encoded[..], &[0x01, 0x07, 0x07, 0x04, 100, 96, 0, 2, 32]);

        let (decoded, consumed) = Capsule::decode(&encoded).unwrap();
        assert_eq!(decoded, capsule);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn route_advertisement_capsule_round_trip() {
        let capsule = Capsule::RouteAdvertisement(vec![AdvertisedRoute {
            start: Ipv4Addr::new(100, 96, 0, 0),
            end: Ipv4Addr::new(100, 96, 255, 255),
            protocol: 0,
        }]);
        let encoded = capsule.encode();
        let (decoded, consumed) = Capsule::decode(&encoded).unwrap();
        assert_eq!(decoded, capsule);
        assert_eq!(consumed, encoded.len());
    }

    #[test]
    fn unknown_capsules_are_preserved_and_trailing_bytes_left() {
        let mut bytes = Capsule::Unknown {
            capsule_type: 0x2a,
            payload: Bytes::from_static(b"hi"),
        }
        .encode()
        .to_vec();
        bytes.extend_from_slice(&[0xee, 0xee]);

        let (decoded, consumed) = Capsule::decode(&bytes).unwrap();
        assert_eq!(
            decoded,
            Capsule::Unknown {
                capsule_type: 0x2a,
                payload: Bytes::from_static(b"hi")
            }
        );
        assert_eq!(consumed, bytes.len() - 2);
    }

    #[test]
    fn truncated_capsules_ask_for_more_data() {
        let encoded = Capsule::AddressRequest(vec![AssignedAddress {
            request_id: 0,
            address: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        }])
        .encode();
        for cut in 0..encoded.len() {
            assert_eq!(
                Capsule::decode(&encoded[..cut]),
                Err(ProtocolError::TruncatedCapsule),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn decoder_reassembles_capsules_split_across_chunks() {
        let first = Capsule::AddressRequest(vec![AssignedAddress {
            request_id: 1,
            address: Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        }]);
        let second = Capsule::Unknown {
            capsule_type: 0x40,
            payload: Bytes::from_static(b"xyz"),
        };
        let mut stream = first.encode().to_vec();
        stream.extend_from_slice(&second.encode());

        let mut decoder = CapsuleDecoder::new();
        let mut received = Vec::new();
        for byte in &stream {
            received.extend(decoder.push(std::slice::from_ref(byte)).unwrap());
        }
        assert_eq!(received, vec![first, second]);
    }

    #[test]
    fn malformed_capsule_payloads_are_errors_not_panics() {
        // ADDRESS_ASSIGN with an IPv6 entry.
        let ipv6 = [0x01, 0x03, 0x00, 0x06, 0x00];
        assert!(matches!(
            Capsule::decode(&ipv6),
            Err(ProtocolError::InvalidCapsule { .. })
        ));

        // Prefix length above 32.
        let bad_prefix = [0x01, 0x07, 0x00, 0x04, 1, 2, 3, 4, 40];
        assert!(matches!(
            Capsule::decode(&bad_prefix),
            Err(ProtocolError::InvalidCapsule { .. })
        ));

        // Route whose start is after its end.
        let bad_route = [0x03, 0x0a, 0x04, 10, 0, 0, 9, 10, 0, 0, 1, 0];
        assert!(matches!(
            Capsule::decode(&bad_route),
            Err(ProtocolError::InvalidCapsule { .. })
        ));

        // Absurd declared length.
        let huge = [0x01, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(matches!(
            Capsule::decode(&huge),
            Err(ProtocolError::InvalidCapsule { .. })
        ));

        for len in 0..12 {
            for fill in [0x00u8, 0x01, 0x03, 0x40, 0xff] {
                let _ = Capsule::decode(&vec![fill; len]);
            }
        }
    }
}
