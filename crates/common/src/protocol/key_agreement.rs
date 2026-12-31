//! What two connectors say to each other to agree keys, on the wire.
//!
//! These messages are Chord's, not CONNECT-IP's. They travel as IPv4 packets
//! from one connector's overlay address to the other's, so a relay carries
//! them the way it carries everything else:
//!
//! ```text
//! IPv4 header, protocol 253 | kind (1) | body
//!
//! kind 1, hello      time (8) | newest seen (8) | asks (1) | WireGuard key (32)
//!                    | signature length (1) | signature
//!                    | certificates (1) | each: length (2), DER
//! kind 2, WireGuard  one of WireGuard's own messages, as its library wrote it
//! ```
//!
//! A *hello* says which `WireGuard` key a connector is using now, and proves
//! it: the signature is by its certificate's private key, and
//! [`Hello::signed_bytes`] is what it covers.

use std::net::Ipv4Addr;

use bytes::Bytes;

use crate::error::{PacketError, ProtocolError};
use crate::identity::ConnectorId;
use crate::packet::{IpPacket, IpProtocol, OVERLAY_MTU};

/// The IPv4 protocol number these messages use: one of the two set aside for
/// uses like this one, which no operating system answers on (RFC 3692 §2.1).
pub const KEY_AGREEMENT_PROTOCOL: IpProtocol = IpProtocol::Other(253);

const KIND_HELLO: u8 = 1;
const KIND_WIREGUARD: u8 = 2;

pub const WIREGUARD_KEY_LEN: usize = 32;

/// The most certificates a hello is read with: a connector's, and a CA or two
/// between it and the root the other side already has.
const MOST_CERTIFICATES: usize = 3;

/// The start of everything a connector's certificate signs here. The same key
/// also signs TLS handshakes, whose signed bytes start with 64 spaces
/// (RFC 8446 §4.4.3), and certificate requests, which start as DER does, so a
/// signature made for one can never be taken for one made for another.
const SIGNATURE_LABEL: &[u8] = b"Chord connector-to-connector key, version 1\0";

/// One message, whichever side it is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAgreement {
    Hello(Hello),
    WireGuard(Bytes),
}

/// A connector's statement of the `WireGuard` key it is using now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// When the sender stated this, in milliseconds since 1970. A later one
    /// replaces an earlier one, never the reverse, so one recorded and sent
    /// again by somebody in the middle changes nothing.
    pub time: u64,
    /// The `time` of the newest hello the sender has accepted from whoever
    /// this is to, or zero for none. It tells the receiver whether its own
    /// has arrived.
    pub newest_seen: u64,
    /// Whether the sender has yet to hear that this one arrived. One that
    /// asks is answered with a hello that does not, so two connectors never
    /// answer each other without end.
    pub asks: bool,
    pub key: [u8; WIREGUARD_KEY_LEN],
    /// ECDSA over [`Hello::signed_bytes`], as DER.
    pub signature: Bytes,
    /// The sender's certificate as DER, then the CA's that issued it.
    pub certificates: Vec<Bytes>,
}

impl Hello {
    /// What the signature covers: what it is for, who says it and to whom,
    /// and everything the hello states. Naming the receiver keeps a hello
    /// made for one connector from being shown to another.
    pub fn signed_bytes(&self, sender: ConnectorId, receiver: ConnectorId) -> Vec<u8> {
        let mut signed = SIGNATURE_LABEL.to_vec();
        // A connector's id has one spelling, of one length, so these run
        // together without a separator.
        signed.extend_from_slice(sender.to_string().as_bytes());
        signed.extend_from_slice(receiver.to_string().as_bytes());
        signed.extend_from_slice(&self.time.to_be_bytes());
        signed.extend_from_slice(&self.newest_seen.to_be_bytes());
        signed.push(u8::from(self.asks));
        signed.extend_from_slice(&self.key);
        signed
    }
}

impl KeyAgreement {
    /// The message as a packet from one connector's address to the other's.
    pub fn between(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> Result<IpPacket, PacketError> {
        let packet =
            IpPacket::between(source, destination, KEY_AGREEMENT_PROTOCOL, &self.encode())?;
        if packet.len() > OVERLAY_MTU {
            return Err(PacketError::TooLarge {
                len: packet.len(),
                max: OVERLAY_MTU,
            });
        }
        Ok(packet)
    }

    /// Whether `packet` is one of these messages. An envelope never is: it
    /// may carry a packet some program sent on the same protocol number.
    pub fn is_in(packet: &IpPacket) -> bool {
        packet.protocol() == KEY_AGREEMENT_PROTOCOL && !packet.is_envelope()
    }

    fn encode(&self) -> Vec<u8> {
        let hello = match self {
            Self::WireGuard(message) => return [&[KIND_WIREGUARD], message.as_ref()].concat(),
            Self::Hello(hello) => hello,
        };
        let mut body = vec![KIND_HELLO];
        body.extend_from_slice(&hello.time.to_be_bytes());
        body.extend_from_slice(&hello.newest_seen.to_be_bytes());
        body.push(u8::from(hello.asks));
        body.extend_from_slice(&hello.key);
        // Each length saturates rather than wraps. What does not fit is then
        // refused by the size check in `between`, or by whoever reads it.
        body.push(u8::try_from(hello.signature.len()).unwrap_or(u8::MAX));
        body.extend_from_slice(&hello.signature);
        body.push(u8::try_from(hello.certificates.len()).unwrap_or(u8::MAX));
        for certificate in &hello.certificates {
            let length = u16::try_from(certificate.len()).unwrap_or(u16::MAX);
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(certificate);
        }
        body
    }

    /// Reads the message in a packet's payload. Never panics on malformed
    /// input.
    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut rest = Reader(payload);
        match rest.byte()? {
            KIND_WIREGUARD => Ok(Self::WireGuard(Bytes::copy_from_slice(rest.0))),
            KIND_HELLO => {
                let time = rest.number()?;
                let newest_seen = rest.number()?;
                let asks = match rest.byte()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtocolError::InvalidKeyAgreement("neither yes nor no")),
                };
                let key = rest.array()?;
                let signature_length = usize::from(rest.byte()?);
                let signature = Bytes::copy_from_slice(rest.take(signature_length)?);
                let count = usize::from(rest.byte()?);
                if count == 0 || count > MOST_CERTIFICATES {
                    return Err(ProtocolError::InvalidKeyAgreement(
                        "too many certificates, or none",
                    ));
                }
                let certificates = (0..count)
                    .map(|_| {
                        let length = usize::from(u16::from_be_bytes(rest.array()?));
                        Ok(Bytes::copy_from_slice(rest.take(length)?))
                    })
                    .collect::<Result<_, ProtocolError>>()?;
                if !rest.0.is_empty() {
                    return Err(ProtocolError::InvalidKeyAgreement("bytes after its end"));
                }
                Ok(Self::Hello(Hello {
                    time,
                    newest_seen,
                    asks,
                    key,
                    signature,
                    certificates,
                }))
            }
            _ => Err(ProtocolError::InvalidKeyAgreement("an unknown kind")),
        }
    }
}

/// The part of a message not read yet.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], ProtocolError> {
        let (taken, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(ProtocolError::InvalidKeyAgreement("it is cut short"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn array<const LENGTH: usize>(&mut self) -> Result<[u8; LENGTH], ProtocolError> {
        self.take(LENGTH)?
            .try_into()
            .map_err(|_| ProtocolError::InvalidKeyAgreement("it is cut short"))
    }

    fn byte(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.array::<1>()?[0])
    }

    fn number(&mut self) -> Result<u64, ProtocolError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Hello {
        Hello {
            time: 1_798_000_000_000,
            newest_seen: 7,
            asks: true,
            key: [9; WIREGUARD_KEY_LEN],
            signature: Bytes::from(vec![1; 71]),
            certificates: vec![Bytes::from(vec![2; 520]), Bytes::from(vec![3; 404])],
        }
    }

    #[test]
    fn a_message_comes_back_as_it_was_sent() {
        let source = Ipv4Addr::new(100, 96, 0, 2);
        let destination = Ipv4Addr::new(100, 96, 0, 3);
        for message in [
            KeyAgreement::Hello(hello()),
            KeyAgreement::WireGuard(Bytes::from_static(b"\x01\0\0\0handshake")),
        ] {
            let packet = message.between(source, destination).unwrap();
            assert!(KeyAgreement::is_in(&packet));
            assert_eq!(KeyAgreement::decode(packet.payload()), Ok(message));
        }
    }

    /// Cut short anywhere, with a byte too many, or with a count that lies.
    #[test]
    fn a_damaged_hello_is_refused() {
        let whole = KeyAgreement::Hello(hello()).encode();
        for length in 0..whole.len() {
            assert!(KeyAgreement::decode(&whole[..length]).is_err(), "{length}");
        }
        assert!(KeyAgreement::decode(&[&whole[..], &[0]].concat()).is_err());
        for count in [0, 1, 3, 255] {
            let mut lying = whole.clone();
            lying[1 + 8 + 8 + 1 + 32 + 1 + 71] = count;
            assert!(KeyAgreement::decode(&lying).is_err(), "{count}");
        }
    }

    #[test]
    fn a_hello_too_long_for_one_packet_is_not_sent() {
        let mut too_long = hello();
        too_long.certificates.push(Bytes::from(vec![4; 600]));
        let sent = KeyAgreement::Hello(too_long).between(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
        assert!(matches!(sent, Err(PacketError::TooLarge { .. })));
    }
}
