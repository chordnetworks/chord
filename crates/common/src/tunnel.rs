//! The packet-oriented view of a CONNECT-IP session.

use crate::error::TransportError;
use crate::packet::IpPacket;

/// A bidirectional IP packet tunnel: to the relay from an agent's point of
/// view, or to one agent from the relay's.
///
/// This is the boundary between overlay logic and the MASQUE/HTTP/3/QUIC
/// machinery. Callers send and receive whole IP packets; they never see
/// streams, datagram flow ids, or capsules. The concrete implementation is
/// built on tokio-quiche, but a different HTTP/3 stack could implement this
/// trait without changes above it.
pub trait IpTunnel {
    /// Sends one packet towards the peer. The packet is delivered
    /// best-effort, like a UDP datagram: a dropped packet is not an error.
    /// Only a lost connection is.
    fn send_packet(
        &mut self,
        packet: &IpPacket,
    ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send;

    /// Waits for the next packet from the peer. Malformed packets are
    /// dropped inside the tunnel and never surface here.
    fn recv_packet(
        &mut self,
    ) -> impl std::future::Future<Output = Result<IpPacket, TransportError>> + Send;
}
