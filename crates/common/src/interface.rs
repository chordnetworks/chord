//! The packet-oriented view of a local network interface.

use crate::error::TransportError;
use crate::packet::IpPacket;

/// A local interface (in practice a Linux TUN device) that hands the agent
/// packets the kernel wants to send into the overlay, and accepts packets the
/// agent wants the kernel to deliver locally.
///
/// Callers never touch file descriptors, ioctls or routing tables; those live
/// in the implementation.
pub trait NetworkInterface {
    /// Waits for the next packet the operating system routed into the overlay.
    fn read_packet(
        &mut self,
    ) -> impl std::future::Future<Output = Result<IpPacket, TransportError>> + Send;

    /// Injects a packet as if it had arrived on this interface.
    fn write_packet(
        &mut self,
        packet: &IpPacket,
    ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send;
}
