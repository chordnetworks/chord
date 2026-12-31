//! Concepts shared by the Chord agent and relay.
//!
//! Everything here is deliberately independent of QUIC, HTTP/3, and the
//! operating system so that it can be unit tested in isolation and reused by
//! either binary. Library-specific glue lives in the binaries themselves, and
//! certificate handling in `chord-identity`.
//!
//! Two modules are the exception, because every binary starts and stops the
//! same way: [`tracing`] sets up logging, and [`shutdown`] says when the
//! process has been asked to stop.

// Tests may unwrap freely; the ban only protects runtime networking paths.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod backoff;
pub mod config;
pub mod enrollment;
pub mod error;
pub mod icmp;
pub mod identity;
pub mod interface;
pub mod ip;
pub mod packet;
pub mod policy;
pub mod protocol;
pub mod route;
pub mod shutdown;
pub mod tracing;
pub mod tunnel;
pub mod varint;

pub use backoff::Backoff;
pub use config::{HttpsEndpoint, HttpsUrl};
pub use error::{ConfigError, PacketError, ProtocolError, TransportError};
pub use identity::{ConnectorId, IdentityError, RelayName, TrustDomain};
pub use interface::NetworkInterface;
pub use ip::{
    OverlayAddress, OverlayNetwork, OverlayNetworkError, OverlayNetworkId, ScopedAddress, SessionId,
};
pub use packet::{
    INTERFACE_MTU, IpPacket, IpProtocol, MAX_PACKET_SIZE, OVERLAY_MTU, SEALING_OVERHEAD, Transport,
};
pub use policy::{
    ConnectorPolicy, Grant, GrantProtocol, PacketFilter, PolicyError, Port, PortRange, Refusal,
    RefusalNotices,
};
pub use route::Route;
pub use tunnel::IpTunnel;
