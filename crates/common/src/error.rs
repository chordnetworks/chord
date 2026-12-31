//! Error types, split by the kind of failure so callers can react
//! appropriately: a malformed packet is dropped, a protocol violation closes a
//! session, a transport failure triggers reconnection, and a configuration
//! error stops the process before it starts.

use std::net::Ipv4Addr;

use thiserror::Error;

use crate::packet::IpProtocol;

/// A problem with the process configuration (flags, files, certificates).
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid relay endpoint {endpoint:?}: {reason}")]
    InvalidHttpsEndpoint { endpoint: String, reason: String },

    #[error("failed to read {path}: {source}")]
    UnreadableFile {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid configuration in {path}: {reason}")]
    Invalid { path: String, reason: String },
}

/// An IP packet that cannot be safely handled.
///
/// Packets arrive from untrusted peers, so every variant here must be
/// producible without panicking.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("packet is {len} bytes, shorter than the {min} byte IPv4 header")]
    TooShort { len: usize, min: usize },

    #[error("packet is {len} bytes, larger than the {max} byte limit")]
    TooLarge { len: usize, max: usize },

    #[error("unsupported IP version {version}; only IPv4 is supported")]
    UnsupportedVersion { version: u8 },

    #[error("IPv4 header length field {ihl} is below the minimum of 5")]
    InvalidHeaderLength { ihl: u8 },

    #[error("IPv4 total length field {declared} does not match the {actual} bytes received")]
    LengthMismatch { declared: usize, actual: usize },

    #[error(
        "packet source {packet_source} does not match the session's assigned address {assigned}"
    )]
    SpoofedSource {
        packet_source: Ipv4Addr,
        assigned: Ipv4Addr,
    },

    #[error("{protocol} packet carries {len} bytes, too few to hold its {needed}-byte header")]
    TruncatedHeader {
        protocol: IpProtocol,
        len: usize,
        needed: usize,
    },

    #[error(
        "a later piece of a split TCP packet starts {offset} bytes in, inside the header its \
         first piece was judged on"
    )]
    FragmentInsideHeader { offset: usize },
}

/// A violation of the CONNECT-IP or capsule protocol by the peer.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("{0} is not implemented yet")]
    Unimplemented(&'static str),

    #[error("capsule payload is truncated")]
    TruncatedCapsule,

    #[error("capsule type {capsule_type} has an invalid payload: {reason}")]
    InvalidCapsule { capsule_type: u64, reason: String },

    #[error("HTTP datagram uses context id {context_id}; only context id 0 carries IP packets")]
    UnexpectedContextId { context_id: u64 },

    #[error("CONNECT-IP request rejected: {reason}")]
    RejectedRequest { reason: String },

    #[error("the relay does not know this connector (it answered 403)")]
    UnknownConnector,

    #[error("a key-agreement message is not valid: {0}")]
    InvalidKeyAgreement(&'static str),
}

/// A failure of the underlying QUIC/HTTP/3 transport or the local network
/// interface. These are usually recoverable by reconnecting.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("{0} is not implemented yet")]
    Unimplemented(&'static str),

    #[error("failed to bind UDP socket {address}: {source}")]
    Bind {
        address: String,
        #[source]
        source: std::io::Error,
    },

    #[error("QUIC handshake with {peer} failed: {reason}")]
    Handshake { peer: String, reason: String },

    #[error("HTTP/3 error: {0}")]
    Http(String),

    #[error("relay answered {status} to {request}")]
    UnexpectedStatus { request: String, status: u16 },

    /// The relay holds no document for this connector. Told apart from the
    /// other refusals because it is what a connector that was only just added
    /// may hear, for the moment until the relay is told of it.
    #[error("the relay does not know this connector (it answered 403)")]
    UnknownConnector,

    #[error("connection closed by peer")]
    ConnectionClosed,

    /// The relay said it is stopping on purpose. Told apart from
    /// `ConnectionClosed` so the reason recorded for the disconnect is not
    /// mistaken for a failure.
    #[error("the relay is shutting down")]
    RelayShuttingDown,

    #[error("failed to send packet: {0}")]
    Send(String),

    #[error("failed to receive packet: {0}")]
    Receive(String),

    #[error("network interface error: {0}")]
    Interface(#[from] std::io::Error),

    #[error("failed to {action}: {reason}")]
    Configure { action: String, reason: String },

    #[error("{0} is only supported on Linux")]
    UnsupportedPlatform(&'static str),
}
