//! Client side of MASQUE CONNECT-IP (RFC 9484) over tokio-quiche.
//!
//! The wire formats (capsules, context ids, header names) are defined in
//! `chord_common::protocol`; this module only binds them to an HTTP/3
//! request and datagram flow.

mod capsules;
mod connect_ip;

pub use connect_ip::{ConnectIpTunnel, TunnelEvent};
