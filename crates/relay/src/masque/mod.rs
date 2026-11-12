//! Server side of MASQUE CONNECT-IP (RFC 9484) over tokio-quiche.
//!
//! Wire formats live in `chord_common::protocol`. This module validates
//! incoming Extended CONNECT requests, answers them, and moves IP packets
//! between the HTTP/3 datagram flow and the relay's session queues.

mod capsules;
mod connect_ip;

pub use connect_ip::{ConnectIpSession, DatagramFlow, RejectedRequest, SessionEvent};
