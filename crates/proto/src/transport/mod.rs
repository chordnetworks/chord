//! Carrying the control service over the network.
//!
//! The control session is gRPC over TLS on TCP. tonic provides the gRPC part;
//! this module provides everything around it, so neither the gateway nor the
//! agent wires TCP, TLS, HTTP/2 and tonic together itself:
//!
//! ```text
//! gateway  ControlListener::bind → serve(service)   accept TCP → TLS (demands a
//!                                                   connector's or a relay's
//!                                                   certificate) → HTTP/2 → the
//!                                                   service, told who is calling
//! agent,   dial(url, tls) → ControlChannel          resolve every address → TCP → TLS
//! relay                                             (presents its certificate) → HTTP/2
//! ```
//!
//! TLS is `BoringSSL` on both sides, configured by `chord-identity`, so the
//! control session verifies certificates with exactly the code the relay
//! uses. tonic's own transport, which would bring rustls and a second
//! certificate implementation, is deliberately not used.
//!
//! Who is calling is decided by the TLS handshake and handed to the service as
//! a [`VerifiedCaller`] on every request. A service reads it with
//! [`connector_caller`] or [`relay_caller`], each refusing the other kind;
//! nothing a client sends in a message can change it.

mod client;
mod server;

pub use client::{ControlChannel, ControlConnection, DialError, dial, jittered};
pub use server::{ControlListener, ListenError, VerifiedCaller, connector_caller, relay_caller};

/// HTTP/2 negotiated in the TLS handshake (ALPN), as gRPC requires.
const ALPN_H2: &[u8] = b"\x02h2";
