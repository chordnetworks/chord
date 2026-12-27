//! The control service between Chord's control plane and its agents.
//!
//! This crate is the one definition both ends compile against, so an agent
//! and the control plane cannot disagree about what a message means:
//!
//! - [`v1`] is the generated code for `proto/chord/control/v1/control.proto`:
//!   the messages, and a tonic client and server for the `Control` service.
//! - [`configuration`] is what a document tells a connector, in Chord's own
//!   types, validated as it is built: the only form either end handles.
//! - [`document`] signs and verifies desired-state documents — `COSE_Sign1` with
//!   the signing certificate carried inside — so configuration cannot be
//!   forged anywhere between the compiler and the agent.
//! - [`signed_file`] reads and writes the file `chord ca sign` makes: every
//!   connector's document, for running with no control plane.
//! - [`generation`] decides whether a document is stale, already applied or
//!   newer, and [`version`] whether two programs can talk at all.
//!
//! Who a caller *is* is not decided here: that comes from its certificate, via
//! `chord-identity`. Nothing in a message is trusted to say it.

// Tests may unwrap freely; the ban only protects runtime paths.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod configuration;
pub mod document;
pub mod generation;
pub mod session;
pub mod signed_file;
pub mod transport;
pub mod version;

/// Generated from `control.proto`. Kept out of the crate's own lints: the
/// generator's style is not ours to choose.
#[allow(
    clippy::all,
    clippy::pedantic,
    missing_debug_implementations,
    unreachable_pub
)]
pub mod v1 {
    tonic::include_proto!("chord.control.v1");
}

pub use configuration::{ConfigurationError, ConnectorConfiguration, RenewalOverrides};
pub use document::{
    DocumentError, DocumentSigner, DocumentVerifier, SCHEMA_VERSION, SignedDocument, SigningError,
    VerifiedDocument, signer_expiry,
};

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::v1::{AgentMessage, ServerMessage};

    /// A message kind added in a later version arrives as a field this
    /// program has never heard of. It must decode — as an envelope with no
    /// kind — so the receiver can log it and carry on rather than drop the
    /// session.
    #[test]
    fn an_unknown_message_kind_decodes_as_an_empty_envelope() {
        // Field 99, varint 1: a oneof variant nobody has defined yet.
        let from_the_future = [0x98, 0x06, 0x01];
        let agent = AgentMessage::decode(&from_the_future[..]).unwrap();
        assert!(agent.kind.is_none());
        let server = ServerMessage::decode(&from_the_future[..]).unwrap();
        assert!(server.kind.is_none());
    }
}
