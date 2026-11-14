//! Chord's certificate authority.
//!
//! Connectors prove who they are with a certificate whose private key they
//! generated themselves. This crate is where a connector gets its first one:
//! [`enrollment`] trades a one-time token for a certificate signed by the
//! connector CA (whose signing code is `chord_identity::issuance`), behind the
//! HTTPS endpoint in [`server`], and [`dev_pki`] creates a complete throwaway
//! PKI for development and tests, so neither ever needs a verification
//! bypass. It also issues each relay the certificate it proves itself with,
//! and signs a permissions file for running with no control plane.
//!
//! The `chord` binary runs it as `chord ca …` through [`cli::run`]: `init`,
//! `issue` and `sign`. Where enrollment tokens are kept is the caller's
//! choice, through [`store::EnrollmentStore`]; this crate holds only the
//! in-memory one.

// Tests may unwrap freely; the ban only protects runtime paths.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cli;
pub mod dev_pki;
pub mod enrollment;
pub mod permission_rule;
pub mod permissions;
pub mod server;
pub mod sign;
pub mod store;
pub mod tokens;

pub use dev_pki::{
    DEV_CA_LIFETIME, DevPki, DevPkiError, DevPkiOptions, IdentityShape, IssuedRelayCertificate,
};

/// The PKI layout, defined in `chord-identity` and re-exported because every
/// user of a development PKI needs it.
pub use chord_identity::pki_files;
