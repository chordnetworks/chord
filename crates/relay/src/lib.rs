//! Chord relay: the public server every connector connects to.
//!
//! The `chord` binary runs it as `chord relay …` through [`cli::run`]; the
//! rest is a library so the server can be started in-process by
//! integration tests.

// Tests may unwrap freely; the ban only protects runtime networking paths.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
// Milestone stubs: async fns that do not await yet. Remove once implemented.
#![allow(clippy::unused_async)]

pub mod auth;
pub mod cli;
pub mod cluster;
pub mod config;
pub mod connection;
pub mod control;
pub mod documents;
pub mod expiry_warnings;
pub mod forwarding;
pub mod identity;
pub mod ipam;
pub mod masque;
pub mod metrics;
pub mod overlay;
pub mod print_traffic;
pub mod reached;
pub mod routing;
pub mod server;
pub mod sessions;
pub mod signed_file;
