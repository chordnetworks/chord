//! Chord's connector: joins this Linux machine to the overlay network.
//!
//! The `chord` binary runs it as `chord connector …` through [`cli::run`];
//! the rest is a library so the components can be exercised from
//! integration tests.

// Tests may unwrap freely; the ban only protects runtime networking paths.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
// Milestone stubs: async fns that do not await yet. Remove once implemented.
#![allow(clippy::unused_async)]

pub mod cli;
pub mod client;
pub mod config;
pub mod control;
pub mod desired_state;
pub mod encryption;
pub mod enroll;
pub mod expiry;
mod files;
pub mod fronting;
pub mod https;
pub mod identity;
pub mod identity_secret;
pub mod join;
pub mod join_token;
pub mod local_policy;
pub mod masque;
#[cfg(target_os = "linux")]
pub mod netlink;
pub mod node;
pub mod observed;
pub mod over_ssh;
pub mod ports;
pub mod relays;
pub mod renewal;
pub mod routes;
pub mod signed_file;
pub mod ssh;
pub mod state;
pub mod status;
pub mod tls;
pub mod tun;
pub mod uninstall;
pub mod user_space;
