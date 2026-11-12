//! Structured logging setup shared by both binaries.

use tracing_subscriber::EnvFilter;

/// Installs the global tracing subscriber. The level is taken from `RUST_LOG`
/// and defaults to `info`, which logs lifecycle events (connections, sessions,
/// routes) but never individual packets.
pub fn init() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
}
