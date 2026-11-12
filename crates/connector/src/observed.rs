//! What the agent can see of itself, for the control plane.
//!
//! The node knows about the tunnel; the control session knows about
//! configuration, the clock and its own version. [`TunnelStatus`] is the
//! node's half, published on a watch channel; the control session combines
//! it with its own half into the `ObservedState` it reports, and reports it
//! only when it changes.

use chord_common::{HttpsUrl, OverlayAddress};
use chord_proto::v1::{AddressMismatch, ObservedState};

/// The node's view of its tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelStatus {
    pub up: bool,
    /// The relay the tunnel is to, or was last to.
    pub relay: Option<HttpsUrl>,
    /// Whether that relay is one the configuration names. False while a move
    /// is stuck, and always false under `--relay`.
    pub on_assigned_relay: bool,
    pub reconnects: u64,
    pub last_disconnect_reason: Option<String>,
    /// Set while a relay assigns an address the configuration does not.
    pub address_mismatch: Option<Mismatch>,
}

/// An address the configuration names and a relay contradicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mismatch {
    pub in_configuration: OverlayAddress,
    pub assigned_by_relay: OverlayAddress,
}

/// The control session's half.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionFacts {
    pub applied_generation: u64,
    pub certificate_expires_unix_seconds: i64,
    pub clock_skew_millis: i64,
    pub below_minimum_version: bool,
}

/// Both halves, as the control plane receives them.
pub fn observed_state(tunnel: &TunnelStatus, session: SessionFacts) -> ObservedState {
    ObservedState {
        tunnel_up: tunnel.up,
        relay: tunnel
            .relay
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
        on_assigned_relay: tunnel.on_assigned_relay,
        applied_generation: session.applied_generation,
        reconnect_count: tunnel.reconnects,
        last_disconnect_reason: tunnel.last_disconnect_reason.clone().unwrap_or_default(),
        certificate_expires_unix_seconds: session.certificate_expires_unix_seconds,
        clock_skew_millis: session.clock_skew_millis,
        address_mismatch: tunnel.address_mismatch.map(|mismatch| AddressMismatch {
            in_configuration: mismatch.in_configuration.to_string(),
            assigned_by_relay: mismatch.assigned_by_relay.to_string(),
        }),
        below_minimum_version: session.below_minimum_version,
    }
}
