//! Which programs can talk to each other.
//!
//! Two numbers are negotiated, and both are in the protocol from its first
//! release because neither can be added afterwards — the programs that would
//! not understand them are the ones already installed:
//!
//! - **The protocol version** says whether two programs speak the same
//!   control protocol. Same major version: they do, and a higher minor version
//!   only ever adds things the other side can ignore. Different major: they do
//!   not, and the session is refused.
//! - **The agent's version against the gateway's minimum.** An agent older
//!   than the minimum stops asking for desired state and keeps forwarding on
//!   the configuration it already has. It never exits: raising the minimum
//!   must not take every old connector's traffic down with it.

use crate::v1::ProtocolVersion;

/// The control protocol this code speaks.
pub const PROTOCOL_MAJOR: u32 = 1;
pub const PROTOCOL_MINOR: u32 = 0;

pub fn protocol() -> ProtocolVersion {
    ProtocolVersion {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
    }
}

/// Whether a peer announcing `peer` speaks a protocol this code understands.
/// A peer that announces no version at all does not.
pub fn speaks_our_protocol(peer: Option<&ProtocolVersion>) -> bool {
    peer.is_some_and(|peer| peer.major == PROTOCOL_MAJOR)
}

/// Whether `running` is at least `minimum`, comparing dotted numbers
/// (`0.1.0`) part by part. `None` when either is not such a version — the
/// caller decides what an unreadable minimum means, rather than this guessing.
pub fn is_at_least(running: &str, minimum: &str) -> Option<bool> {
    Some(parse(running)? >= parse(minimum)?)
}

fn parse(version: &str) -> Option<Vec<u64>> {
    // Ignore any pre-release or build suffix: `1.2.3-rc1` compares as 1.2.3.
    let core = version.split(['-', '+']).next()?;
    core.split('.').map(|part| part.parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_major_version_is_compatible_and_another_is_not() {
        assert!(speaks_our_protocol(Some(&ProtocolVersion {
            major: PROTOCOL_MAJOR,
            minor: PROTOCOL_MINOR + 7,
        })));
        assert!(!speaks_our_protocol(Some(&ProtocolVersion {
            major: PROTOCOL_MAJOR + 1,
            minor: 0,
        })));
        assert!(!speaks_our_protocol(None));
    }

    #[test]
    fn versions_compare_part_by_part() {
        assert_eq!(is_at_least("0.1.0", "0.1.0"), Some(true));
        assert_eq!(is_at_least("0.10.0", "0.9.9"), Some(true));
        assert_eq!(is_at_least("0.1.0", "0.2.0"), Some(false));
        assert_eq!(is_at_least("1.2.3-rc1", "1.2.3"), Some(true));
        // A connector names its build after a `+`, which is never compared.
        assert_eq!(
            is_at_least("0.1.0+3f9c2ab1c4de-uncommitted-7d41a0e2", "0.1.0"),
            Some(true)
        );
        assert_eq!(is_at_least("0.1.0+3f9c2ab1c4de", "0.2.0"), Some(false));
        assert_eq!(is_at_least("not a version", "0.1.0"), None);
        assert_eq!(is_at_least("0.1.0", ""), None);
    }
}
