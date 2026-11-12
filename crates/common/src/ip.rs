//! Small domain types for overlay networks.
//!
//! Wrapping `Ipv4Addr` and friends in newtypes makes it impossible to confuse
//! an overlay address with, say, the relay's public address, and gives each
//! concept a place to grow behaviour later.
//!
//! Each customer has an overlay network of its own. An [`OverlayAddress`] is
//! only a number until it is known which network it is in, so anything that
//! finds a machine by address — routing, the cluster directory — takes a
//! [`ScopedAddress`], which says both.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// An IPv4 address inside the private overlay network (for example
/// `100.96.0.2`). This is the address a node is reachable at through the
/// tunnel, not any address on its physical network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OverlayAddress(pub Ipv4Addr);

impl OverlayAddress {
    pub fn new(address: Ipv4Addr) -> Self {
        Self(address)
    }

    pub fn as_ipv4(self) -> Ipv4Addr {
        self.0
    }
}

impl From<Ipv4Addr> for OverlayAddress {
    fn from(address: Ipv4Addr) -> Self {
        Self(address)
    }
}

impl fmt::Display for OverlayAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Names one customer's overlay network. Assigned by the Management API when
/// the network is allocated, and never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OverlayNetworkId(Uuid);

impl OverlayNetworkId {
    pub fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Parses the canonical lowercase hyphenated form and nothing else, for
    /// the reason [`crate::ConnectorId::parse`] gives: equal strings and equal
    /// ids must be the same thing.
    pub fn parse(text: &str) -> Result<Self, OverlayNetworkError> {
        let invalid = || OverlayNetworkError::InvalidId(text.to_owned());
        let id = Self(Uuid::try_parse(text).map_err(|_| invalid())?);
        if id.to_string() == text {
            Ok(id)
        } else {
            Err(invalid())
        }
    }

    /// How many bytes [`Self::to_bytes`] produces.
    pub const BYTE_LEN: usize = 16;

    /// The id in binary, for a format where its text would be wasteful: every
    /// packet forwarded between relays carries one.
    pub fn to_bytes(self) -> [u8; Self::BYTE_LEN] {
        self.0.into_bytes()
    }

    pub fn from_bytes(bytes: [u8; Self::BYTE_LEN]) -> Self {
        Self(Uuid::from_bytes(bytes))
    }
}

impl fmt::Display for OverlayNetworkId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

impl FromStr for OverlayNetworkId {
    type Err = OverlayNetworkError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl TryFrom<String> for OverlayNetworkId {
    type Error = OverlayNetworkError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<OverlayNetworkId> for String {
    fn from(id: OverlayNetworkId) -> Self {
        id.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OverlayNetworkError {
    #[error("{0:?} is not an overlay network id (expected a lowercase hyphenated UUID)")]
    InvalidId(String),

    #[error("{0:?} is not an IPv4 range in CIDR form")]
    InvalidRange(String),

    #[error("{0} is too small for an overlay network: it must hold the relay and a connector")]
    TooSmall(Ipv4Net),
}

/// One customer's private range (for example `100.71.16.0/20`), and which
/// network it is. Every [`OverlayAddress`] assigned in it falls inside the
/// range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OverlayNetwork {
    id: OverlayNetworkId,
    range: Ipv4Net,
}

impl OverlayNetwork {
    /// The longest prefix that still leaves room for the relay's address and
    /// one connector's, between the two addresses IPv4 reserves.
    const LONGEST_PREFIX: u8 = 30;

    pub fn new(id: OverlayNetworkId, range: Ipv4Net) -> Result<Self, OverlayNetworkError> {
        if range.prefix_len() > Self::LONGEST_PREFIX {
            return Err(OverlayNetworkError::TooSmall(range));
        }
        Ok(Self {
            id,
            // `100.71.16.9/20` and `100.71.16.0/20` are the same range.
            range: range.trunc(),
        })
    }

    /// Reads a network from the text it is stored and sent as: its id, and
    /// its range in CIDR form.
    pub fn parse(id: &str, range: &str) -> Result<Self, OverlayNetworkError> {
        let parsed_range = range
            .parse()
            .map_err(|_| OverlayNetworkError::InvalidRange(range.to_owned()))?;
        Self::new(OverlayNetworkId::parse(id)?, parsed_range)
    }

    pub fn id(&self) -> OverlayNetworkId {
        self.id
    }

    pub fn range(&self) -> Ipv4Net {
        self.range
    }

    pub fn contains(&self, address: OverlayAddress) -> bool {
        self.range.contains(&address.0)
    }

    /// The relay's own address inside the network: the first host address.
    /// Nodes can ping it to check the tunnel without another node present.
    pub fn gateway(&self) -> OverlayAddress {
        // Cannot overflow: a network is at least four addresses long.
        OverlayAddress(Ipv4Addr::from(u32::from(self.range.network()) + 1))
    }

    /// Whether a connector may hold `address`: it is inside the range, is not
    /// one of the two addresses IPv4 reserves, and is not the relay's.
    pub fn can_assign(&self, address: OverlayAddress) -> bool {
        self.contains(address)
            && address.0 != self.range.network()
            && address.0 != self.range.broadcast()
            && address != self.gateway()
    }

    /// `address`, said to be in this network.
    pub fn scoped(&self, address: OverlayAddress) -> ScopedAddress {
        ScopedAddress {
            network: self.id,
            address,
        }
    }
}

impl fmt::Display for OverlayNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.range, self.id)
    }
}

/// An address in a particular overlay network.
///
/// The same number can be assigned in two customers' networks, where it is two
/// different machines. Looking a machine up by this, rather than by the
/// number alone, is what makes a lookup in one customer's network unable to
/// return another customer's machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopedAddress {
    pub network: OverlayNetworkId,
    pub address: OverlayAddress,
}

impl fmt::Display for ScopedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} in {}", self.address, self.network)
    }
}

/// Splits an inclusive address range into the smallest set of CIDR prefixes
/// that covers exactly it.
///
/// RFC 9484 advertises reachability as address *ranges*, but a kernel routing
/// table only understands prefixes, so an advertisement has to be split before
/// it can become a route. `100.96.0.0`-`100.96.255.255` is one clean `/16`;
/// `100.96.0.1`-`100.96.0.6` is not, and becomes `/32`, `/30`, `/31`.
///
/// A reversed range covers nothing and yields no prefixes.
pub fn range_to_prefixes(start: Ipv4Addr, end: Ipv4Addr) -> Vec<Ipv4Net> {
    let (mut cursor, last) = (u32::from(start), u32::from(end));
    if cursor > last {
        return Vec::new();
    }

    let mut prefixes = Vec::new();
    loop {
        // A block of 2^n addresses must start on a multiple of 2^n, so the
        // low zero bits of `cursor` cap how large a block may start here. The
        // remaining addresses cap it again. Counting in u64 keeps both the
        // count and the step below exact when the range ends at
        // 255.255.255.255, where the u32 arithmetic would overflow.
        let alignment = if cursor == 0 {
            u32::BITS
        } else {
            cursor.trailing_zeros()
        };
        let remaining = u64::from(last - cursor) + 1;
        let largest_fitting = u64::BITS - 1 - remaining.leading_zeros();
        let block_bits = alignment.min(largest_fitting);

        let prefix = u8::try_from(u32::BITS - block_bits)
            .ok()
            .and_then(|prefix_len| Ipv4Net::new(Ipv4Addr::from(cursor), prefix_len).ok());
        match prefix {
            Some(prefix) => prefixes.push(prefix),
            // Unreachable: the prefix length is between 0 and 32 by
            // construction. Stopping rather than panicking keeps the
            // no-panic rule absolute.
            None => return prefixes,
        }

        // `block_bits` reaches 32 for a `/0`, so the step is computed in u64.
        // Anything past `last` ends the walk, which also covers the
        // conversion back that a step past the end would fail.
        let next = u64::from(cursor) + (1u64 << block_bits);
        match u32::try_from(next) {
            Ok(next) if next <= last => cursor = next,
            _ => return prefixes,
        }
    }
}

/// Identity of one CONNECT-IP session on the relay. A node that reconnects
/// gets a new session id; the old session must release its address first.
///
/// Serializable because a clustered relay records which session owns an
/// address in shared storage, and compares it back on release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "session-{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACME: &str = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20";

    fn network(range: &str) -> OverlayNetwork {
        OverlayNetwork::parse(ACME, range).unwrap()
    }

    fn address(text: &str) -> OverlayAddress {
        OverlayAddress(text.parse().unwrap())
    }

    #[test]
    fn a_network_contains_its_range_and_nothing_else() {
        let network = network("100.71.16.0/20");
        assert_eq!(network.to_string(), format!("100.71.16.0/20 ({ACME})"));
        assert!(network.contains(address("100.71.16.2")));
        assert!(network.contains(address("100.71.31.254")));
        assert!(!network.contains(address("100.71.32.1")));
        assert_eq!(network.gateway(), address("100.71.16.1"));
    }

    #[test]
    fn a_connector_may_hold_any_address_but_the_reserved_ones_and_the_relays() {
        let network = network("100.71.16.0/20");
        assert!(network.can_assign(address("100.71.16.2")));
        assert!(network.can_assign(address("100.71.31.254")));

        assert!(!network.can_assign(address("100.71.16.0")), "the network");
        assert!(!network.can_assign(address("100.71.16.1")), "the relay");
        assert!(!network.can_assign(address("100.71.31.255")), "broadcast");
        assert!(!network.can_assign(address("100.71.32.2")), "outside");
    }

    #[test]
    fn a_range_written_with_host_bits_is_the_same_network() {
        assert_eq!(network("100.71.16.9/20"), network("100.71.16.0/20"));
    }

    #[test]
    fn a_range_with_no_room_for_a_connector_is_not_a_network() {
        let id = OverlayNetworkId::parse(ACME).unwrap();
        for too_small in ["100.71.16.0/31", "255.255.255.255/32"] {
            let range: Ipv4Net = too_small.parse().unwrap();
            assert_eq!(
                OverlayNetwork::new(id, range),
                Err(OverlayNetworkError::TooSmall(range))
            );
        }
        assert!(OverlayNetwork::new(id, "100.71.16.0/30".parse().unwrap()).is_ok());
        assert_eq!(
            OverlayNetwork::parse(ACME, "not a range"),
            Err(OverlayNetworkError::InvalidRange("not a range".to_owned()))
        );
    }

    #[test]
    fn a_network_id_has_exactly_one_spelling() {
        assert_eq!(OverlayNetworkId::parse(ACME).unwrap().to_string(), ACME);
        assert!(OverlayNetworkId::parse(&ACME.to_uppercase()).is_err());
        assert!(OverlayNetworkId::parse("acme").is_err());
    }

    #[test]
    fn a_network_id_survives_its_binary_form() {
        let id = OverlayNetworkId::parse(ACME).unwrap();
        assert_eq!(OverlayNetworkId::from_bytes(id.to_bytes()), id);
        assert_eq!(id.to_bytes()[..2], [0x5f, 0x0c]);
    }

    #[test]
    fn the_same_number_in_two_networks_is_two_addresses() {
        let acme = network("100.71.16.0/20");
        let other = OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.71.16.0/20")
            .unwrap();
        let number = address("100.71.16.2");

        assert_ne!(acme.scoped(number), other.scoped(number));
        assert_eq!(
            acme.scoped(number).to_string(),
            format!("100.71.16.2 in {ACME}")
        );
    }

    fn prefixes(start: [u8; 4], end: [u8; 4]) -> Vec<String> {
        range_to_prefixes(Ipv4Addr::from(start), Ipv4Addr::from(end))
            .into_iter()
            .map(|prefix| prefix.to_string())
            .collect()
    }

    #[test]
    fn a_range_that_is_already_a_prefix_stays_one_prefix() {
        assert_eq!(
            prefixes([100, 96, 0, 0], [100, 96, 255, 255]),
            ["100.96.0.0/16"]
        );
    }

    #[test]
    fn a_single_address_is_a_host_route() {
        assert_eq!(
            prefixes([100, 96, 0, 2], [100, 96, 0, 2]),
            ["100.96.0.2/32"]
        );
    }

    #[test]
    fn an_unaligned_range_is_split_into_covering_prefixes() {
        // Neither endpoint is on a block boundary, so the range needs a small
        // prefix at each end and the largest aligned block in the middle.
        assert_eq!(
            prefixes([100, 96, 0, 1], [100, 96, 0, 6]),
            [
                "100.96.0.1/32",
                "100.96.0.2/31",
                "100.96.0.4/31",
                "100.96.0.6/32"
            ]
        );
    }

    #[test]
    fn a_range_is_covered_by_as_few_prefixes_as_possible() {
        // Three /16s worth of addresses, but only two prefixes: the first two
        // /16s merge into a /15 because the range starts on its boundary.
        assert_eq!(
            prefixes([100, 96, 0, 0], [100, 98, 255, 255]),
            ["100.96.0.0/15", "100.98.0.0/16"]
        );
    }

    #[test]
    fn the_whole_address_space_is_one_default_route() {
        // The arithmetic must not overflow at either end of the u32 space.
        assert_eq!(prefixes([0, 0, 0, 0], [255, 255, 255, 255]), ["0.0.0.0/0"]);
        assert_eq!(
            prefixes([255, 255, 255, 254], [255, 255, 255, 255]),
            ["255.255.255.254/31"]
        );
    }

    #[test]
    fn a_reversed_range_covers_nothing() {
        assert_eq!(
            prefixes([100, 96, 0, 9], [100, 96, 0, 2]),
            [] as [String; 0]
        );
    }
}
