//! What one connector may reach, and who may reach it.
//!
//! A [`ConnectorPolicy`] is everything that grants access to or from one
//! connector. The control plane works it out from the bindings the
//! Management API holds, and it has two halves:
//!
//! ```text
//! may_reach      what this connector may open conversations with
//! reachable_by   who may open conversations with it, and so whom it may answer
//! ```
//!
//! A binding that lets `web-1` reach Postgres on `db-1` is therefore in two
//! policies: a grant of `db-1`'s address in `web-1`'s `may_reach`, and a
//! grant of `web-1`'s address in `db-1`'s `reachable_by`. The second is what
//! lets the answers out. A grant is one binding seen from one end.
//!
//! A binding may also reach a range of addresses *behind* its destination
//! connector, machines on that connector's own local network that do not run
//! the agent. Its grants then name the range as well as the connector, in
//! both halves, so the destination connector's policy says which of its
//! ranges each caller may reach, and the ranges a connector passes traffic
//! on to are exactly the ranges its `reachable_by` grants name.
//!
//! There is nothing here that denies. With no implicit allow there is nothing
//! to subtract from: what no [`Grant`] permits is already refused.
//!
//! The same policy is given to the agent, in its signed document, and to the
//! relay. Building one checks each part as it is made, so a policy that
//! exists is one both can act on.
//!
//! A policy is a value. Applying it to packets is [`PacketFilter`], in
//! [`filter`], which is the one place that decides whether a packet may pass.
//! Telling the sender of a packet it refused is [`RefusalNotices`], in
//! [`notice`].

mod filter;
mod notice;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::Ipv4Addr;
use std::ops::Range;
use std::str::FromStr;

use ipnet::Ipv4Net;
use thiserror::Error;

use crate::identity::ConnectorId;
use crate::ip::{OverlayAddress, OverlayNetwork};
use crate::packet::IpProtocol;

pub use filter::{CONVERSATION_LIFETIME, PacketFilter, Refusal};
pub use notice::RefusalNotices;

/// Why something is not a usable part of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("{0:?} is not a protocol a grant names (expected tcp, udp, icmp or any)")]
    UnknownProtocol(String),

    #[error(
        "ports {first} to {last} are not a range: one runs from a port to the same or a higher \
         one, and there is no port 0"
    )]
    BadPortRange { first: u16, last: u16 },

    #[error("a grant for {0} cannot name ports: it has none")]
    PortsNotApplicable(GrantProtocol),

    #[error("{address} is not an address a connector may hold in {network}")]
    AddressNotInNetwork {
        address: OverlayAddress,
        network: OverlayNetwork,
    },

    #[error("{0} is the connector's own address")]
    OwnAddress(OverlayAddress),

    #[error("{range} overlaps {network}: a range behind a connector is outside its network")]
    RangeInNetwork {
        range: Ipv4Net,
        network: OverlayNetwork,
    },

    #[error("{range} is reached through both {first} and {second}: a range has one way in")]
    RangeReachedTwoWays {
        range: Ipv4Net,
        first: OverlayAddress,
        second: OverlayAddress,
    },

    #[error(
        "a grant into another network must name one connector there and a range behind it, \
         never the connector itself"
    )]
    ElsewhereWithoutRange,

    #[error("{0} is not another network: it is the connector's own, or overlaps it")]
    ElsewhereNotApart(OverlayNetwork),

    #[error("{0} is said to be in two networks")]
    AddressInTwoNetworks(OverlayAddress),

    #[error("{0} is said to be two connectors")]
    TwoConnectorsAtOneAddress(OverlayAddress),

    #[error(
        "ports {local} cannot all go to port {port}: a range of ports goes to the same ports \
         on one host"
    )]
    RangeToOnePort { local: PortRange, port: u16 },
}

/// What a grant permits sending. Only TCP and UDP have ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GrantProtocol {
    Tcp,
    Udp,
    Icmp,
    /// Every protocol, on every port.
    Any,
}

impl GrantProtocol {
    pub fn has_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp)
    }

    /// The protocol as it is stored and written: `tcp`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Any => "any",
        }
    }
}

impl FromStr for GrantProtocol {
    type Err = PolicyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            "icmp" => Ok(Self::Icmp),
            "any" => Ok(Self::Any),
            other => Err(PolicyError::UnknownProtocol(other.to_owned())),
        }
    }
}

impl fmt::Display for GrantProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A run of ports, both ends included: 5432 to 5432 is the one port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortRange {
    first: u16,
    last: u16,
}

impl PortRange {
    pub fn new(first: u16, last: u16) -> Result<Self, PolicyError> {
        if first == 0 || first > last {
            return Err(PolicyError::BadPortRange { first, last });
        }
        Ok(Self { first, last })
    }

    pub fn first(self) -> u16 {
        self.first
    }

    pub fn last(self) -> u16 {
        self.last
    }

    pub fn contains(self, port: u16) -> bool {
        self.first <= port && port <= self.last
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

/// A port on a proxy-mode connector that stands for one host and port: a
/// connection to `local` on the connector is carried to `address`. A range
/// of local ports goes to the same ports on that host.
///
/// A port permits nothing. What it carries is still checked against the
/// connector's policy like any other packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Port {
    local: PortRange,
    address: Ipv4Addr,
    on_host: u16,
}

impl Port {
    /// For a range, `port` is the range's first port, since each local port
    /// goes to the same port on the host.
    pub fn new(local: PortRange, address: Ipv4Addr, port: u16) -> Result<Self, PolicyError> {
        PortRange::new(port, port)?;
        if local.first() != local.last() && port != local.first() {
            return Err(PolicyError::RangeToOnePort { local, port });
        }
        Ok(Self {
            local,
            address,
            on_host: port,
        })
    }

    pub fn local(&self) -> PortRange {
        self.local
    }

    pub fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// The host's port for the first local port.
    pub fn port(&self) -> u16 {
        self.on_host
    }

    /// The host's port a connection to `local` goes to, or `None` when
    /// `local` is not one of this port's.
    pub fn destination_port_for(&self, local: u16) -> Option<u16> {
        if !self.local.contains(local) {
            return None;
        }
        // One local port goes to `on_host`; a range has it as its first, so
        // the offset keeps each port the same.
        Some(self.on_host + (local - self.local.first()))
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.local.first() == self.local.last() {
            write!(f, "{} -> {}:{}", self.local, self.address, self.on_host)
        } else {
            write!(f, "{} -> {}", self.local, self.address)
        }
    }
}

/// One thing permitted: the one connector it is with, by its overlay
/// address, a protocol, and for TCP or UDP the ports it is limited to, if it
/// is limited at all.
///
/// Whom it is with depends on which half of a policy the grant is in: the
/// machine a connector may reach, or the machine that may reach it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Grant {
    address: OverlayAddress,
    /// The range behind the binding's destination connector that this grant
    /// is for, or `None` for that connector's own address. The destination
    /// is the grant's `address` in what a connector may reach, and the
    /// connector itself in who may reach it.
    behind: Option<Ipv4Net>,
    protocol: GrantProtocol,
    /// Empty for every port.
    ports: Vec<PortRange>,
    /// The network `address` is in, when it is not the connector's own: the
    /// grant crosses from one network into another. `None` within one.
    elsewhere: Option<OverlayNetwork>,
    /// Which connector is at `address`, so that whoever is there can be made
    /// to prove it. `None` in a policy from before policies said so.
    connector: Option<ConnectorId>,
}

impl Grant {
    /// A grant of `protocol` at `address`, on `ports`, or on every port when
    /// there are none. Only TCP and UDP have ports: "ping on port 80" is a
    /// mistake, and is not given a meaning.
    pub fn new(
        address: OverlayAddress,
        protocol: GrantProtocol,
        ports: Vec<PortRange>,
    ) -> Result<Self, PolicyError> {
        Self::with(address, None, protocol, ports)
    }

    /// The same, for `range` behind the binding's destination connector
    /// rather than that connector itself. The range is kept as its block,
    /// `10.0.5.20/32` for one address.
    pub fn behind(
        address: OverlayAddress,
        range: Ipv4Net,
        protocol: GrantProtocol,
        ports: Vec<PortRange>,
    ) -> Result<Self, PolicyError> {
        Self::with(address, Some(range), protocol, ports)
    }

    fn with(
        address: OverlayAddress,
        behind: Option<Ipv4Net>,
        protocol: GrantProtocol,
        mut ports: Vec<PortRange>,
    ) -> Result<Self, PolicyError> {
        if !protocol.has_ports() && !ports.is_empty() {
            return Err(PolicyError::PortsNotApplicable(protocol));
        }
        ports.sort_unstable();
        Ok(Self {
            address,
            behind: behind.map(|range| range.trunc()),
            protocol,
            ports,
            elsewhere: None,
            connector: None,
        })
    }

    /// The same grant, with a peer in `network` rather than in the
    /// connector's own. Only a grant for a range behind one connector may
    /// cross, which `ConnectorPolicy::check_for` holds it to.
    #[must_use]
    pub fn elsewhere(mut self, network: OverlayNetwork) -> Self {
        self.elsewhere = Some(network);
        self
    }

    /// The same grant, saying which connector is at its address.
    #[must_use]
    pub fn with_connector(mut self, connector: ConnectorId) -> Self {
        self.connector = Some(connector);
        self
    }

    /// Which connector is at the grant's address, if the grant says.
    pub fn connector(&self) -> Option<ConnectorId> {
        self.connector
    }

    /// The network the peer is in, if it is not the connector's own.
    pub fn network_elsewhere(&self) -> Option<OverlayNetwork> {
        self.elsewhere
    }

    /// The one connector the grant is with.
    pub fn address(&self) -> OverlayAddress {
        self.address
    }

    /// The range behind the binding's destination connector, if the grant is
    /// for one.
    pub fn range_behind(&self) -> Option<Ipv4Net> {
        self.behind
    }

    pub fn protocol(&self) -> GrantProtocol {
        self.protocol
    }

    /// Lowest first. Empty for every port, which is all a protocol without
    /// ports can have.
    pub fn ports(&self) -> &[PortRange] {
        &self.ports
    }

    /// How well this grant answers a packet of `protocol` on `port`. A packet
    /// with no port to compare, because its protocol has none or because it
    /// is a later piece of a split packet, is judged on its protocol alone.
    fn is_for(&self, at: AtDestination) -> bool {
        match (self.behind, at) {
            (None, AtDestination::Itself) => true,
            (Some(range), AtDestination::Behind(address)) => range.contains(&address),
            _ => false,
        }
    }

    fn coverage(&self, protocol: IpProtocol, port: Option<u16>) -> Coverage {
        let same_protocol = match self.protocol {
            GrantProtocol::Any => return Coverage::Covers,
            GrantProtocol::Tcp => protocol == IpProtocol::Tcp,
            GrantProtocol::Udp => protocol == IpProtocol::Udp,
            GrantProtocol::Icmp => protocol == IpProtocol::Icmp,
        };
        if !same_protocol {
            return Coverage::WrongProtocol;
        }
        let every_port = self.ports.is_empty();
        let on_another_port = |port| !self.ports.iter().any(|range| range.contains(port));
        match port {
            Some(port) if !every_port && on_another_port(port) => Coverage::WrongPort,
            _ => Coverage::Covers,
        }
    }
}

/// Which of a binding's destination connector's addresses a packet is for:
/// the connector's own, or one in a range behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtDestination {
    Itself,
    Behind(Ipv4Addr),
}

/// How close the grants for an address come to covering a packet. In order,
/// so that the best of several grants is the greatest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Coverage {
    /// Nothing is granted at that address at all.
    NoGrant,
    WrongProtocol,
    WrongPort,
    Covers,
}

/// One half of a policy: grants in one order, and where each address's
/// grants are among them.
///
/// Every packet is looked up here, so it must cost the same whether a
/// connector has one grant or thousands. Scanning them would make a
/// customer's traffic slower the more it had permitted. Grants for a range
/// behind a connector are also listed apart, to be found by the address a
/// packet is for: there are few of them, one per binding to a range.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GrantTable {
    grants: Vec<Grant>,
    by_address: HashMap<OverlayAddress, Range<usize>>,
    behind: Vec<usize>,
}

impl GrantTable {
    fn new(mut grants: Vec<Grant>) -> Self {
        // A grant sorts by the address it is with first, so each address's
        // grants end up side by side; two tables of the same grants are
        // identical.
        grants.sort_unstable();
        grants.dedup();

        let mut by_address = HashMap::new();
        let mut start = 0;
        for with_one_address in grants.chunk_by(|one, next| one.address == next.address) {
            let end = start + with_one_address.len();
            if let Some(grant) = with_one_address.first() {
                by_address.insert(grant.address, start..end);
            }
            start = end;
        }
        let behind = (0..grants.len())
            .filter(|index| grants[*index].behind.is_some())
            .collect();
        Self {
            grants,
            by_address,
            behind,
        }
    }

    fn behind(&self) -> impl Iterator<Item = &Grant> {
        self.behind
            .iter()
            .filter_map(|index| self.grants.get(*index))
    }

    fn at(&self, address: OverlayAddress) -> &[Grant] {
        self.by_address
            .get(&address)
            .and_then(|range| self.grants.get(range.clone()))
            .unwrap_or(&[])
    }

    /// How well the grants at `address`, for `at` behind it or the address
    /// itself, cover a packet.
    fn coverage(
        &self,
        address: OverlayAddress,
        at: AtDestination,
        protocol: IpProtocol,
        port: Option<u16>,
    ) -> Coverage {
        best(
            self.at(address).iter().filter(|grant| grant.is_for(at)),
            protocol,
            port,
        )
    }

    /// How well the grants for a range holding `destination` cover a packet,
    /// whichever connector each is reached through.
    fn coverage_behind(
        &self,
        destination: Ipv4Addr,
        protocol: IpProtocol,
        port: Option<u16>,
    ) -> Coverage {
        best(
            self.behind()
                .filter(|grant| grant.is_for(AtDestination::Behind(destination))),
            protocol,
            port,
        )
    }
}

fn best<'a>(
    grants: impl Iterator<Item = &'a Grant>,
    protocol: IpProtocol,
    port: Option<u16>,
) -> Coverage {
    grants
        .map(|grant| grant.coverage(protocol, port))
        .max()
        .unwrap_or(Coverage::NoGrant)
}

/// Everything that grants access to or from one connector.
///
/// Two policies holding the same grants are equal whatever order they were
/// given in, so compiling the same bindings twice produces the same document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorPolicy {
    may_reach: GrantTable,
    reachable_by: GrantTable,
}

impl ConnectorPolicy {
    /// What a connector with no bindings has: it may reach nothing, and
    /// nothing may reach it.
    pub fn none() -> Self {
        Self::new(Vec::new(), Vec::new())
    }

    pub fn new(may_reach: Vec<Grant>, reachable_by: Vec<Grant>) -> Self {
        Self {
            may_reach: GrantTable::new(may_reach),
            reachable_by: GrantTable::new(reachable_by),
        }
    }

    /// What the connector may open conversations with.
    pub fn may_reach(&self) -> &[Grant] {
        &self.may_reach.grants
    }

    /// Who may open conversations with the connector, each granted what its
    /// binding to the connector permits.
    pub fn reachable_by(&self) -> &[Grant] {
        &self.reachable_by.grants
    }

    /// The address of every connector this one has a grant with, in either
    /// direction, lowest first, and which connector is there, if a grant says.
    pub fn peers(&self) -> BTreeMap<OverlayAddress, Option<ConnectorId>> {
        let mut peers: BTreeMap<OverlayAddress, Option<ConnectorId>> = BTreeMap::new();
        for grant in self.may_reach().iter().chain(self.reachable_by()) {
            let connector = peers.entry(grant.address).or_default();
            *connector = connector.or(grant.connector);
        }
        peers
    }

    /// How close the connector comes to being allowed to open a conversation
    /// with the connector at `address`, with this protocol, on this port
    /// there.
    fn reaching(
        &self,
        address: OverlayAddress,
        protocol: IpProtocol,
        port: Option<u16>,
    ) -> Coverage {
        self.may_reach
            .coverage(address, AtDestination::Itself, protocol, port)
    }

    /// The same, with `destination`, an address behind some connector.
    fn reaching_behind(
        &self,
        destination: Ipv4Addr,
        protocol: IpProtocol,
        port: Option<u16>,
    ) -> Coverage {
        self.may_reach.coverage_behind(destination, protocol, port)
    }

    /// Whether any grant reaches a range holding `destination`, whatever it
    /// permits there.
    fn reaches_behind(&self, destination: Ipv4Addr) -> bool {
        self.reached_through(destination).is_some()
    }

    /// The connector that `destination`, an address behind some connector,
    /// is reached through, if the connector may reach it at all. There is
    /// one at most: `check_for` refuses a range with two ways in.
    pub fn reached_through(&self, destination: Ipv4Addr) -> Option<OverlayAddress> {
        self.may_reach
            .behind()
            .find(|grant| grant.is_for(AtDestination::Behind(destination)))
            .map(Grant::address)
    }

    /// Every range behind another connector that the connector may reach,
    /// each once, lowest first: what its machine routes into its tunnel
    /// beside its own network.
    pub fn ranges_reached(&self) -> Vec<Ipv4Net> {
        distinct_ranges(self.may_reach.behind())
    }

    /// Every range behind the connector itself, each once, lowest first.
    /// They are the ranges some binding names behind it, so what it fronts
    /// is never listed apart from what it may be reached at.
    pub fn ranges_fronted(&self) -> Vec<Ipv4Net> {
        distinct_ranges(self.reachable_by.behind())
    }

    /// The network the connector at `address` is in, if a grant says it is
    /// in another than this connector's own. There is one at most:
    /// `check_for` refuses an address said to be in two.
    pub fn network_of(&self, address: OverlayAddress) -> Option<OverlayNetwork> {
        self.may_reach
            .at(address)
            .iter()
            .chain(self.reachable_by.at(address))
            .find_map(Grant::network_elsewhere)
    }

    /// Every connector in another network that may reach a range behind
    /// this one, each once, lowest first. Their answers go back to them, so
    /// their addresses are routed into this connector's tunnel, and passed
    /// on by it, as its own network's are.
    pub fn callers_elsewhere(&self) -> Vec<OverlayAddress> {
        let callers: BTreeSet<OverlayAddress> = self
            .reachable_by
            .grants
            .iter()
            .filter(|grant| grant.elsewhere.is_some())
            .map(Grant::address)
            .collect();
        callers.into_iter().collect()
    }

    /// Whether any grant crosses into another network. A policy that has
    /// one is one only a reader that knows of them may be given.
    pub fn crosses_networks(&self) -> bool {
        self.may_reach()
            .iter()
            .chain(self.reachable_by())
            .any(|grant| grant.elsewhere.is_some())
    }

    /// Whether `address` is in a range behind the connector itself: one it
    /// may send from, as well as from its own address.
    pub fn fronts(&self, address: Ipv4Addr) -> bool {
        self.reachable_by
            .behind()
            .any(|grant| grant.is_for(AtDestination::Behind(address)))
    }

    /// How close the machine at `address` comes to being allowed to open a
    /// conversation with the connector, at `at`, with this protocol, on this
    /// port there.
    fn reached_by(
        &self,
        address: OverlayAddress,
        at: AtDestination,
        protocol: IpProtocol,
        port: Option<u16>,
    ) -> Coverage {
        self.reachable_by.coverage(address, at, protocol, port)
    }

    /// Whether any grant names a range behind a connector. A policy that
    /// does is one only a reader that knows of ranges may be given.
    pub fn names_a_range(&self) -> bool {
        self.may_reach.behind().next().is_some() || self.reachable_by.behind().next().is_some()
    }

    /// Whether anything at all is granted between the connector and the
    /// machine at `address`, in either direction.
    fn has_a_grant_with(&self, address: OverlayAddress) -> bool {
        [&self.may_reach, &self.reachable_by]
            .iter()
            .any(|table| !table.at(address).is_empty())
    }

    /// Checks that this could be the policy of the connector at `own` in
    /// `network`: every grant names another connector's address there, every
    /// range behind a connector is outside the network, and a range the
    /// connector may reach has one connector it is reached through.
    /// A grant into another network names a connector there, and a range
    /// behind one of the two, and that network is apart from this one. No
    /// address is said to be two connectors.
    ///
    /// A policy is worked out without knowing whose it is, so this is asked
    /// wherever the two first meet: as a document is built, and as one is
    /// read.
    pub fn check_for(
        &self,
        network: OverlayNetwork,
        own: OverlayAddress,
    ) -> Result<(), PolicyError> {
        let mut networks_named: HashMap<OverlayAddress, OverlayNetwork> = HashMap::new();
        let mut connectors_named: HashMap<OverlayAddress, ConnectorId> = HashMap::new();
        for grant in self.may_reach().iter().chain(self.reachable_by()) {
            let peers_network = match grant.elsewhere {
                Some(other) => {
                    if other.id() == network.id() || overlaps(other.range(), network.range()) {
                        return Err(PolicyError::ElsewhereNotApart(other));
                    }
                    if grant.behind.is_none() {
                        return Err(PolicyError::ElsewhereWithoutRange);
                    }
                    if *networks_named.entry(grant.address).or_insert(other) != other {
                        return Err(PolicyError::AddressInTwoNetworks(grant.address));
                    }
                    other
                }
                None => network,
            };
            if !peers_network.can_assign(grant.address) {
                return Err(PolicyError::AddressNotInNetwork {
                    address: grant.address,
                    network: peers_network,
                });
            }
            if grant.address == own {
                return Err(PolicyError::OwnAddress(grant.address));
            }
            if let Some(connector) = grant.connector
                && *connectors_named.entry(grant.address).or_insert(connector) != connector
            {
                return Err(PolicyError::TwoConnectorsAtOneAddress(grant.address));
            }
            if let Some(range) = grant.behind {
                for either in [network, peers_network] {
                    if overlaps(range, either.range()) {
                        return Err(PolicyError::RangeInNetwork {
                            range,
                            network: either,
                        });
                    }
                }
            }
        }
        // Two ways into one range would leave a relay to guess which a packet
        // takes.
        let behind: Vec<(OverlayAddress, Ipv4Net)> = self
            .may_reach
            .behind()
            .filter_map(|grant| grant.behind.map(|range| (grant.address, range)))
            .collect();
        for (index, (first, range)) in behind.iter().enumerate() {
            for (second, other_range) in behind.iter().skip(index + 1) {
                if first != second && overlaps(*range, *other_range) {
                    return Err(PolicyError::RangeReachedTwoWays {
                        range: *range,
                        first: *first,
                        second: *second,
                    });
                }
            }
        }
        Ok(())
    }
}

fn overlaps(one: Ipv4Net, other: Ipv4Net) -> bool {
    one.contains(&other.network()) || other.contains(&one.network())
}

fn distinct_ranges<'a>(grants: impl Iterator<Item = &'a Grant>) -> Vec<Ipv4Net> {
    let ranges: BTreeSet<Ipv4Net> = grants.filter_map(Grant::range_behind).collect();
    ranges.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    fn address(last_octet: u8) -> OverlayAddress {
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet))
    }

    fn ports(first: u16, last: u16) -> PortRange {
        PortRange::new(first, last).unwrap()
    }

    const POSTGRES_HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);

    #[test]
    fn one_port_goes_to_its_host_and_port() {
        let port = Port::new(ports(15432, 15432), POSTGRES_HOST, 5432).unwrap();
        assert_eq!(port.destination_port_for(15432), Some(5432));
        assert_eq!(port.to_string(), "15432 -> 10.0.5.20:5432");
    }

    #[test]
    fn a_range_goes_to_the_same_ports() {
        let port = Port::new(ports(9000, 9009), Ipv4Addr::new(10, 0, 5, 30), 9000).unwrap();
        assert_eq!(port.destination_port_for(9000), Some(9000));
        assert_eq!(port.destination_port_for(9007), Some(9007));
        assert_eq!(port.to_string(), "9000-9009 -> 10.0.5.30");
    }

    #[test]
    fn a_range_to_one_other_port_is_refused() {
        assert_eq!(
            Port::new(ports(9000, 9009), POSTGRES_HOST, 5432),
            Err(PolicyError::RangeToOnePort {
                local: ports(9000, 9009),
                port: 5432
            })
        );
        assert!(Port::new(ports(15432, 15432), POSTGRES_HOST, 0).is_err());
    }

    #[test]
    fn a_local_port_outside_the_port_goes_nowhere() {
        let port = Port::new(ports(9000, 9009), POSTGRES_HOST, 9000).unwrap();
        assert_eq!(port.destination_port_for(8999), None);
        assert_eq!(port.destination_port_for(9010), None);
    }

    fn tcp(last_octet: u8, port: u16) -> Grant {
        Grant::new(
            address(last_octet),
            GrantProtocol::Tcp,
            vec![ports(port, port)],
        )
        .unwrap()
    }

    #[test]
    fn an_address_with_two_connectors_is_refused() {
        let named = |last: char| {
            let id = format!("00000000-0000-4000-8000-00000000000{last}");
            ConnectorId::parse(&id).unwrap()
        };
        let policy = |second| {
            ConnectorPolicy::new(
                vec![tcp(3, 5432).with_connector(named('a')), tcp(4, 22)],
                vec![second],
            )
        };

        let agreeing = policy(tcp(3, 80).with_connector(named('a')));
        assert_eq!(agreeing.check_for(acme(), address(2)), Ok(()));
        assert_eq!(
            agreeing.peers().into_iter().collect::<Vec<_>>(),
            [(address(3), Some(named('a'))), (address(4), None)]
        );

        let disagreeing = policy(tcp(3, 80).with_connector(named('b')));
        assert_eq!(
            disagreeing.check_for(acme(), address(2)),
            Err(PolicyError::TwoConnectorsAtOneAddress(address(3)))
        );
    }

    #[test]
    fn a_protocol_has_one_spelling_and_says_whether_it_has_ports() {
        for (text, protocol, has_ports) in [
            ("tcp", GrantProtocol::Tcp, true),
            ("udp", GrantProtocol::Udp, true),
            ("icmp", GrantProtocol::Icmp, false),
            ("any", GrantProtocol::Any, false),
        ] {
            assert_eq!(text.parse(), Ok(protocol));
            assert_eq!(protocol.to_string(), text);
            assert_eq!(protocol.has_ports(), has_ports, "{text}");
        }
        assert_eq!(
            "TCP".parse::<GrantProtocol>(),
            Err(PolicyError::UnknownProtocol("TCP".to_owned()))
        );
    }

    #[test]
    fn a_port_range_runs_from_a_real_port_to_the_same_or_a_higher_one() {
        assert_eq!(ports(5432, 5432).to_string(), "5432");
        assert_eq!(ports(8000, 8099).to_string(), "8000-8099");
        assert!(PortRange::new(1, 65535).is_ok());

        assert_eq!(
            PortRange::new(0, 80),
            Err(PolicyError::BadPortRange { first: 0, last: 80 })
        );
        assert_eq!(
            PortRange::new(90, 80),
            Err(PolicyError::BadPortRange {
                first: 90,
                last: 80
            })
        );
    }

    /// Ports narrow a grant of TCP or UDP. Left out, the grant is of every
    /// port, and a protocol without ports can have none to leave out.
    #[test]
    fn a_grant_may_name_ports_only_for_a_protocol_that_has_them() {
        let one_port = vec![ports(53, 53)];

        assert!(Grant::new(address(3), GrantProtocol::Udp, one_port.clone()).is_ok());
        assert!(Grant::new(address(3), GrantProtocol::Tcp, vec![]).is_ok());
        assert!(Grant::new(address(3), GrantProtocol::Icmp, vec![]).is_ok());
        assert!(Grant::new(address(3), GrantProtocol::Any, vec![]).is_ok());

        assert_eq!(
            Grant::new(address(3), GrantProtocol::Icmp, one_port.clone()),
            Err(PolicyError::PortsNotApplicable(GrantProtocol::Icmp))
        );
        assert_eq!(
            Grant::new(address(3), GrantProtocol::Any, one_port),
            Err(PolicyError::PortsNotApplicable(GrantProtocol::Any))
        );
    }

    #[test]
    fn a_grants_ports_are_kept_lowest_first() {
        let grant = Grant::new(
            address(3),
            GrantProtocol::Tcp,
            vec![ports(8000, 8099), ports(22, 22)],
        )
        .unwrap();
        assert_eq!(grant.ports(), [ports(22, 22), ports(8000, 8099)]);
    }

    /// The control plane reads bindings in whatever order the database hands
    /// them over. The document it signs must not depend on that.
    #[test]
    fn a_policy_is_the_same_whatever_order_its_grants_arrive_in() {
        let one_way = ConnectorPolicy::new(vec![tcp(3, 5432), tcp(4, 22)], vec![tcp(9, 80)]);
        let another =
            ConnectorPolicy::new(vec![tcp(4, 22), tcp(3, 5432), tcp(4, 22)], vec![tcp(9, 80)]);

        assert_eq!(one_way, another);
        assert_eq!(another.may_reach(), [tcp(3, 5432), tcp(4, 22)]);
        assert_eq!(another.reachable_by(), [tcp(9, 80)]);
    }

    #[test]
    fn no_policy_permits_nothing_either_way() {
        let none = ConnectorPolicy::none();
        assert_eq!(none.may_reach(), []);
        assert_eq!(none.reachable_by(), []);
        assert_eq!(none.check_for(acme(), address(2)), Ok(()));
    }

    fn behind(last_octet: u8, range: &str) -> Grant {
        Grant::behind(
            address(last_octet),
            range.parse().unwrap(),
            GrantProtocol::Any,
            vec![],
        )
        .unwrap()
    }

    #[test]
    fn a_grant_behind_a_connector_keeps_its_block() {
        let one = behind(3, "10.0.5.20/32");
        assert_eq!(one.range_behind(), Some("10.0.5.20/32".parse().unwrap()));
        assert_eq!(
            behind(3, "10.0.5.20/16").range_behind(),
            Some("10.0.0.0/16".parse().unwrap())
        );
        assert_eq!(tcp(3, 22).range_behind(), None);

        assert!(ConnectorPolicy::new(vec![one], vec![]).names_a_range());
        assert!(ConnectorPolicy::new(vec![], vec![behind(3, "10.0.0.0/8")]).names_a_range());
        assert!(!ConnectorPolicy::new(vec![tcp(3, 22)], vec![tcp(4, 80)]).names_a_range());
    }

    #[test]
    fn a_range_behind_a_connector_is_outside_the_network_and_has_one_way_in() {
        let own = address(2);
        assert_eq!(
            ConnectorPolicy::new(
                vec![behind(3, "10.0.0.0/16"), behind(3, "10.0.5.0/24")],
                vec![behind(4, "10.0.0.0/16")]
            )
            .check_for(acme(), own),
            Ok(()),
            "one connector may be the way into ranges that overlap"
        );
        assert_eq!(
            ConnectorPolicy::new(vec![behind(3, "100.96.0.0/16")], vec![]).check_for(acme(), own),
            Err(PolicyError::RangeInNetwork {
                range: "100.96.0.0/16".parse().unwrap(),
                network: acme()
            })
        );
        assert_eq!(
            ConnectorPolicy::new(vec![], vec![behind(3, "100.96.0.9/32")]).check_for(acme(), own),
            Err(PolicyError::RangeInNetwork {
                range: "100.96.0.9/32".parse().unwrap(),
                network: acme()
            })
        );
        assert_eq!(
            ConnectorPolicy::new(
                vec![behind(3, "10.0.0.0/16"), behind(4, "10.0.5.0/24")],
                vec![]
            )
            .check_for(acme(), own),
            Err(PolicyError::RangeReachedTwoWays {
                range: "10.0.0.0/16".parse().unwrap(),
                first: address(3),
                second: address(4),
            })
        );
        assert_eq!(
            ConnectorPolicy::new(vec![behind(2, "10.0.0.0/16")], vec![]).check_for(acme(), own),
            Err(PolicyError::OwnAddress(own)),
            "a range is reached through another connector"
        );
    }

    /// What the relay asks of a policy to route by it: where a range is
    /// reached through, which ranges to offer the connector's machine, and
    /// which it may send from.
    #[test]
    fn a_policy_says_where_its_ranges_are_and_which_it_fronts() {
        let web = ConnectorPolicy::new(
            vec![
                behind(3, "10.0.0.0/16"),
                behind(3, "10.0.5.0/24"),
                behind(4, "192.168.1.0/24"),
                tcp(3, 22),
            ],
            vec![],
        );
        assert_eq!(
            web.reached_through(Ipv4Addr::new(10, 0, 5, 20)),
            Some(address(3))
        );
        assert_eq!(
            web.reached_through(Ipv4Addr::new(192, 168, 1, 9)),
            Some(address(4))
        );
        assert_eq!(web.reached_through(Ipv4Addr::new(172, 16, 0, 1)), None);
        assert_eq!(
            web.ranges_reached(),
            ["10.0.0.0/16", "10.0.5.0/24", "192.168.1.0/24"].map(|range| range.parse().unwrap())
        );
        assert_eq!(web.ranges_fronted(), [] as [ipnet::Ipv4Net; 0]);

        // The other end of the first binding: web-1 may reach a range
        // behind db-1, twice over, by two protocols.
        let reaching_db = |protocol| {
            Grant::behind(address(2), "10.0.0.0/16".parse().unwrap(), protocol, vec![]).unwrap()
        };
        let db = ConnectorPolicy::new(
            vec![],
            vec![
                reaching_db(GrantProtocol::Tcp),
                reaching_db(GrantProtocol::Udp),
                tcp(2, 22),
            ],
        );
        assert_eq!(db.ranges_fronted(), ["10.0.0.0/16".parse().unwrap()]);
        assert!(db.fronts(Ipv4Addr::new(10, 0, 200, 1)));
        assert!(!db.fronts(Ipv4Addr::new(10, 1, 0, 1)));
        assert!(
            !db.fronts(address(3).as_ipv4()),
            "its own address is not one behind it"
        );
    }

    #[test]
    fn a_policy_names_only_other_connectors_addresses_in_its_own_network() {
        let own = address(2);
        let reaching = |grant: Grant| ConnectorPolicy::new(vec![grant], vec![]);
        let reached_by = |grant: Grant| ConnectorPolicy::new(vec![], vec![grant]);

        assert_eq!(reaching(tcp(3, 5432)).check_for(acme(), own), Ok(()));
        assert_eq!(reached_by(tcp(3, 5432)).check_for(acme(), own), Ok(()));

        assert_eq!(
            reaching(tcp(2, 5432)).check_for(acme(), own),
            Err(PolicyError::OwnAddress(own))
        );
        assert_eq!(
            reached_by(tcp(1, 5432)).check_for(acme(), own),
            Err(PolicyError::AddressNotInNetwork {
                address: address(1),
                network: acme()
            }),
            "the relay's address is nobody's to be granted"
        );
        let elsewhere = OverlayAddress::new(Ipv4Addr::new(10, 0, 0, 5));
        let outside = Grant::new(elsewhere, GrantProtocol::Any, vec![]).unwrap();
        assert_eq!(
            reaching(outside).check_for(acme(), own),
            Err(PolicyError::AddressNotInNetwork {
                address: elsewhere,
                network: acme()
            })
        );
    }

    /// A customer's network, apart from Acme's.
    fn globex() -> OverlayNetwork {
        OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.97.0.0/20").unwrap()
    }

    fn in_globex(last_octet: u8) -> OverlayAddress {
        OverlayAddress::new(Ipv4Addr::new(100, 97, 0, last_octet))
    }

    /// app-1, at `100.96.0.2` in Acme, may reach Postgres at `10.20.0.5`
    /// behind gw-1, at `100.97.0.3` in Globex; gw-1 may let the answers out.
    #[test]
    fn a_grant_into_another_network_names_a_connector_there_and_a_range() {
        let app = address(2);
        let gw = in_globex(3);
        let host: Ipv4Net = "10.20.0.5/32".parse().unwrap();
        let postgres =
            |peer| Grant::behind(peer, host, GrantProtocol::Tcp, vec![ports(5432, 5432)]).unwrap();

        let reaching = ConnectorPolicy::new(vec![postgres(gw).elsewhere(globex())], vec![]);
        assert_eq!(reaching.check_for(acme(), app), Ok(()));
        assert_eq!(reaching.network_of(gw), Some(globex()));
        assert_eq!(reaching.network_of(address(3)), None);
        assert_eq!(
            reaching.reached_through(Ipv4Addr::new(10, 20, 0, 5)),
            Some(gw)
        );
        assert!(reaching.crosses_networks());
        assert_eq!(
            reaching.callers_elsewhere(),
            [] as [crate::OverlayAddress; 0]
        );

        let answering = ConnectorPolicy::new(vec![], vec![postgres(app).elsewhere(acme())]);
        assert_eq!(answering.check_for(globex(), gw), Ok(()));
        assert_eq!(answering.callers_elsewhere(), [app]);
        assert_eq!(answering.ranges_fronted(), [host]);
    }

    #[test]
    fn a_grant_into_another_network_is_refused_unless_it_is_apart_and_names_a_range() {
        let app = address(2);
        let host: Ipv4Net = "10.20.0.5/32".parse().unwrap();
        let check = |grant: Grant| ConnectorPolicy::new(vec![grant], vec![]).check_for(acme(), app);
        let behind = |peer, range| Grant::behind(peer, range, GrantProtocol::Any, vec![]).unwrap();

        assert_eq!(
            check(
                Grant::new(in_globex(3), GrantProtocol::Any, vec![])
                    .unwrap()
                    .elsewhere(globex())
            ),
            Err(PolicyError::ElsewhereWithoutRange),
            "the connector itself in another network is not reached"
        );
        assert_eq!(
            check(behind(address(3), host).elsewhere(globex())),
            Err(PolicyError::AddressNotInNetwork {
                address: address(3),
                network: globex()
            })
        );
        assert_eq!(
            check(behind(address(3), host).elsewhere(acme())),
            Err(PolicyError::ElsewhereNotApart(acme()))
        );
        let overlapping =
            OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.96.0.0/16").unwrap();
        assert_eq!(
            check(behind(in_globex(3), host).elsewhere(overlapping)),
            Err(PolicyError::ElsewhereNotApart(overlapping))
        );
        let in_its_network = "100.97.0.0/24".parse().unwrap();
        assert_eq!(
            check(behind(in_globex(3), in_its_network).elsewhere(globex())),
            Err(PolicyError::RangeInNetwork {
                range: in_its_network,
                network: globex()
            })
        );

        let also_holding_it =
            OverlayNetwork::parse("8c3d1e5f-3a6b-4c7d-8e9f-0a1b2c3d4e5f", "100.97.0.0/16").unwrap();
        let twice = ConnectorPolicy::new(
            vec![
                behind(in_globex(3), host).elsewhere(globex()),
                behind(in_globex(3), "10.30.0.0/16".parse().unwrap()).elsewhere(also_holding_it),
            ],
            vec![],
        );
        assert_eq!(
            twice.check_for(acme(), app),
            Err(PolicyError::AddressInTwoNetworks(in_globex(3)))
        );
    }
}
