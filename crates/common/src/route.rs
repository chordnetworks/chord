//! Ranges of addresses reachable through a tunnel: an overlay network, or a
//! range behind a connector.
//!
//! The relay advertises what it will carry; an agent turns those
//! advertisements into kernel routes. An agent fronting a range advertises it
//! the other way, once it can deliver there. This is the shape the rest of
//! the system thinks in: addresses and an optional protocol filter, with no
//! trace of how the advertisement travelled.

use std::fmt;

use ipnet::Ipv4Net;

use crate::ip::{OverlayAddress, OverlayNetwork, range_to_prefixes};
use crate::packet::IpProtocol;
use crate::protocol::AdvertisedRoute;

/// A contiguous range of overlay addresses the peer will carry for us,
/// optionally limited to one IP protocol.
///
/// RFC 9484 advertises ranges rather than CIDR prefixes, so a range is kept
/// as its endpoints; converting to prefixes is the job of whoever installs a
/// kernel route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub start: OverlayAddress,
    pub end: OverlayAddress,
    /// `None` means the route applies to every protocol.
    pub protocol: Option<IpProtocol>,
}

impl Route {
    pub fn new(start: OverlayAddress, end: OverlayAddress, protocol: Option<IpProtocol>) -> Self {
        Self {
            start,
            end,
            protocol,
        }
    }

    /// The whole of an overlay network as one route, for every protocol.
    /// This is what a relay advertises to a node: all of its own network.
    pub fn covering(network: OverlayNetwork) -> Self {
        Self::covering_range(network.range())
    }

    /// Every address in `range`, for every protocol. Besides a node's own
    /// network, the relay offers each range behind another connector that the
    /// node may reach, and a node fronting a range offers it to the relay.
    pub fn covering_range(range: Ipv4Net) -> Self {
        Self::new(
            OverlayAddress::new(range.network()),
            OverlayAddress::new(range.broadcast()),
            None,
        )
    }

    pub fn contains(&self, address: OverlayAddress) -> bool {
        self.start <= address && address <= self.end
    }

    /// The CIDR prefixes covering exactly this route's addresses, which is
    /// what a routing table needs. A range that is not a clean prefix becomes
    /// several; the protocol filter, which no kernel route can express, is
    /// not represented here.
    pub fn prefixes(&self) -> Vec<Ipv4Net> {
        range_to_prefixes(self.start.as_ipv4(), self.end.as_ipv4())
    }
}

impl From<AdvertisedRoute> for Route {
    fn from(advertised: AdvertisedRoute) -> Self {
        Self {
            start: OverlayAddress::new(advertised.start),
            end: OverlayAddress::new(advertised.end),
            // Protocol 0 is the wire's "any protocol"; every other number is
            // a real IANA protocol number (RFC 9484 §4.7.3).
            protocol: match advertised.protocol {
                0 => None,
                number => Some(IpProtocol::from(number)),
            },
        }
    }
}

impl From<Route> for AdvertisedRoute {
    fn from(route: Route) -> Self {
        Self {
            start: route.start.as_ipv4(),
            end: route.end.as_ipv4(),
            // The wire has no "any" marker beyond protocol 0 (RFC 9484
            // §4.7.3); see the opposite conversion above.
            protocol: match route.protocol {
                Some(protocol) => u8::from(protocol),
                None => 0,
            },
        }
    }
}

impl fmt::Display for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.start, self.end)?;
        match self.protocol {
            Some(protocol) => write!(f, "/{protocol}"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn whole_overlay() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/16").unwrap()
    }

    fn address(last_octet: u8) -> OverlayAddress {
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet))
    }

    #[test]
    fn an_advertisement_becomes_a_route_in_overlay_terms() {
        let route = Route::from(AdvertisedRoute {
            start: Ipv4Addr::new(100, 96, 0, 0),
            end: Ipv4Addr::new(100, 96, 255, 255),
            protocol: 0,
        });

        assert_eq!(
            route.start,
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 0))
        );
        assert_eq!(route.protocol, None, "protocol 0 means any protocol");
        assert!(route.contains(address(2)));
        assert!(!route.contains(OverlayAddress::new(Ipv4Addr::new(100, 97, 0, 1))));
        assert_eq!(route.to_string(), "100.96.0.0-100.96.255.255");
    }

    #[test]
    fn a_whole_network_is_one_route_for_every_protocol() {
        let route = Route::covering(whole_overlay());
        assert_eq!(route.to_string(), "100.96.0.0-100.96.255.255");
        assert_eq!(route.protocol, None);

        // A route survives the trip on to the wire and back unchanged, so an
        // advertisement means the same thing at both ends.
        let advertised = AdvertisedRoute::from(route);
        assert_eq!(advertised.protocol, 0, "0 is the wire's any-protocol");
        assert_eq!(Route::from(advertised), route);
    }

    #[test]
    fn a_route_becomes_the_prefixes_a_routing_table_needs() {
        assert_eq!(
            Route::covering(whole_overlay())
                .prefixes()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["100.96.0.0/16"]
        );

        // The protocol filter has no place in a routing table, so a
        // protocol-specific route still yields its plain prefixes; deciding
        // what to do about that belongs to whoever installs them.
        let tcp_only = Route::new(address(4), address(7), Some(IpProtocol::Tcp));
        assert_eq!(
            tcp_only
                .prefixes()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["100.96.0.4/30"]
        );
    }

    #[test]
    fn a_protocol_specific_advertisement_keeps_its_protocol() {
        let route = Route::from(AdvertisedRoute {
            start: Ipv4Addr::new(100, 96, 0, 2),
            end: Ipv4Addr::new(100, 96, 0, 2),
            protocol: 6,
        });

        assert_eq!(route.protocol, Some(IpProtocol::Tcp));
        assert_eq!(route.to_string(), "100.96.0.2-100.96.0.2/tcp");
    }
}
