//! Agent-side reactions to capsules received on the CONNECT-IP stream.
//!
//! Decoding and RFC semantics live in `chord_common::protocol`; this
//! module only translates a decoded capsule into the [`TunnelEvent`] it means
//! for the local node, in overlay terms.

use chord_common::protocol::{AssignedAddress, Assignment, Capsule};
use chord_common::{OverlayAddress, Route};
use tracing::{debug, warn};

use crate::masque::connect_ip::TunnelEvent;

/// Turns a capsule into the event it means for this node, or `None` for one
/// there is nothing to do about.
pub fn handle(capsule: Capsule) -> Option<TunnelEvent> {
    match capsule {
        Capsule::AddressAssign(entries) => {
            let assigned = assigned_host_address(&entries)?;
            Some(TunnelEvent::AddressAssigned(assigned))
        }
        Capsule::RouteAdvertisement(routes) => Some(TunnelEvent::RoutesAdvertised(
            routes.into_iter().map(Route::from).collect(),
        )),
        Capsule::AddressRequest(_) => {
            debug!("relay sent an ADDRESS_REQUEST; agents do not assign addresses");
            None
        }
        Capsule::Unknown {
            capsule_type,
            payload,
        } => {
            debug!(
                capsule_type,
                len = payload.len(),
                "ignoring unknown capsule"
            );
            None
        }
    }
}

/// An `ADDRESS_ASSIGN` carries the full list of prefixes assigned to us. This
/// node configures exactly one address on `chord0`, so the first host address
/// wins and anything it cannot use is reported and skipped.
fn assigned_host_address(entries: &[AssignedAddress]) -> Option<OverlayAddress> {
    for entry in entries {
        match entry.meaning() {
            Assignment::Host(address) => return Some(OverlayAddress::new(address)),
            Assignment::Unsatisfiable => {
                warn!(
                    request_id = entry.request_id,
                    "relay could not assign an address"
                );
            }
            Assignment::Subnet {
                address,
                prefix_len,
            } => {
                warn!(
                    %address,
                    prefix_len,
                    "ignoring assigned subnet: this node can only configure a single host address"
                );
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_common::IpProtocol;
    use chord_common::protocol::AdvertisedRoute;

    use super::*;

    fn assign(entries: Vec<AssignedAddress>) -> Option<TunnelEvent> {
        handle(Capsule::AddressAssign(entries))
    }

    fn host(address: Ipv4Addr) -> AssignedAddress {
        AssignedAddress::host(0, address)
    }

    fn subnet(address: Ipv4Addr, prefix_len: u8) -> AssignedAddress {
        AssignedAddress {
            request_id: 0,
            address,
            prefix_len,
        }
    }

    #[test]
    fn an_assignment_becomes_an_event_in_overlay_terms() {
        assert_eq!(
            assign(vec![host(Ipv4Addr::new(100, 96, 0, 2))]),
            Some(TunnelEvent::AddressAssigned(OverlayAddress::new(
                Ipv4Addr::new(100, 96, 0, 2)
            )))
        );
    }

    #[test]
    fn the_first_usable_host_address_wins() {
        assert_eq!(
            assign(vec![
                subnet(Ipv4Addr::new(100, 96, 0, 0), 16),
                host(Ipv4Addr::new(100, 96, 0, 2)),
                host(Ipv4Addr::new(100, 96, 0, 3)),
            ]),
            Some(TunnelEvent::AddressAssigned(OverlayAddress::new(
                Ipv4Addr::new(100, 96, 0, 2)
            )))
        );
    }

    #[test]
    fn an_unsatisfiable_request_is_not_an_address() {
        assert_eq!(assign(vec![host(Ipv4Addr::UNSPECIFIED)]), None);
        assert_eq!(assign(vec![]), None);
    }

    #[test]
    fn advertised_routes_arrive_as_routes_not_capsule_payloads() {
        let advertised = Capsule::RouteAdvertisement(vec![AdvertisedRoute {
            start: Ipv4Addr::new(100, 96, 0, 0),
            end: Ipv4Addr::new(100, 96, 255, 255),
            protocol: 1,
        }]);
        assert_eq!(
            handle(advertised),
            Some(TunnelEvent::RoutesAdvertised(vec![Route::new(
                OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 0)),
                OverlayAddress::new(Ipv4Addr::new(100, 96, 255, 255)),
                Some(IpProtocol::Icmp),
            )]))
        );
    }

    #[test]
    fn capsules_only_agents_send_are_ignored() {
        assert_eq!(handle(Capsule::AddressRequest(vec![])), None);
        assert_eq!(
            handle(Capsule::Unknown {
                capsule_type: 0x2a,
                payload: bytes::Bytes::from_static(b"hi"),
            }),
            None
        );
    }
}
