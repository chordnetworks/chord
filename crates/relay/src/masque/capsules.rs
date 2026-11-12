//! Relay-side capsule handling: answering `ADDRESS_REQUEST` with
//! `ADDRESS_ASSIGN`, and passing on the ranges a node says it can deliver
//! to. Decoding lives in `chord_common::protocol`; this module only decides
//! what a capsule from a node means and what to send back.
//!
//! The relay assigns exactly one address per session, the one the connector
//! was given when it was created, so every answer carries that one address
//! with a /32 prefix. An address is a fact the relay holds, not a preference
//! it takes: a node that asks for another is refused it. The relay also tells
//! the node which address ranges it will carry, so the node does not have to
//! be built knowing the shape of its network.

use chord_common::protocol::{self, AdvertisedRoute, AssignedAddress, Capsule};
use chord_common::{OverlayAddress, Route};
use tracing::{debug, warn};

/// The `ADDRESS_ASSIGN` capsule announcing `address` to the node that owns it.
/// `request_ids` is empty for an unprompted assignment, or the ids of the
/// requests being answered.
pub fn address_assign(address: OverlayAddress, request_ids: &[u64]) -> Capsule {
    let entry = |request_id| AssignedAddress::host(request_id, address.as_ipv4());
    Capsule::AddressAssign(match request_ids {
        [] => vec![entry(protocol::UNPROMPTED_REQUEST_ID)],
        ids => ids.iter().copied().map(entry).collect(),
    })
}

/// The `ROUTE_ADVERTISEMENT` capsule announcing the ranges this relay will
/// carry. RFC 9484 §4.7.3 makes each advertisement the complete list, so a
/// later one replaces this one rather than adding to it.
pub fn route_advertisement(routes: &[Route]) -> Capsule {
    Capsule::RouteAdvertisement(routes.iter().copied().map(AdvertisedRoute::from).collect())
}

/// What a capsule from a node calls for.
#[derive(Debug, PartialEq, Eq)]
pub enum FromNode {
    /// Send this back to the node.
    Answer(Capsule),
    /// The node can deliver to these ranges behind it. Whether the relay
    /// routes any of them there is for the session to decide, by the node's
    /// document.
    RoutesOffered(Vec<Route>),
    Nothing,
}

/// Reacts to a capsule from a node.
pub fn handle(capsule: Capsule, assigned: OverlayAddress) -> FromNode {
    match capsule {
        // RFC 9484 §4.7.2: every requested address must be answered with a
        // matching request id. We only ever have one address to give, so a
        // request for any address, or for that one, is answered with it, and
        // a request for a different one is refused.
        Capsule::AddressRequest(requests) => {
            debug!(?requests, %assigned, "answering ADDRESS_REQUEST");
            FromNode::Answer(Capsule::AddressAssign(
                requests
                    .iter()
                    .map(|request| answer_to(request, assigned))
                    .collect(),
            ))
        }
        // RFC 9484 §4.7.3 makes each advertisement the complete list, so the
        // latest says everything the node can deliver to.
        Capsule::RouteAdvertisement(routes) => {
            FromNode::RoutesOffered(routes.into_iter().map(Route::from).collect())
        }
        Capsule::AddressAssign(_) => {
            debug!("node sent a capsule only relays send; ignored");
            FromNode::Nothing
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
            FromNode::Nothing
        }
    }
}

/// The answer to one entry of a node's `ADDRESS_REQUEST`.
fn answer_to(request: &AssignedAddress, assigned: OverlayAddress) -> AssignedAddress {
    match request.requested_address() {
        Some(requested) if requested != assigned.as_ipv4() => {
            warn!(%requested, %assigned, "node asked for an address it was not assigned; refused");
            AssignedAddress::unsatisfiable(request.request_id)
        }
        _ => AssignedAddress::host(request.request_id, assigned.as_ipv4()),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_common::OverlayNetwork;

    use super::*;

    fn address() -> OverlayAddress {
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2))
    }

    #[test]
    fn unprompted_assignment_uses_request_id_zero() {
        assert_eq!(
            address_assign(address(), &[]),
            Capsule::AddressAssign(vec![AssignedAddress::host(
                protocol::UNPROMPTED_REQUEST_ID,
                Ipv4Addr::new(100, 96, 0, 2)
            )])
        );
    }

    #[test]
    fn a_request_for_any_address_or_the_nodes_own_is_answered_with_it() {
        let request = Capsule::AddressRequest(vec![
            AssignedAddress::any_ipv4(protocol::FIRST_REQUEST_ID),
            AssignedAddress::host(2, Ipv4Addr::new(100, 96, 0, 2)),
        ]);

        let mine = |request_id| AssignedAddress::host(request_id, Ipv4Addr::new(100, 96, 0, 2));
        assert_eq!(
            handle(request, address()),
            FromNode::Answer(Capsule::AddressAssign(vec![mine(1), mine(2)]))
        );
    }

    /// The address is a fact the relay verifies, not a preference it honours:
    /// asking for someone else's gets a refusal, never that address and never
    /// a quiet substitution.
    #[test]
    fn a_request_for_an_address_the_node_was_not_assigned_is_refused() {
        let request = Capsule::AddressRequest(vec![AssignedAddress::host(
            protocol::FIRST_REQUEST_ID,
            Ipv4Addr::new(100, 96, 0, 9),
        )]);

        let FromNode::Answer(Capsule::AddressAssign(answers)) = handle(request, address()) else {
            unreachable!("every request is answered")
        };
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0].request_id, protocol::FIRST_REQUEST_ID);
        assert_eq!(answers[0].meaning(), protocol::Assignment::Unsatisfiable);
    }

    #[test]
    fn the_advertisement_offers_a_whole_network_for_every_protocol() {
        let network =
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/16").unwrap();
        assert_eq!(
            route_advertisement(&[Route::covering(network)]),
            Capsule::RouteAdvertisement(vec![AdvertisedRoute {
                start: Ipv4Addr::new(100, 96, 0, 0),
                end: Ipv4Addr::new(100, 96, 255, 255),
                protocol: 0,
            }])
        );
    }

    /// A node fronting a range says so, and nothing is answered: what the
    /// relay makes of the offer depends on the node's document.
    #[test]
    fn routes_advertised_by_a_node_are_passed_on_as_an_offer() {
        let offer = Capsule::RouteAdvertisement(vec![AdvertisedRoute {
            start: Ipv4Addr::new(10, 0, 0, 0),
            end: Ipv4Addr::new(10, 0, 0, 255),
            protocol: 0,
        }]);
        assert_eq!(
            handle(offer, address()),
            FromNode::RoutesOffered(vec![Route::covering_range("10.0.0.0/24".parse().unwrap())])
        );
    }

    #[test]
    fn capsules_only_relays_send_are_ignored() {
        let assign =
            Capsule::AddressAssign(vec![AssignedAddress::host(0, Ipv4Addr::new(100, 96, 0, 9))]);
        assert_eq!(handle(assign, address()), FromNode::Nothing);

        let unknown = Capsule::Unknown {
            capsule_type: 0x2a,
            payload: bytes::Bytes::from_static(b"hi"),
        };
        assert_eq!(handle(unknown, address()), FromNode::Nothing);
    }
}
