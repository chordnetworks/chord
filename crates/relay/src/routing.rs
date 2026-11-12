//! Overlay routing: which session an address belongs to.
//!
//! Every route is one address in one customer's network, owned by exactly one
//! session. Routes are keyed by [`ScopedAddress`] rather than by the number
//! alone, so the same number in two customers' networks is two routes, and a
//! lookup in one network cannot return a session in another.
//!
//! A session may also deliver to ranges behind its connector, outside the
//! network, such as `10.0.5.0/24` on the connector's own local network. Those
//! are routed by network too, so two customers may each have `10.0.5.0/24`
//! behind a connector of their own. Which ranges a session is given is for
//! the session to decide; the router only remembers it.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use chord_common::{OverlayNetworkId, ScopedAddress, SessionId};
use ipnet::Ipv4Net;
use thiserror::Error;
use tracing::info;

use crate::sessions::SessionHandle;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RouteError {
    #[error("address {address} is already routed to {owner}")]
    AddressInUse {
        address: ScopedAddress,
        owner: SessionId,
    },
}

#[derive(Debug, Default)]
pub struct OverlayRouter {
    routes: HashMap<ScopedAddress, SessionHandle>,
    /// Each network's ranges behind a connector, with the session that
    /// delivers to each. Few: one per range a binding names.
    behind: HashMap<OverlayNetworkId, Vec<(Ipv4Net, SessionHandle)>>,
}

impl OverlayRouter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Routes the session's assigned address to it. Fails rather than
    /// silently replacing an existing owner, so a stale session must be
    /// removed before a reconnecting node can reclaim its address.
    pub fn insert(&mut self, session: SessionHandle) -> Result<(), RouteError> {
        let address = session.scoped_address();
        if let Some(owner) = self.routes.get(&address) {
            return Err(RouteError::AddressInUse {
                address,
                owner: owner.id(),
            });
        }
        info!(%address, session = %session.id(), "route installed");
        self.routes.insert(address, session);
        Ok(())
    }

    /// Removes the route owned by `session`, if any. Removing a route that
    /// now belongs to a different session is a no-op, which keeps a late
    /// cleanup from an old connection from breaking the new one.
    pub fn remove(&mut self, session: &SessionHandle) {
        let address = session.scoped_address();
        let owned_by_session = self
            .routes
            .get(&address)
            .is_some_and(|owner| owner.id() == session.id());
        if owned_by_session {
            self.routes.remove(&address);
            info!(%address, session = %session.id(), "route removed");
        }
        self.route_behind(session, &[]);
    }

    pub fn lookup(&self, destination: ScopedAddress) -> Option<&SessionHandle> {
        self.routes.get(&destination)
    }

    /// Routes exactly `ranges` behind the session's connector to it, in its
    /// network, replacing whatever it was routed before. Only a session that
    /// owns its address can be given any, so a late call for an old session
    /// cannot route traffic to it.
    pub fn route_behind(&mut self, session: &SessionHandle, ranges: &[Ipv4Net]) {
        let network = session.network().id();
        let owns_its_address = self
            .routes
            .get(&session.scoped_address())
            .is_some_and(|owner| owner.id() == session.id());
        let routed = if owns_its_address { ranges } else { &[] };

        let in_network = self.behind.entry(network).or_default();
        let before = in_network.len();
        in_network.retain(|(_, owner)| owner.id() != session.id());
        let had_some = in_network.len() < before;
        in_network.extend(routed.iter().map(|range| (*range, session.clone())));
        if in_network.is_empty() {
            self.behind.remove(&network);
        }
        if had_some || !routed.is_empty() {
            info!(%network, session = %session.id(), ?routed, "ranges behind the connector routed");
        }
    }

    /// The session delivering to `destination`, an address behind some
    /// connector in `network`. Where two ranges hold it, the narrower wins,
    /// as in any routing table.
    pub fn lookup_behind(
        &self,
        network: OverlayNetworkId,
        destination: Ipv4Addr,
    ) -> Option<&SessionHandle> {
        self.behind
            .get(&network)?
            .iter()
            .filter(|(range, _)| range.contains(&destination))
            .max_by_key(|(range, _)| range.prefix_len())
            .map(|(_, session)| session)
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    use chord_common::{ConnectorId, ConnectorPolicy, OverlayAddress, OverlayNetwork};

    use super::*;
    use crate::auth::AuthenticatedNode;
    use crate::documents::FollowedDocument;
    use crate::sessions::{SessionOutbox, SessionRegistry};

    fn register(
        registry: &mut SessionRegistry,
        node: AuthenticatedNode,
    ) -> (SessionHandle, SessionOutbox) {
        let document = FollowedDocument::unfollowed(&node);
        registry.register(node, document)
    }

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    /// Another customer, given the very range Acme has.
    fn globex() -> OverlayNetwork {
        OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.96.0.0/20").unwrap()
    }

    fn address(last_octet: u8) -> OverlayAddress {
        OverlayAddress(Ipv4Addr::new(100, 96, 0, last_octet))
    }

    /// Connector number `connector`, at `100.96.0.<last_octet>` in `network`.
    fn node_in(network: OverlayNetwork, connector: u8, last_octet: u8) -> AuthenticatedNode {
        AuthenticatedNode {
            id: ConnectorId::parse(&format!("00000000-0000-4000-8000-{connector:012}")).unwrap(),
            network,
            address: address(last_octet),
            policy: Arc::new(ConnectorPolicy::none()),
        }
    }

    /// A node in Acme whose connector id ends in its address's last octet, so
    /// the two are easy to match up when a test fails.
    fn node(last_octet: u8) -> AuthenticatedNode {
        node_in(acme(), last_octet, last_octet)
    }

    #[test]
    fn routes_destination_to_owning_session() {
        let mut registry = SessionRegistry::new();
        let (a, _rx_a) = register(&mut registry, node(2));
        let (b, _rx_b) = register(&mut registry, node(3));

        let mut router = OverlayRouter::new();
        router.insert(a.clone()).unwrap();
        router.insert(b.clone()).unwrap();

        assert_eq!(
            router
                .lookup(acme().scoped(address(3)))
                .map(SessionHandle::id),
            Some(b.id())
        );
        assert_eq!(
            router
                .lookup(acme().scoped(address(2)))
                .map(SessionHandle::id),
            Some(a.id())
        );
        assert!(router.lookup(acme().scoped(address(4))).is_none());
    }

    /// Two customers may hold the same number. Each lookup names a network,
    /// and gets that network's machine or nothing.
    #[test]
    fn the_same_number_in_two_networks_is_two_routes() {
        let mut registry = SessionRegistry::new();
        let (in_acme, _rx_acme) = register(&mut registry, node_in(acme(), 1, 2));
        let (in_globex, _rx_globex) = register(&mut registry, node_in(globex(), 2, 2));
        let (acme_only, _rx_only) = register(&mut registry, node_in(acme(), 3, 3));

        let mut router = OverlayRouter::new();
        router.insert(in_acme.clone()).unwrap();
        router.insert(in_globex.clone()).unwrap();
        router.insert(acme_only).unwrap();

        let found = |router: &OverlayRouter, network: OverlayNetwork, last_octet| {
            router
                .lookup(network.scoped(address(last_octet)))
                .map(SessionHandle::id)
        };
        assert_eq!(found(&router, acme(), 2), Some(in_acme.id()));
        assert_eq!(found(&router, globex(), 2), Some(in_globex.id()));
        assert_eq!(
            found(&router, globex(), 3),
            None,
            "an address assigned only in Acme is nobody's in Globex"
        );

        router.remove(&in_globex);
        assert_eq!(found(&router, globex(), 2), None);
        assert_eq!(
            found(&router, acme(), 2),
            Some(in_acme.id()),
            "one customer's machine leaving must not take the other's route"
        );
    }

    #[test]
    fn address_cannot_be_claimed_twice() {
        let mut registry = SessionRegistry::new();
        let (first, _rx1) = register(&mut registry, node(2));
        let (second, _rx2) = register(&mut registry, node(2));

        let mut router = OverlayRouter::new();
        router.insert(first.clone()).unwrap();

        assert_eq!(
            router.insert(second),
            Err(RouteError::AddressInUse {
                address: first.scoped_address(),
                owner: first.id()
            })
        );
    }

    #[test]
    fn stale_session_cannot_remove_a_newer_owner() {
        let mut registry = SessionRegistry::new();
        let (old, _rx_old) = register(&mut registry, node(2));
        let (new, _rx_new) = register(&mut registry, node(2));

        let mut router = OverlayRouter::new();
        router.insert(old.clone()).unwrap();
        router.remove(&old);
        router.insert(new.clone()).unwrap();

        router.remove(&old);
        assert_eq!(
            router
                .lookup(acme().scoped(address(2)))
                .map(SessionHandle::id),
            Some(new.id())
        );

        router.remove(&new);
        assert!(router.is_empty());
    }

    fn range(text: &str) -> Ipv4Net {
        text.parse().unwrap()
    }

    const BEHIND: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);

    /// A range behind a connector belongs to the session it was given to, in
    /// its own network, until that session is given others or leaves.
    #[test]
    fn a_range_behind_a_connector_is_routed_to_its_session_in_its_network() {
        let mut registry = SessionRegistry::new();
        let (gateway, _rx_gateway) = register(&mut registry, node(3));
        let (in_globex, _rx_globex) = register(&mut registry, node_in(globex(), 9, 3));
        let mut router = OverlayRouter::new();
        router.insert(gateway.clone()).unwrap();
        router.insert(in_globex.clone()).unwrap();

        router.route_behind(&gateway, &[range("10.0.0.0/16")]);
        let found = |router: &OverlayRouter, network: OverlayNetwork| {
            router
                .lookup_behind(network.id(), BEHIND)
                .map(SessionHandle::id)
        };
        assert_eq!(found(&router, acme()), Some(gateway.id()));
        assert_eq!(
            found(&router, globex()),
            None,
            "the same range in another customer's network is not this one"
        );

        router.route_behind(&in_globex, &[range("10.0.5.0/24")]);
        assert_eq!(found(&router, globex()), Some(in_globex.id()));
        assert_eq!(found(&router, acme()), Some(gateway.id()));

        router.route_behind(&gateway, &[range("192.168.1.0/24")]);
        assert_eq!(found(&router, acme()), None, "a new set replaces the old");

        router.route_behind(&gateway, &[range("10.0.0.0/16")]);
        router.remove(&gateway);
        assert_eq!(found(&router, acme()), None, "leaving takes its ranges");
        assert_eq!(found(&router, globex()), Some(in_globex.id()));
    }

    #[test]
    fn the_narrower_range_wins() {
        let mut registry = SessionRegistry::new();
        let (wide, _rx_wide) = register(&mut registry, node(3));
        let (narrow, _rx_narrow) = register(&mut registry, node(4));
        let mut router = OverlayRouter::new();
        router.insert(wide.clone()).unwrap();
        router.insert(narrow.clone()).unwrap();

        router.route_behind(&wide, &[range("10.0.0.0/16")]);
        router.route_behind(&narrow, &[range("10.0.5.20/32")]);

        let found = |address| {
            router
                .lookup_behind(acme().id(), address)
                .map(SessionHandle::id)
        };
        assert_eq!(found(BEHIND), Some(narrow.id()));
        assert_eq!(found(Ipv4Addr::new(10, 0, 5, 21)), Some(wide.id()));
    }

    #[test]
    fn a_session_not_routed_at_its_own_address_is_given_no_range() {
        let mut registry = SessionRegistry::new();
        let (old, _rx_old) = register(&mut registry, node(3));
        let mut router = OverlayRouter::new();

        router.route_behind(&old, &[range("10.0.0.0/16")]);
        assert!(router.lookup_behind(acme().id(), BEHIND).is_none());
    }
}
