//! Which assigned addresses are live on this relay.
//!
//! Addresses are decided upstream, by the Management API, and reach the relay
//! already assigned. What is left to do here is verify an assignment — the
//! address must be one its network can give a connector — and make sure an
//! address has at most one live session at a time.

use std::collections::HashSet;

use chord_common::{OverlayAddress, OverlayNetwork, ScopedAddress};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpamError {
    #[error("{address} is not an address a connector may hold in {network}")]
    NotAssignable {
        address: OverlayAddress,
        network: OverlayNetwork,
    },

    #[error("address {0} is already in use")]
    AddressInUse(ScopedAddress),
}

#[derive(Debug, Default)]
pub struct LiveAddresses {
    in_use: HashSet<ScopedAddress>,
}

impl LiveAddresses {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `address` in `network` as live, if it is a connector's address
    /// there and no session already has it.
    pub fn claim(
        &mut self,
        network: OverlayNetwork,
        address: OverlayAddress,
    ) -> Result<(), IpamError> {
        if !network.can_assign(address) {
            return Err(IpamError::NotAssignable { address, network });
        }
        let scoped = network.scoped(address);
        if !self.in_use.insert(scoped) {
            return Err(IpamError::AddressInUse(scoped));
        }
        Ok(())
    }

    /// Makes an address claimable again. Releasing one that was never claimed
    /// is harmless.
    pub fn release(&mut self, address: ScopedAddress) {
        self.in_use.remove(&address);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    fn address(last_octet: u8) -> OverlayAddress {
        OverlayAddress(Ipv4Addr::new(100, 96, 0, last_octet))
    }

    #[test]
    fn an_address_is_live_for_one_session_until_released() {
        let mut live = LiveAddresses::new();
        live.claim(acme(), address(2)).unwrap();
        assert_eq!(
            live.claim(acme(), address(2)),
            Err(IpamError::AddressInUse(acme().scoped(address(2))))
        );

        live.release(acme().scoped(address(2)));
        live.claim(acme(), address(2)).unwrap();
    }

    #[test]
    fn an_address_its_network_cannot_assign_is_refused() {
        let mut live = LiveAddresses::new();
        let outside = OverlayAddress(Ipv4Addr::new(10, 0, 0, 2));
        for unassignable in [outside, acme().gateway()] {
            assert_eq!(
                live.claim(acme(), unassignable),
                Err(IpamError::NotAssignable {
                    address: unassignable,
                    network: acme(),
                })
            );
        }
    }

    #[test]
    fn the_same_number_is_live_in_two_networks_at_once() {
        let other =
            OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.96.0.0/20").unwrap();
        let mut live = LiveAddresses::new();
        live.claim(acme(), address(2)).unwrap();
        live.claim(other, address(2)).unwrap();
    }
}
