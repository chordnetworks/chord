//! The agent's interface to the Linux kernel's network configuration,
//! equivalent to what the `ip` command does.
//!
//! Only this module speaks rtnetlink. Callers describe what they want
//! ("give chord0 this address", "route this prefix via chord0") and get a
//! `TransportError::Configure` with a readable message when the kernel
//! refuses.

use std::net::{IpAddr, Ipv4Addr};

use chord_common::{OverlayAddress, TransportError};
use futures::TryStreamExt;
use ipnet::Ipv4Net;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteHeader};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

use crate::routes::AttachedNetwork;

#[derive(Clone)]
pub struct Netlink {
    handle: Handle,
}

impl std::fmt::Debug for Netlink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Netlink").finish_non_exhaustive()
    }
}

impl Netlink {
    /// Opens a netlink socket and runs its I/O in a background task.
    pub fn connect() -> Result<Self, TransportError> {
        let (connection, handle, _) =
            rtnetlink::new_connection().map_err(|error| TransportError::Configure {
                action: "open netlink socket".to_owned(),
                reason: error.to_string(),
            })?;
        tokio::spawn(connection);
        Ok(Self { handle })
    }

    /// `ip addr add <address>/32 dev <index>`
    pub async fn assign_address(
        &self,
        interface_index: u32,
        interface_name: &str,
        address: OverlayAddress,
    ) -> Result<(), TransportError> {
        self.handle
            .address()
            .add(interface_index, IpAddr::V4(address.as_ipv4()), 32)
            .execute()
            .await
            .map_err(|error| {
                configure_error(format!("assign {address}/32 to {interface_name}"), &error)
            })
    }

    /// Leaves `address` as the only IPv4 address on the interface: removes
    /// any other, and adds it unless it is already there, as it is on a
    /// device an earlier run of this connector left.
    pub async fn keep_only_address(
        &self,
        interface_index: u32,
        interface_name: &str,
        address: OverlayAddress,
    ) -> Result<(), TransportError> {
        let mut present = self
            .handle
            .address()
            .get()
            .set_link_index_filter(interface_index)
            .execute();
        let mut already_there = false;
        let mut others = Vec::new();
        loop {
            let message = match present.try_next().await {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(error) => {
                    return Err(configure_error(
                        format!("list the addresses on {interface_name}"),
                        &error,
                    ));
                }
            };
            let held = message
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    AddressAttribute::Address(IpAddr::V4(held)) => Some(*held),
                    _ => None,
                });
            match held {
                Some(held) if held == address.as_ipv4() && message.header.prefix_len == 32 => {
                    already_there = true;
                }
                Some(_) => others.push(message),
                None => {}
            }
        }
        for other in others {
            self.handle
                .address()
                .del(other)
                .execute()
                .await
                .map_err(|error| {
                    configure_error(
                        format!("remove another connector's address from {interface_name}"),
                        &error,
                    )
                })?;
        }
        if already_there {
            return Ok(());
        }
        self.assign_address(interface_index, interface_name, address)
            .await
    }

    /// `ip link set <index> mtu <mtu> up`
    pub async fn set_mtu_and_up(
        &self,
        interface_index: u32,
        interface_name: &str,
        mtu: u32,
    ) -> Result<(), TransportError> {
        let message = LinkUnspec::new_with_index(interface_index)
            .mtu(mtu)
            .up()
            .build();
        self.handle
            .link()
            .set(message)
            .execute()
            .await
            .map_err(|error| {
                configure_error(format!("bring up {interface_name} with mtu {mtu}"), &error)
            })
    }

    /// `ip route add <prefix> dev <index>`
    pub async fn add_route(
        &self,
        prefix: Ipv4Net,
        interface_index: u32,
        interface_name: &str,
    ) -> Result<(), TransportError> {
        let route = route_message(prefix, interface_index);
        self.handle
            .route()
            .add(route)
            .execute()
            .await
            .map_err(|error| {
                configure_error(
                    format!("install overlay route {prefix} on {interface_name}"),
                    &error,
                )
            })
    }

    /// `ip route del <prefix> dev <index>`
    pub async fn remove_route(
        &self,
        prefix: Ipv4Net,
        interface_index: u32,
        interface_name: &str,
    ) -> Result<(), TransportError> {
        let route = route_message(prefix, interface_index);
        self.handle
            .route()
            .del(route)
            .execute()
            .await
            .map_err(|error| {
                configure_error(
                    format!("remove overlay route {prefix} from {interface_name}"),
                    &error,
                )
            })
    }

    /// `ip -4 route show dev <index>`: the prefixes routed into the
    /// interface, which on a device an earlier run left are the routes it
    /// installed. Like `ip`, this reads only the main table: the kernel keeps
    /// an entry of its own for the interface's address in another, `local`,
    /// which nobody installed and which cannot be removed as a route.
    pub async fn routes_on(&self, interface_index: u32) -> Result<Vec<Ipv4Net>, TransportError> {
        let every = RouteMessageBuilder::<Ipv4Addr>::new().build();
        let mut routes = self.handle.route().get(every).execute();
        let mut prefixes = Vec::new();
        loop {
            let route = match routes.try_next().await {
                Ok(Some(route)) => route,
                Ok(None) => break,
                Err(error) => {
                    return Err(configure_error(
                        "list the routes into the tunnel".to_owned(),
                        &error,
                    ));
                }
            };
            let into_this_interface = route.attributes.iter().any(
                |attribute| matches!(attribute, RouteAttribute::Oif(index) if *index == interface_index),
            );
            if !into_this_interface || route.header.table != RouteHeader::RT_TABLE_MAIN {
                continue;
            }
            let destination = route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Destination(RouteAddress::Inet(destination)) => {
                        Some(*destination)
                    }
                    _ => None,
                });
            if let Some(destination) = destination
                && let Ok(prefix) =
                    Ipv4Net::new(destination, route.header.destination_prefix_length)
            {
                prefixes.push(prefix);
            }
        }
        Ok(prefixes)
    }

    /// `ip link del <name>`: removes the interface, and every route into it
    /// with it. Returns whether there was one to remove.
    pub async fn delete_interface(&self, name: &str) -> Result<bool, TransportError> {
        let mut links = self
            .handle
            .link()
            .get()
            .match_name(name.to_owned())
            .execute();
        let index = match links.try_next().await {
            Ok(Some(link)) => link.header.index,
            Ok(None) => return Ok(false),
            Err(rtnetlink::Error::NetlinkError(message)) if message.raw_code().abs() == ENODEV => {
                return Ok(false);
            }
            Err(error) => return Err(configure_error(format!("look up {name}"), &error)),
        };
        self.handle
            .link()
            .del(index)
            .execute()
            .await
            .map_err(|error| configure_error(format!("delete {name}"), &error))?;
        Ok(true)
    }

    /// `ip route get <destination>`: the interface the kernel sends a packet
    /// for `destination` out of, or `None` if it has no route there.
    pub async fn interface_towards(
        &self,
        destination: Ipv4Addr,
    ) -> Result<Option<Interface>, TransportError> {
        let lookup = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(destination, 32)
            .build();
        let mut answers = self.handle.route().get(lookup).execute();
        let route = match answers.try_next().await {
            Ok(route) => route,
            // The kernel's way of saying it has no route there.
            Err(rtnetlink::Error::NetlinkError(message))
                if message.raw_code().abs() == ENETUNREACH =>
            {
                return Ok(None);
            }
            Err(error) => {
                return Err(configure_error(
                    format!("look up the route to {destination}"),
                    &error,
                ));
            }
        };
        let index = route.and_then(|route| {
            route
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    RouteAttribute::Oif(index) => Some(*index),
                    _ => None,
                })
        });
        match index {
            Some(index) => Ok(Some(self.interface(index).await?)),
            None => Ok(None),
        }
    }

    /// `ip -4 addr show`: every IPv4 network an interface of this machine is
    /// on, as the address and prefix length the interface was given.
    pub async fn attached_networks(&self) -> Result<Vec<AttachedNetwork>, TransportError> {
        let mut addresses = self.handle.address().get().execute();
        let mut attached = Vec::new();
        loop {
            let message = match addresses.try_next().await {
                Ok(Some(message)) => message,
                Ok(None) => break,
                Err(error) => {
                    return Err(configure_error(
                        "list this machine's addresses".to_owned(),
                        &error,
                    ));
                }
            };
            let local = message
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    AddressAttribute::Local(IpAddr::V4(address))
                    | AddressAttribute::Address(IpAddr::V4(address)) => Some(*address),
                    _ => None,
                });
            let Some(address) = local else {
                continue;
            };
            let Ok(network) = Ipv4Net::new(address, message.header.prefix_len) else {
                continue;
            };
            attached.push(AttachedNetwork {
                network: network.trunc(),
                interface: self.interface(message.header.index).await?.name,
            });
        }
        Ok(attached)
    }

    /// The interface with this index, by name.
    async fn interface(&self, index: u32) -> Result<Interface, TransportError> {
        let mut links = self.handle.link().get().match_index(index).execute();
        let link = links.try_next().await.map_err(|error| {
            configure_error(format!("look up interface number {index}"), &error)
        })?;
        let name = link
            .and_then(|link| {
                link.attributes
                    .into_iter()
                    .find_map(|attribute| match attribute {
                        LinkAttribute::IfName(name) => Some(name),
                        _ => None,
                    })
            })
            .unwrap_or_else(|| format!("interface {index}"));
        Ok(Interface { index, name })
    }
}

/// One of this machine's network interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    pub index: u32,
    pub name: String,
}

/// The kernel's "network is unreachable".
const ENETUNREACH: i32 = 101;

/// The kernel's "no such device".
const ENODEV: i32 = 19;

fn route_message(
    prefix: Ipv4Net,
    interface_index: u32,
) -> rtnetlink::packet_route::route::RouteMessage {
    RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(prefix.network(), prefix.prefix_len())
        .output_interface(interface_index)
        .build()
}

fn configure_error(action: String, error: &rtnetlink::Error) -> TransportError {
    let reason = match error {
        // The kernel's errno is the useful part; the netlink wrapper's Debug
        // output buries it.
        rtnetlink::Error::NetlinkError(message) => {
            let errno = message.raw_code().abs();
            format!(
                "{} (errno {errno})",
                std::io::Error::from_raw_os_error(errno)
            )
        }
        other => other.to_string(),
    };
    TransportError::Configure { action, reason }
}
