//! The kernel routing-table entries that steer overlay traffic into the TUN
//! interface, kept in step with what the relay says it will carry.
//!
//! Equivalent to `ip route add 100.96.0.0/16 dev chord0`, except that the
//! prefixes are not known in advance: they come from the relay's route
//! advertisements, and each advertisement is the complete list, so a later
//! one can add prefixes and take others away. [`RouteSet`] owns that
//! difference — callers hand it the prefixes they want and it makes the
//! kernel match.
//!
//! Routes are installed after the interface is up and stay when the agent
//! stops, with the persistent device they point into: a restarted agent
//! finds them, adopts them, and changes only what differs, so the machine is
//! never told "no route" during a restart. With no agent behind the device,
//! what is routed into it is dropped there and goes nowhere else.
//! `uninstall` removes the device, and the routes with it.
//!
//! A relay also offers routes to ranges behind other connectors, which are
//! somebody's ordinary local network, and may be this machine's. A route
//! into the tunnel for a network this machine is itself on would take its
//! own local traffic away from where it belongs, so such a route is skipped
//! and logged, never installed.

use std::collections::BTreeSet;

use chord_common::{OverlayNetwork, TransportError};
use ipnet::Ipv4Net;
#[cfg(target_os = "linux")]
use tracing::info;
use tracing::warn;

/// A network one of this machine's interfaces is on: `eth0`'s
/// `192.168.1.0/24`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedNetwork {
    pub network: Ipv4Net,
    pub interface: String,
}

/// The overlay routes currently in the kernel for one interface.
///
/// Ordered, so that logs and tests see prefixes in a predictable order rather
/// than whatever a hash happened to produce.
#[derive(Debug)]
pub struct RouteSet {
    interface_name: String,
    interface_index: u32,
    installed: BTreeSet<Ipv4Net>,
    #[cfg(target_os = "linux")]
    netlink: crate::netlink::Netlink,
}

/// What has to happen to the kernel to reach a wanted set of prefixes.
#[derive(Debug, PartialEq, Eq)]
struct RouteChange {
    add: Vec<Ipv4Net>,
    remove: Vec<Ipv4Net>,
}

impl RouteChange {
    fn is_empty(&self) -> bool {
        self.add.is_empty() && self.remove.is_empty()
    }
}

impl RouteSet {
    #[cfg(target_os = "linux")]
    pub fn new(
        interface_name: String,
        interface_index: u32,
        netlink: crate::netlink::Netlink,
    ) -> Self {
        Self {
            interface_name,
            interface_index,
            installed: BTreeSet::new(),
            netlink,
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn new(interface_name: String, interface_index: u32) -> Self {
        Self {
            interface_name,
            interface_index,
            installed: BTreeSet::new(),
        }
    }

    /// Makes the kernel carry exactly `wanted`: adds the prefixes that are
    /// missing and removes the ones no longer wanted. Applying the same set
    /// twice is a no-op, so a relay that repeats its advertisement — which is
    /// what happens on every reconnect — costs nothing.
    #[cfg(target_os = "linux")]
    pub async fn apply(&mut self, wanted: &[Ipv4Net]) -> Result<(), TransportError> {
        let change = plan(&self.installed, wanted);
        if change.is_empty() {
            return Ok(());
        }

        // Additions come first: a set that replaces one prefix with another
        // is then never without a route to the addresses both cover.
        for prefix in change.add {
            self.netlink
                .add_route(prefix, self.interface_index, &self.interface_name)
                .await?;
            self.installed.insert(prefix);
            info!(%prefix, interface = %self.interface_name, "route installed");
        }

        for prefix in change.remove {
            // A route that cannot be removed is still forgotten. The
            // alternative — refusing the whole advertisement because the
            // kernel would not let go of one stale prefix — would leave the
            // node without the routes it was just told to use.
            match self
                .netlink
                .remove_route(prefix, self.interface_index, &self.interface_name)
                .await
            {
                Ok(()) => info!(%prefix, interface = %self.interface_name, "route removed"),
                Err(error) => warn!(%prefix, %error, "could not remove route; forgetting it"),
            }
            self.installed.remove(&prefix);
        }

        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "stands in for the Linux version, which awaits, with the same signature"
    )]
    pub async fn apply(&mut self, wanted: &[Ipv4Net]) -> Result<(), TransportError> {
        let _ = (&self.interface_name, self.interface_index);
        // Asking for the routes that are already there — none — is not a
        // failure even where routes cannot be installed at all.
        if plan(&self.installed, wanted).is_empty() {
            return Ok(());
        }
        Err(TransportError::UnsupportedPlatform("route installation"))
    }

    /// Counts the routes already in the device, left by an earlier run, as
    /// installed, so the next advertisement changes only what differs.
    #[cfg(target_os = "linux")]
    pub async fn adopt_installed(&mut self) -> Result<(), TransportError> {
        let present = self.netlink.routes_on(self.interface_index).await?;
        if !present.is_empty() {
            info!(routes = ?present, interface = %self.interface_name, "kept the routes an earlier run installed");
        }
        self.installed = present.into_iter().collect();
        Ok(())
    }

    /// Makes the kernel carry what a relay advertised, `prefixes`, less any
    /// that clash with a network this machine is on. The connector's own
    /// overlay network is always carried: it is where the tunnel itself is.
    pub async fn apply_advertised(
        &mut self,
        prefixes: &[Ipv4Net],
        own_network: Option<OverlayNetwork>,
    ) -> Result<(), TransportError> {
        let attached = self.attached_networks().await?;
        let routable = without_clashes(
            prefixes,
            own_network.as_ref().map(OverlayNetwork::range),
            &attached,
            &self.interface_name,
        );
        self.apply(&routable).await
    }

    #[cfg(target_os = "linux")]
    async fn attached_networks(&self) -> Result<Vec<AttachedNetwork>, TransportError> {
        self.netlink.attached_networks().await
    }

    /// Nowhere else can routes be installed at all, so there is nothing to
    /// clash with.
    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "stands in for the Linux version, which awaits, with the same signature"
    )]
    async fn attached_networks(&self) -> Result<Vec<AttachedNetwork>, TransportError> {
        Ok(Vec::new())
    }
}

/// The prefixes of `wanted` that may be routed into the tunnel: all but those
/// overlapping a network on one of this machine's other interfaces. Pure, so
/// the decision can be tested without a machine to look at.
fn without_clashes(
    wanted: &[Ipv4Net],
    own_network: Option<Ipv4Net>,
    attached: &[AttachedNetwork],
    tunnel_interface: &str,
) -> Vec<Ipv4Net> {
    wanted
        .iter()
        .copied()
        .filter(|prefix| {
            if own_network.is_some_and(|own| own.contains(prefix)) {
                return true;
            }
            let clash = attached.iter().find(|attached| {
                attached.interface != tunnel_interface && overlaps(*prefix, attached.network)
            });
            match clash {
                Some(clash) => {
                    warn!(
                        "not routing {prefix}: it overlaps this machine's own network {} on {}",
                        clash.network, clash.interface
                    );
                    false
                }
                None => true,
            }
        })
        .collect()
}

fn overlaps(one: Ipv4Net, other: Ipv4Net) -> bool {
    one.contains(&other.network()) || other.contains(&one.network())
}

/// The difference between what the kernel has and what it should have. Pure,
/// so the decision can be tested without a kernel to change.
fn plan(installed: &BTreeSet<Ipv4Net>, wanted: &[Ipv4Net]) -> RouteChange {
    let wanted: BTreeSet<Ipv4Net> = wanted.iter().copied().collect();
    RouteChange {
        add: wanted.difference(installed).copied().collect(),
        remove: installed.difference(&wanted).copied().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed(prefixes: &[&str]) -> BTreeSet<Ipv4Net> {
        prefixes
            .iter()
            .map(|prefix| prefix.parse().unwrap())
            .collect()
    }

    fn wanted(prefixes: &[&str]) -> Vec<Ipv4Net> {
        prefixes
            .iter()
            .map(|prefix| prefix.parse().unwrap())
            .collect()
    }

    #[test]
    fn the_first_advertisement_installs_everything_in_it() {
        assert_eq!(
            plan(&installed(&[]), &wanted(&["100.96.0.0/16", "10.0.0.0/8"])),
            RouteChange {
                add: wanted(&["10.0.0.0/8", "100.96.0.0/16"]),
                remove: vec![],
            }
        );
    }

    #[test]
    fn repeating_an_advertisement_changes_nothing() {
        let change = plan(&installed(&["100.96.0.0/16"]), &wanted(&["100.96.0.0/16"]));
        assert!(change.is_empty());
    }

    #[test]
    fn a_replacing_advertisement_adds_and_removes() {
        // RFC 9484 §4.7.3: each advertisement is the complete list, so a
        // prefix missing from the new one has to come out of the kernel.
        assert_eq!(
            plan(
                &installed(&["100.96.0.0/16", "10.0.0.0/8"]),
                &wanted(&["100.96.0.0/16", "192.168.0.0/24"])
            ),
            RouteChange {
                add: wanted(&["192.168.0.0/24"]),
                remove: wanted(&["10.0.0.0/8"]),
            }
        );
    }

    #[test]
    fn an_empty_advertisement_removes_every_route() {
        assert_eq!(
            plan(&installed(&["100.96.0.0/16", "10.0.0.0/8"]), &[]),
            RouteChange {
                add: vec![],
                remove: wanted(&["10.0.0.0/8", "100.96.0.0/16"]),
            }
        );
    }

    fn attached(network: &str, interface: &str) -> AttachedNetwork {
        AttachedNetwork {
            network: network.parse().unwrap(),
            interface: interface.to_owned(),
        }
    }

    /// A range behind another connector is routed into the tunnel unless this
    /// machine is on that network itself, wholly or in part.
    #[test]
    fn a_route_that_overlaps_a_network_this_machine_is_on_is_skipped() {
        let on_this_machine = [
            attached("192.168.1.0/24", "eth0"),
            attached("127.0.0.0/8", "lo"),
            attached("100.96.0.2/32", "chord0"),
        ];
        let own = Some("100.96.0.0/20".parse().unwrap());

        assert_eq!(
            without_clashes(
                &wanted(&[
                    "100.96.0.0/20",
                    "10.0.5.0/24",
                    "192.168.0.0/16",
                    "192.168.1.128/25",
                    "192.168.2.0/24",
                ]),
                own,
                &on_this_machine,
                "chord0",
            ),
            wanted(&["100.96.0.0/20", "10.0.5.0/24", "192.168.2.0/24"])
        );
    }

    /// The tunnel's own network is the tunnel. Skipping it for a clash would
    /// leave the machine cut off, so it is carried whatever else is here.
    #[test]
    fn the_connectors_own_network_is_never_skipped() {
        let own = "100.96.0.0/20".parse().unwrap();
        assert_eq!(
            without_clashes(
                &[own],
                Some(own),
                &[attached("100.96.0.7/32", "tailscale0")],
                "chord0",
            ),
            [own]
        );
    }

    #[test]
    fn a_prefix_advertised_twice_is_installed_once() {
        assert_eq!(
            plan(
                &installed(&[]),
                &wanted(&["100.96.0.0/16", "100.96.0.0/16"])
            ),
            RouteChange {
                add: wanted(&["100.96.0.0/16"]),
                remove: vec![],
            }
        );
    }
}
