//! Passing traffic on to the ranges behind this machine.
//!
//! A connector *fronts* a range when a binding lets another machine reach
//! addresses on this machine's local network, such as a database at
//! `10.0.5.20` that runs no agent. Two things of Linux make that work, and
//! this module owns both:
//!
//! ```text
//! forwarding           the kernel passes a packet arriving on chord0 on to the
//!                      network the range is on, and the answer back
//! the `chord` table    an nftables table that rewrites the source of each such
//!                      packet to this machine's own address there, so the
//!                      answer comes back here, and lets nothing else through
//!                      that switching forwarding on would otherwise let through
//! ```
//!
//! Equivalent to `sysctl net.ipv4.conf.<interface>.forwarding=1` for `chord0`
//! and each interface a range is reached by, and `nft -f` of the table that
//! [`ruleset`] writes.
//!
//! Forwarding is needed on the local network's interface as well as on
//! `chord0`, because Linux forwards a packet only if forwarding is on for the
//! interface it *arrived* on, and the answer arrives there. Where this agent
//! switches it on, its table drops everything forwarded from that interface
//! except answers going back into the tunnel, so the machine forwards nothing
//! it did not forward before. Where forwarding was on already, somebody chose
//! it, and it is left as it was.
//!
//! All of it stays while the agent restarts, as the network device does, so
//! a restart costs a pause rather than the connections through it;
//! `chord connector uninstall` undoes it. The interfaces this agent switches
//! forwarding on for are recorded in its state before it switches them on,
//! so whatever stops it, a later run or `uninstall` can put each one back,
//! and an interface somebody else switched on is never switched off.

#[cfg(any(target_os = "linux", test))]
use chord_common::{OverlayAddress, OverlayNetwork};
#[cfg(any(target_os = "linux", test))]
use ipnet::Ipv4Net;

#[cfg(not(target_os = "linux"))]
pub use elsewhere::Fronting;
#[cfg(target_os = "linux")]
pub use linux::{Fronting, undo_everything};

/// The nftables table that passes traffic on to `ranges`, the ones this
/// machine can deliver to, from `network`, arriving on `tunnel_interface`.
/// `guarded` are the interfaces this agent switched forwarding on for: only
/// answers going back into the tunnel are forwarded from them.
///
/// Written whole and loaded in one go, replacing any table of the same name,
/// so the machine is never between two half-written rule sets.
#[cfg(any(target_os = "linux", test))]
fn ruleset(
    network: OverlayNetwork,
    callers_elsewhere: &[OverlayAddress],
    ranges: &[Ipv4Net],
    tunnel_interface: &str,
    guarded: &[String],
) -> String {
    let ranges = ranges
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    // Its own network, and each connector in another network that a grant
    // lets reach a range here, alone.
    let source = std::iter::once(network.range().to_string())
        .chain(
            callers_elsewhere
                .iter()
                .map(|caller| format!("{caller}/32")),
        )
        .collect::<Vec<_>>()
        .join(", ");
    let guard = if guarded.is_empty() {
        String::new()
    } else {
        let guarded = guarded
            .iter()
            .map(|interface| format!("\"{interface}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!("\t\tiifname {{ {guarded} }} drop\n")
    };

    format!(
        "{REPLACE}table ip {TABLE} {{\n\
         \tchain postrouting {{\n\
         \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
         \t\tiifname \"{tunnel_interface}\" ip saddr {{ {source} }} ip daddr {{ {ranges} }} masquerade\n\
         \t}}\n\
         \tchain forward {{\n\
         \t\ttype filter hook forward priority filter; policy accept;\n\
         \t\tiifname \"{tunnel_interface}\" ip saddr {{ {source} }} ip daddr {{ {ranges} }} accept\n\
         \t\tiifname \"{tunnel_interface}\" drop\n\
         \t\toifname \"{tunnel_interface}\" ct state established,related accept\n\
         {guard}\
         \t}}\n\
         }}\n"
    )
}

/// The table's name. Nothing else on the machine is expected to use it.
#[cfg(any(target_os = "linux", test))]
const TABLE: &str = "chord";

/// Removes the table if it is there, and is not an error if it is not: nft
/// will not delete a table that does not exist, but will declare one that
/// does.
#[cfg(any(target_os = "linux", test))]
const REPLACE: &str = "table ip chord\ndelete table ip chord\n";

/// Whether an interface name can go into a rule and a path as it is. Linux
/// allows almost anything in one, quotes included; a name that is not
/// letters, digits and `-_.` is not used, rather than written into a rule.
#[cfg(any(target_os = "linux", test))]
fn is_plain_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeSet;

    use chord_common::{OverlayAddress, OverlayNetwork, TransportError};
    use ipnet::Ipv4Net;
    use tokio::io::AsyncWriteExt;
    use tracing::{info, warn};

    use super::{REPLACE, TABLE, is_plain_interface_name, ruleset};
    use crate::netlink::Netlink;
    use crate::state::StateStore;

    /// What this machine is set up to pass on, and what this agent changed to
    /// set it up.
    #[derive(Debug)]
    pub struct Fronting {
        tunnel_interface: String,
        netlink: Netlink,
        state: StateStore,
        /// Interfaces this agent switched forwarding on for, and must switch
        /// off again.
        switched_on: BTreeSet<String>,
        /// Whether the table may be loaded. From a run that stopped without
        /// tidying up, it may be, whatever this run has done.
        table_loaded: bool,
        /// What was last set up: the request, and the ranges it came to.
        applied: Option<Applied>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Applied {
        network: OverlayNetwork,
        callers_elsewhere: Vec<OverlayAddress>,
        ranges: Vec<Ipv4Net>,
        deliverable: Vec<Ipv4Net>,
    }

    impl Fronting {
        pub fn new(tunnel_interface: String, netlink: Netlink, state: StateStore) -> Self {
            let switched_on: BTreeSet<String> = state.load_forwarding().into_iter().collect();
            if !switched_on.is_empty() {
                info!(interfaces = ?switched_on, "an earlier run left forwarding switched on; this one will put it back");
            }
            Self {
                tunnel_interface,
                netlink,
                state,
                table_loaded: !switched_on.is_empty(),
                switched_on,
                applied: None,
            }
        }

        /// Sets this machine up to pass traffic from `network`, and from
        /// `callers_elsewhere`, connectors in other networks, on to exactly
        /// `ranges` behind it, taking down whatever was set up for others, and
        /// returns the ranges it can now deliver to. A range this machine has
        /// no route to, or routes into the tunnel itself, is left out.
        pub async fn apply(
            &mut self,
            network: OverlayNetwork,
            callers_elsewhere: &[OverlayAddress],
            ranges: &[Ipv4Net],
        ) -> Result<Vec<Ipv4Net>, TransportError> {
            if let Some(applied) = &self.applied
                && applied.network == network
                && applied.callers_elsewhere == callers_elsewhere
                && applied.ranges == ranges
            {
                return Ok(applied.deliverable.clone());
            }
            self.applied = None;

            let (deliverable, exits) = self.reachable(ranges).await?;
            if deliverable.is_empty() {
                self.tear_down().await;
                self.applied = Some(Applied {
                    network,
                    callers_elsewhere: callers_elsewhere.to_vec(),
                    ranges: ranges.to_vec(),
                    deliverable,
                });
                return Ok(Vec::new());
            }

            let mut needed = exits.clone();
            needed.insert(self.tunnel_interface.clone());
            // Asked of every interface, recorded or not: after a restart of
            // the machine, one this agent switched on is off again.
            let mut to_switch_on = Vec::new();
            for interface in &needed {
                if !forwarding_is_on(interface)? {
                    to_switch_on.push(interface.clone());
                }
            }

            // The table goes in before forwarding is switched on, so there is
            // no moment when a local network's interface forwards unguarded.
            let guarded: Vec<String> = exits
                .iter()
                .filter(|exit| self.switched_on.contains(*exit) || to_switch_on.contains(exit))
                .cloned()
                .collect();
            load(&ruleset(
                network,
                callers_elsewhere,
                &deliverable,
                &self.tunnel_interface,
                &guarded,
            ))
            .await?;
            self.table_loaded = true;

            // Recorded before it is switched on, so that however this run
            // ends, the record names every interface it may have changed and
            // `uninstall` can put each back.
            for interface in to_switch_on {
                self.switched_on.insert(interface.clone());
                self.remember_switched_on();
                if let Err(error) = set_forwarding(&interface, true) {
                    self.switched_on.remove(&interface);
                    self.remember_switched_on();
                    return Err(error);
                }
            }
            let no_longer_needed: Vec<String> =
                self.switched_on.difference(&needed).cloned().collect();
            for interface in no_longer_needed {
                self.switch_off(&interface);
            }

            info!(ranges = ?deliverable, forwarding_switched_on_for = ?self.switched_on, "set up to pass traffic on to the ranges behind this machine");
            self.applied = Some(Applied {
                network,
                callers_elsewhere: callers_elsewhere.to_vec(),
                ranges: ranges.to_vec(),
                deliverable: deliverable.clone(),
            });
            Ok(deliverable)
        }

        /// Undoes everything this agent set up: forwarding first, so nothing
        /// is forwarded once the table that guards it has gone.
        pub async fn tear_down(&mut self) {
            let switched_on: Vec<String> = self.switched_on.iter().cloned().collect();
            for interface in switched_on {
                self.switch_off(&interface);
            }
            if self.table_loaded {
                match load(REPLACE).await {
                    Ok(()) => {
                        self.table_loaded = false;
                        info!("no longer passing traffic on to ranges behind this machine");
                    }
                    Err(error) => warn!(%error, "could not remove this agent's firewall table"),
                }
            }
            self.applied = None;
        }

        /// Of `ranges`, those this machine can deliver to, and the interfaces
        /// it delivers to them by.
        async fn reachable(
            &self,
            ranges: &[Ipv4Net],
        ) -> Result<(Vec<Ipv4Net>, BTreeSet<String>), TransportError> {
            let mut deliverable = Vec::new();
            let mut exits = BTreeSet::new();
            for range in ranges {
                match self.netlink.interface_towards(range.network()).await? {
                    None => {
                        warn!("not passing traffic on to {range}: this machine has no route there");
                    }
                    Some(exit) if exit.name == self.tunnel_interface => {
                        warn!(
                            "not passing traffic on to {range}: this machine routes it into the tunnel itself"
                        );
                    }
                    Some(exit) if !is_plain_interface_name(&exit.name) => {
                        warn!(interface = ?exit.name, "not passing traffic on to {range}: its interface's name is not one this agent will write into a rule");
                    }
                    Some(exit) => {
                        deliverable.push(*range);
                        exits.insert(exit.name);
                    }
                }
            }
            Ok((deliverable, exits))
        }

        fn switch_off(&mut self, interface: &str) {
            match set_forwarding(interface, false) {
                Ok(()) => info!(%interface, "switched forwarding back off"),
                // An interface that has gone has taken its setting with it.
                Err(error) => warn!(%interface, %error, "could not switch forwarding back off"),
            }
            self.switched_on.remove(interface);
            self.remember_switched_on();
        }

        fn remember_switched_on(&self) {
            let interfaces: Vec<String> = self.switched_on.iter().cloned().collect();
            if let Err(error) = self.state.save_forwarding(&interfaces) {
                warn!(%error, "could not record which interfaces forwarding is switched on for");
            }
        }
    }

    /// Undoes whatever any run of this agent set up, from its record alone,
    /// and says what it found, one line each. For `uninstall`, which runs
    /// with no configuration and no tunnel. Forwarding goes first, so nothing
    /// is forwarded once the table that guards it has gone.
    pub async fn undo_everything(state: &StateStore) -> Vec<String> {
        let mut done = Vec::new();
        let mut still_on = Vec::new();
        let recorded = state.load_forwarding();
        if recorded.is_empty() {
            done.push("forwarding: this connector switched it on for no interface".to_owned());
        }
        for interface in recorded {
            if !std::path::Path::new(&forwarding_path(&interface)).exists() {
                done.push(format!(
                    "forwarding: {interface} is no longer on this machine"
                ));
                continue;
            }
            match set_forwarding(&interface, false) {
                Ok(()) => done.push(format!("forwarding: switched back off for {interface}")),
                Err(error) => {
                    done.push(format!("forwarding: {error}"));
                    still_on.push(interface);
                }
            }
        }
        if let Err(error) = state.save_forwarding(&still_on) {
            done.push(format!("forwarding: could not update the record: {error}"));
        }

        match table_is_loaded().await {
            Ok(false) => done.push(format!("firewall: no {TABLE} table")),
            Ok(true) => match load(REPLACE).await {
                Ok(()) => done.push(format!("firewall: removed the {TABLE} table")),
                Err(error) => done.push(format!("firewall: {error}")),
            },
            Err(error) => done.push(format!("firewall: {error}")),
        }
        done
    }

    /// `nft list table ip chord`, asked only for whether it succeeds. With no
    /// nft on the machine, no table can have been loaded.
    async fn table_is_loaded() -> Result<bool, TransportError> {
        let listed = tokio::process::Command::new("nft")
            .args(["list", "table", "ip", TABLE])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await;
        match listed {
            Ok(status) => Ok(status.success()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(configure_error(
                format!("ask nft whether the {TABLE} table is loaded"),
                &error,
            )),
        }
    }

    fn forwarding_path(interface: &str) -> String {
        format!("/proc/sys/net/ipv4/conf/{interface}/forwarding")
    }

    fn forwarding_is_on(interface: &str) -> Result<bool, TransportError> {
        std::fs::read_to_string(forwarding_path(interface))
            .map(|value| value.trim() == "1")
            .map_err(|error| {
                configure_error(format!("read whether {interface} forwards packets"), &error)
            })
    }

    fn set_forwarding(interface: &str, on: bool) -> Result<(), TransportError> {
        let (value, action) = if on { ("1", "on") } else { ("0", "off") };
        std::fs::write(forwarding_path(interface), value).map_err(|error| {
            configure_error(
                format!("switch forwarding {action} for {interface}"),
                &error,
            )
        })
    }

    fn configure_error(action: impl Into<String>, reason: &impl ToString) -> TransportError {
        TransportError::Configure {
            action: action.into(),
            reason: reason.to_string(),
        }
    }

    /// `nft -f -`: loads `rules` in one transaction.
    async fn load(rules: &str) -> Result<(), TransportError> {
        let action = "load this agent's firewall table";
        let mut nft = tokio::process::Command::new("nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => configure_error(
                    action,
                    &"nft is not installed; passing traffic on needs nftables",
                ),
                _ => configure_error(action, &error),
            })?;
        if let Some(mut stdin) = nft.stdin.take() {
            stdin
                .write_all(rules.as_bytes())
                .await
                .map_err(|error| configure_error(action, &error))?;
        }
        let finished = nft
            .wait_with_output()
            .await
            .map_err(|error| configure_error(action, &error))?;
        if finished.status.success() {
            Ok(())
        } else {
            Err(configure_error(
                action,
                &String::from_utf8_lossy(&finished.stderr).trim(),
            ))
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod elsewhere {
    use chord_common::{OverlayAddress, OverlayNetwork, TransportError};
    use ipnet::Ipv4Net;

    use crate::state::StateStore;

    /// Only Linux passes traffic on. Anywhere else a range behind this
    /// machine is refused, and none is offered to the relay.
    #[derive(Debug)]
    pub struct Fronting;

    impl Fronting {
        pub fn new(_tunnel_interface: String, _state: StateStore) -> Self {
            Self
        }

        #[expect(
            clippy::unused_async_trait_impl,
            reason = "stands in for the Linux version, which awaits, with the same signature"
        )]
        pub async fn apply(
            &mut self,
            _network: OverlayNetwork,
            _callers_elsewhere: &[OverlayAddress],
            ranges: &[Ipv4Net],
        ) -> Result<Vec<Ipv4Net>, TransportError> {
            if ranges.is_empty() {
                return Ok(Vec::new());
            }
            Err(TransportError::UnsupportedPlatform(
                "passing traffic on to a range behind this machine",
            ))
        }

        pub async fn tear_down(&mut self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap()
    }

    fn ranges(texts: &[&str]) -> Vec<Ipv4Net> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    /// The whole table, as nft is handed it: the rewrite, what may be
    /// forwarded from the tunnel, the answers back, and nothing else from an
    /// interface this agent switched forwarding on for.
    #[test]
    fn the_table_passes_on_only_what_is_fronted_and_the_answers() {
        let table = ruleset(
            acme(),
            &[],
            &ranges(&["10.0.5.0/24", "192.168.7.20/32"]),
            "chord0",
            &["eth1".to_owned()],
        );
        assert_eq!(
            table,
            "table ip chord\n\
             delete table ip chord\n\
             table ip chord {\n\
             \tchain postrouting {\n\
             \t\ttype nat hook postrouting priority srcnat; policy accept;\n\
             \t\tiifname \"chord0\" ip saddr { 100.96.0.0/20 } ip daddr { 10.0.5.0/24, 192.168.7.20/32 } masquerade\n\
             \t}\n\
             \tchain forward {\n\
             \t\ttype filter hook forward priority filter; policy accept;\n\
             \t\tiifname \"chord0\" ip saddr { 100.96.0.0/20 } ip daddr { 10.0.5.0/24, 192.168.7.20/32 } accept\n\
             \t\tiifname \"chord0\" drop\n\
             \t\toifname \"chord0\" ct state established,related accept\n\
             \t\tiifname { \"eth1\" } drop\n\
             \t}\n\
             }\n"
        );
    }

    /// A connector in another network that may reach a range here is let
    /// through and rewritten as this machine's own network is, by its
    /// address alone.
    #[test]
    fn the_table_passes_on_what_a_connector_elsewhere_may_reach() {
        let app = OverlayAddress::new(std::net::Ipv4Addr::new(100, 64, 0, 5));
        let table = ruleset(acme(), &[app], &ranges(&["10.20.0.5/32"]), "chord0", &[]);
        assert!(table.contains(
            "iifname \"chord0\" ip saddr { 100.96.0.0/20, 100.64.0.5/32 } ip daddr { 10.20.0.5/32 } masquerade\n"
        ));
        assert!(table.contains(
            "iifname \"chord0\" ip saddr { 100.96.0.0/20, 100.64.0.5/32 } ip daddr { 10.20.0.5/32 } accept\n"
        ));
    }

    /// Where forwarding was already on, somebody chose it: nothing they
    /// forward is stopped.
    #[test]
    fn an_interface_that_already_forwarded_is_not_guarded() {
        let table = ruleset(acme(), &[], &ranges(&["10.0.5.0/24"]), "chord0", &[]);
        assert!(!table.contains("iifname {"));
        assert!(table.contains("iifname \"chord0\" drop"));
    }

    #[test]
    fn only_a_plain_interface_name_is_written_into_a_rule() {
        for plain in ["eth0", "enp3s0", "br-1a2b", "wlan0.100", "veth_x"] {
            assert!(is_plain_interface_name(plain), "{plain}");
        }
        for odd in [
            "",
            "eth\"0",
            "a b",
            "../../etc",
            "sixteen-letters!",
            "abcdefghijklmnop",
        ] {
            assert!(!is_plain_interface_name(odd), "{odd}");
        }
    }
}
