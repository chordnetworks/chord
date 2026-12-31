//! The permissions file `chord ca sign` reads, and the rule that turns its
//! permissions into each connector's policy.
//!
//! The file has the Console's shape: one network, the connectors in it, then
//! one-way permissions between them by name. Whoever writes it chooses each
//! connector's address and relays, since there is no control plane to.
//!
//! ```toml
//! [network]
//! id = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20"
//! range = "100.96.0.0/24"
//!
//! [[connectors]]
//! name = "web-1"
//! id = "0b6e…"
//! address = "100.96.0.2"
//! relays = ["https://relay.example.com:443"]
//! ssh = "web-1"              # left out: the machine is reached by hand
//!
//! [[permissions]]
//! from = "web-1"
//! to = "db-1"
//! protocol = "tcp"           # tcp, udp, icmp or any
//! ports = ["5432", "8000-8099"]  # left out: every port
//! behind = "10.0.5.0/24"     # left out: db-1 itself
//!
//! [[ports]]
//! connector = "web-1"
//! local = "15432"            # or a range, "9000-9009"
//! to = "10.0.5.20:5432"      # a range goes to the same ports: "10.0.5.30"
//! ```
//!
//! `ssh` is how `chord server` reaches a connector's machine to put files in
//! place. It is in nothing signed: the connector never sees it.
//!
//! A port is for a connector in proxy mode, which listens on it and carries
//! each connection to the host and port it names. It permits nothing: a
//! permission from that connector must still cover the host.
//!
//! Each permission is in two policies: the destination's address in the
//! source's `may_reach`, and the source's address in the destination's
//! `reachable_by`, with the same protocol, ports and range behind. Each also
//! names the connector at that address, so the two can encrypt to each other
//! and be sure of whom. This
//! rule also lives in the hosted control plane's permission queries: change
//! both together. Both are tested on the same cases, in
//! [`crate::permission_rule`].

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use chord_common::{
    ConnectorId, ConnectorPolicy, Grant, GrantProtocol, HttpsUrl, OverlayAddress, OverlayNetwork,
    PolicyError, Port, PortRange,
};
use ipnet::Ipv4Net;
use serde::Deserialize;
use thiserror::Error;

/// The file as written, before anything in it is checked.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsFile {
    network: NetworkEntry,
    #[serde(default)]
    connectors: Vec<ConnectorEntry>,
    #[serde(default)]
    permissions: Vec<PermissionEntry>,
    #[serde(default)]
    ports: Vec<PortEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkEntry {
    id: String,
    range: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectorEntry {
    name: String,
    id: String,
    address: Ipv4Addr,
    relays: Vec<String>,
    ssh: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionEntry {
    from: String,
    to: String,
    protocol: String,
    #[serde(default)]
    ports: Vec<String>,
    behind: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PortEntry {
    connector: String,
    local: String,
    /// `address:port`, or `address` alone for the same ports on that host.
    to: String,
}

/// Why a permissions file cannot be signed. Each names what to fix.
#[derive(Debug, Error)]
pub enum PermissionsError {
    #[error("the file is not valid: {0}")]
    Unreadable(#[from] toml::de::Error),

    #[error("the network is not valid: {0}")]
    Network(String),

    #[error("connector {name:?}: {reason}")]
    Connector { name: String, reason: String },

    #[error("two connectors are called {0:?}")]
    RepeatedName(String),

    #[error("two connectors have the id {0}")]
    RepeatedId(ConnectorId),

    #[error("two connectors have the address {0}")]
    RepeatedAddress(OverlayAddress),

    #[error("the permission from {from:?} to {to:?}: {reason}")]
    Permission {
        from: String,
        to: String,
        reason: String,
    },

    #[error(
        "the permission from {from:?} to {to:?} for {protocol} is given twice; give its ports \
         once, together"
    )]
    RepeatedPermission {
        from: String,
        to: String,
        protocol: GrantProtocol,
    },

    #[error("connector {name:?}'s policy cannot be used: {source}")]
    Policy { name: String, source: PolicyError },

    #[error("the port {local} on {connector:?}: {reason}")]
    Port {
        connector: String,
        local: String,
        reason: String,
    },
}

/// One connector, with everything its signed configuration says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledConnector {
    pub name: String,
    pub id: ConnectorId,
    pub address: OverlayAddress,
    pub relays: Vec<HttpsUrl>,
    pub policy: ConnectorPolicy,
    /// The local ports it listens on in proxy mode, in the file's order.
    pub ports: Vec<Port>,
    /// What to give `ssh` to reach its machine, if `chord server` may. Never
    /// signed.
    pub ssh: Option<String>,
}

/// The network, and each connector in it with its policy, in the file's
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    pub network: OverlayNetwork,
    pub connectors: Vec<CompiledConnector>,
}

impl PermissionsFile {
    pub fn parse(text: &str) -> Result<Self, PermissionsError> {
        Ok(toml::from_str(text)?)
    }

    /// Checks the file and gives each connector its policy.
    pub fn compile(&self) -> Result<Compiled, PermissionsError> {
        let network = OverlayNetwork::parse(&self.network.id, &self.network.range)
            .map_err(|error| PermissionsError::Network(error.to_string()))?;
        let mut connectors = self.connectors(network)?;
        self.give_ports(&mut connectors)?;
        let named: HashMap<&str, (OverlayAddress, ConnectorId)> = connectors
            .iter()
            .map(|connector| {
                let at = (connector.address, connector.id);
                (connector.name.as_str(), at)
            })
            .collect();

        let mut may_reach: HashMap<&str, Vec<Grant>> = HashMap::new();
        let mut reachable_by: HashMap<&str, Vec<Grant>> = HashMap::new();
        let mut given = HashSet::new();
        for permission in &self.permissions {
            let refused = |reason: String| PermissionsError::Permission {
                from: permission.from.clone(),
                to: permission.to.clone(),
                reason,
            };
            let connector_called = |name: &str| {
                named
                    .get(name)
                    .copied()
                    .ok_or_else(|| refused(format!("there is no connector called {name:?}")))
            };
            let source = connector_called(&permission.from)?;
            let destination = connector_called(&permission.to)?;
            if source == destination {
                return Err(refused(
                    "a connector needs no permission to reach itself".to_owned(),
                ));
            }
            let protocol: GrantProtocol = permission
                .protocol
                .parse()
                .map_err(|error: PolicyError| refused(error.to_string()))?;
            let ports = permission
                .ports
                .iter()
                .map(|text| port_range(text).map_err(refused))
                .collect::<Result<Vec<_>, _>>()?;
            let behind = permission
                .behind
                .as_deref()
                .map(|text| {
                    text.parse::<Ipv4Net>()
                        .map_err(|error| refused(format!("behind {text:?}: {error}")))
                })
                .transpose()?;

            // One permission per protocol from one connector to another, or
            // to one range behind it, as the Management API allows.
            if !given.insert((source, destination, protocol, behind)) {
                return Err(PermissionsError::RepeatedPermission {
                    from: permission.from.clone(),
                    to: permission.to.clone(),
                    protocol,
                });
            }

            let grant_with = |(address, connector)| {
                let grant = match behind {
                    None => Grant::new(address, protocol, ports.clone()),
                    Some(range) => Grant::behind(address, range, protocol, ports.clone()),
                };
                grant.map(|grant| grant.with_connector(connector))
            };
            may_reach
                .entry(permission.from.as_str())
                .or_default()
                .push(grant_with(destination).map_err(|error| refused(error.to_string()))?);
            reachable_by
                .entry(permission.to.as_str())
                .or_default()
                .push(grant_with(source).map_err(|error| refused(error.to_string()))?);
        }

        let connectors = connectors
            .into_iter()
            .map(|mut connector| {
                let name = connector.name.as_str();
                connector.policy = ConnectorPolicy::new(
                    may_reach.remove(name).unwrap_or_default(),
                    reachable_by.remove(name).unwrap_or_default(),
                );
                connector
                    .policy
                    .check_for(network, connector.address)
                    .map_err(|source| PermissionsError::Policy {
                        name: connector.name.clone(),
                        source,
                    })?;
                Ok(connector)
            })
            .collect::<Result<Vec<_>, PermissionsError>>()?;
        Ok(Compiled {
            network,
            connectors,
        })
    }

    /// The connectors, each checked alone and against the others, with no
    /// policy yet.
    fn connectors(
        &self,
        network: OverlayNetwork,
    ) -> Result<Vec<CompiledConnector>, PermissionsError> {
        let mut names = HashSet::new();
        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        let mut connectors = Vec::with_capacity(self.connectors.len());
        for entry in &self.connectors {
            let refused = |reason: String| PermissionsError::Connector {
                name: entry.name.clone(),
                reason,
            };
            let id = ConnectorId::parse(&entry.id).map_err(|error| refused(error.to_string()))?;
            let address = OverlayAddress::new(entry.address);
            if !network.can_assign(address) {
                return Err(refused(format!(
                    "{address} is not an address a connector may hold in {network}"
                )));
            }
            if entry.relays.is_empty() {
                return Err(refused("it names no relay to dial".to_owned()));
            }
            let relays = entry
                .relays
                .iter()
                .map(|relay| HttpsUrl::parse(relay).map_err(|error| refused(error.to_string())))
                .collect::<Result<Vec<_>, _>>()?;

            if !names.insert(entry.name.clone()) {
                return Err(PermissionsError::RepeatedName(entry.name.clone()));
            }
            if !ids.insert(id) {
                return Err(PermissionsError::RepeatedId(id));
            }
            if !addresses.insert(address) {
                return Err(PermissionsError::RepeatedAddress(address));
            }
            connectors.push(CompiledConnector {
                name: entry.name.clone(),
                id,
                address,
                relays,
                policy: ConnectorPolicy::none(),
                ports: Vec::new(),
                ssh: entry.ssh.clone(),
            });
        }
        Ok(connectors)
    }

    /// Gives each connector the ports the file names on it. Two of its ports
    /// may not share a local port: only one can listen there.
    fn give_ports(&self, connectors: &mut [CompiledConnector]) -> Result<(), PermissionsError> {
        for entry in &self.ports {
            let refused = |reason: String| PermissionsError::Port {
                connector: entry.connector.clone(),
                local: entry.local.clone(),
                reason,
            };
            let port = port_entry(&entry.local, &entry.to).map_err(refused)?;
            let Some(connector) = connectors
                .iter_mut()
                .find(|connector| connector.name == entry.connector)
            else {
                return Err(refused(format!(
                    "there is no connector called {:?}",
                    entry.connector
                )));
            };
            if let Some(taken) = connector
                .ports
                .iter()
                .find(|other| overlap(other.local(), port.local()))
            {
                return Err(refused(format!(
                    "{} is already a port on {:?}: {taken}",
                    taken.local(),
                    entry.connector
                )));
            }
            connector.ports.push(port);
        }
        Ok(())
    }
}

/// A `[[ports]]` entry's `local` and `to`, as one port. Public so `chord
/// server port` reads its command line exactly as this file's ports are read.
pub fn port_entry(local: &str, to: &str) -> Result<Port, String> {
    let local = port_range(local)?;
    let (address, on_host) = match to.split_once(':') {
        Some((address, port)) => (
            address,
            port.trim().parse::<u16>().map_err(|_| {
                format!("{to:?} is not an address and a port, such as 10.0.5.20:5432")
            })?,
        ),
        // The same ports on the host as on the connector.
        None => (to, local.first()),
    };
    let address = address
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("{to:?} does not start with an IPv4 address, such as 10.0.5.20"))?;
    Port::new(local, address, on_host).map_err(|error| error.to_string())
}

fn overlap(one: PortRange, other: PortRange) -> bool {
    one.first() <= other.last() && other.first() <= one.last()
}

/// `5432` or `8000-8099`. Public so `chord server allow` reads a port from
/// its command line exactly as this file's `ports` are read.
pub fn port_range(text: &str) -> Result<PortRange, String> {
    let port = |part: &str| {
        part.trim()
            .parse::<u16>()
            .map_err(|_| format!("{text:?} is not a port or a run of ports such as 8000-8099"))
    };
    let (first, last) = if let Some((first, last)) = text.split_once('-') {
        (port(first)?, port(last)?)
    } else {
        let only = port(text)?;
        (only, only)
    };
    PortRange::new(first, last).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;
    use std::time::Duration;

    use chord_common::TrustDomain;
    use chord_identity::{ConfigurationSignerTrust, TrustAnchors};
    use chord_proto::{DocumentVerifier, signed_file};

    use super::*;

    use crate::permission_rule::{CASES, End, ExpectedGrant, ExpectedPolicy, Permission};

    const NETWORK: &str = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20";
    const WEB_ID: &str = "00000000-0000-4000-8000-00000000000a";
    const DB_ID: &str = "00000000-0000-4000-8000-00000000000b";

    fn address(end: End) -> OverlayAddress {
        match end {
            End::Web => OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
            End::Db => OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 3)),
        }
    }

    /// The file for `permissions` between web-1 and db-1, written as a
    /// person would write it.
    fn file_for(permissions: &[Permission]) -> String {
        let mut text = format!(
            "[network]\nid = \"{NETWORK}\"\nrange = \"100.96.0.0/24\"\n\n\
             [[connectors]]\nname = \"web-1\"\nid = \"{WEB_ID}\"\naddress = \"{}\"\n\
             relays = [\"https://relay-1:4433\"]\n\n\
             [[connectors]]\nname = \"db-1\"\nid = \"{DB_ID}\"\naddress = \"{}\"\n\
             relays = [\"https://relay-1:4433\"]\n",
            address(End::Web),
            address(End::Db)
        );
        for permission in permissions {
            let ports: Vec<String> = permission
                .ports
                .iter()
                .map(|&(first, last)| {
                    if first == last {
                        format!("\"{first}\"")
                    } else {
                        format!("\"{first}-{last}\"")
                    }
                })
                .collect();
            let _ = write!(
                text,
                "\n[[permissions]]\nfrom = \"{}\"\nto = \"{}\"\nprotocol = \"{}\"\nports = [{}]\n",
                permission.from.name(),
                permission.to.name(),
                permission.protocol,
                ports.join(", ")
            );
            if let Some(range) = permission.behind {
                let _ = writeln!(text, "behind = \"{range}\"");
            }
        }
        text
    }

    fn id(end: End) -> ConnectorId {
        ConnectorId::parse(match end {
            End::Web => WEB_ID,
            End::Db => DB_ID,
        })
        .unwrap()
    }

    fn grant(expected: &ExpectedGrant) -> Grant {
        let protocol: GrantProtocol = expected.protocol.parse().unwrap();
        let ports = expected
            .ports
            .iter()
            .map(|&(first, last)| PortRange::new(first, last).unwrap())
            .collect();
        let grant = match expected.behind {
            None => Grant::new(address(expected.at), protocol, ports),
            Some(range) => Grant::behind(
                address(expected.at),
                range.parse().unwrap(),
                protocol,
                ports,
            ),
        };
        grant.unwrap().with_connector(id(expected.at))
    }

    fn policy(expected: ExpectedPolicy) -> ConnectorPolicy {
        ConnectorPolicy::new(
            expected.may_reach.iter().map(grant).collect(),
            expected.reachable_by.iter().map(grant).collect(),
        )
    }

    fn compile(text: &str) -> Result<Compiled, PermissionsError> {
        PermissionsFile::parse(text)?.compile()
    }

    /// The rule, held to the cases it shares with the control plane's SQL.
    #[test]
    fn the_permission_rule_cases_compile_from_a_file() {
        for case in CASES {
            let compiled = compile(&file_for(case.permissions))
                .map_err(|error| format!("{}: {error}", case.name))
                .unwrap();
            let policy_of = |name: &str| {
                compiled
                    .connectors
                    .iter()
                    .find(|connector| connector.name == name)
                    .unwrap()
                    .policy
                    .clone()
            };
            assert_eq!(policy_of("web-1"), policy(case.web), "{}: web-1", case.name);
            assert_eq!(policy_of("db-1"), policy(case.db), "{}: db-1", case.name);
        }
    }

    #[test]
    fn the_connectors_keep_their_ids_addresses_and_relays() {
        let compiled = compile(&file_for(&[])).unwrap();
        let web = &compiled.connectors[0];
        assert_eq!(web.name, "web-1");
        assert_eq!(web.id, ConnectorId::parse(WEB_ID).unwrap());
        assert_eq!(web.address, address(End::Web));
        assert_eq!(
            web.relays,
            [HttpsUrl::parse("https://relay-1:4433").unwrap()]
        );
        assert_eq!(web.policy, ConnectorPolicy::none());
    }

    fn with_ssh_on_web(text: &str) -> String {
        text.replacen(
            "relays = [\"https://relay-1:4433\"]\n",
            "relays = [\"https://relay-1:4433\"]\nssh = \"web-1.example\"\n",
            1,
        )
    }

    #[test]
    fn a_connector_may_carry_how_to_reach_its_machine() {
        let compiled = compile(&with_ssh_on_web(&file_for(&[]))).unwrap();
        assert_eq!(compiled.connectors[0].ssh.as_deref(), Some("web-1.example"));
        assert_eq!(compiled.connectors[1].ssh, None);
    }

    /// The destination is for `chord server` alone: what is signed for each
    /// connector is the same, byte for byte, with it or without it.
    #[test]
    fn how_to_reach_a_machine_is_not_signed() {
        let dir = std::env::temp_dir().join(format!("chord-ssh-sign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap();
        let pki = crate::DevPki::create(
            &dir,
            &crate::DevPkiOptions {
                trust_domain: trust_domain.clone(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let mut verifier = DocumentVerifier::new(ConfigurationSignerTrust::new(
            TrustAnchors::from_pem(&std::fs::read(dir.join(crate::pki_files::ROOT_CERT)).unwrap())
                .unwrap(),
            trust_domain.clone(),
        ));
        let mut signed_contents = |text: &str| {
            let file = crate::sign::sign(
                pki.dir(),
                trust_domain.clone(),
                &compile(text).unwrap(),
                Duration::from_secs(3600),
            )
            .unwrap();
            signed_file::decode(&file)
                .unwrap()
                .iter()
                .map(|document| {
                    let target = ConnectorId::parse(&document.connector_id).unwrap();
                    let checked = verifier.verify(&document.signed_document, target).unwrap();
                    (checked.target, checked.config_hash)
                })
                .collect::<Vec<_>>()
        };

        let text = file_for(&[permission("tcp", &[(5432, 5432)])]);
        assert_eq!(
            signed_contents(&with_ssh_on_web(&text)),
            signed_contents(&text)
        );
    }

    fn refusal(text: &str) -> String {
        compile(text).unwrap_err().to_string()
    }

    fn permission(protocol: &'static str, ports: &'static [(u16, u16)]) -> Permission {
        Permission {
            from: End::Web,
            to: End::Db,
            protocol,
            ports,
            behind: None,
        }
    }

    #[test]
    fn a_permission_naming_an_unknown_connector_is_refused() {
        let text =
            file_for(&[permission("tcp", &[(22, 22)])]).replace("to = \"db-1\"", "to = \"db-2\"");
        assert!(refusal(&text).contains("no connector called \"db-2\""));
    }

    #[test]
    fn a_repeated_name_id_or_address_is_refused() {
        let text = file_for(&[]);
        assert!(
            refusal(&text.replace("\"db-1\"", "\"web-1\"")).contains("two connectors are called")
        );
        assert!(refusal(&text.replace(DB_ID, WEB_ID)).contains("two connectors have the id"));
        assert!(
            refusal(&text.replace("100.96.0.3", "100.96.0.2"))
                .contains("two connectors have the address")
        );
    }

    #[test]
    fn an_address_outside_the_network_is_refused() {
        let text = file_for(&[]).replace("100.96.0.3", "100.97.0.3");
        assert!(refusal(&text).contains("not an address a connector may hold"));
    }

    #[test]
    fn the_same_permission_twice_is_refused() {
        let text = file_for(&[
            permission("tcp", &[(22, 22)]),
            permission("tcp", &[(80, 80)]),
        ]);
        assert!(refusal(&text).contains("given twice"));
    }

    #[test]
    fn ports_on_ping_are_refused() {
        let text = file_for(&[permission("icmp", &[(80, 80)])]);
        assert!(refusal(&text).contains("cannot name ports"));
    }

    #[test]
    fn a_range_inside_the_network_is_refused() {
        let text = file_for(&[Permission {
            behind: Some("100.96.0.128/25"),
            ..permission("any", &[])
        }]);
        assert!(refusal(&text).contains("overlaps"));
    }

    #[test]
    fn a_word_the_file_does_not_know_is_refused() {
        let text = file_for(&[]).replace("[network]\n", "[network]\nreach = \"everything\"\n");
        assert!(refusal(&text).contains("unknown field"));
    }

    fn with_port(connector: &str, local: &str, to: &str) -> String {
        format!(
            "{}\n[[ports]]\nconnector = \"{connector}\"\nlocal = \"{local}\"\nto = \"{to}\"\n",
            file_for(&[])
        )
    }

    fn port(first: u16, last: u16, host: [u8; 4], on_host: u16) -> Port {
        Port::new(
            PortRange::new(first, last).unwrap(),
            Ipv4Addr::from(host),
            on_host,
        )
        .unwrap()
    }

    #[test]
    fn a_port_compiles_onto_its_connector() {
        let compiled = compile(&with_port("web-1", "15432", "10.0.5.20:5432")).unwrap();
        assert_eq!(
            compiled.connectors[0].ports,
            [port(15432, 15432, [10, 0, 5, 20], 5432)]
        );
        assert_eq!(compiled.connectors[1].ports, []);
    }

    #[test]
    fn a_range_to_an_address_alone_goes_to_the_same_ports() {
        let compiled = compile(&with_port("web-1", "9000-9009", "10.0.5.30")).unwrap();
        assert_eq!(
            compiled.connectors[0].ports,
            [port(9000, 9009, [10, 0, 5, 30], 9000)]
        );
    }

    #[test]
    fn a_port_on_an_unknown_connector_is_refused() {
        let text = with_port("app-1", "15432", "10.0.5.20:5432");
        assert!(refusal(&text).contains("no connector called \"app-1\""));
    }

    #[test]
    fn a_range_to_one_port_is_refused() {
        let text = with_port("web-1", "9000-9009", "10.0.5.30:80");
        assert!(refusal(&text).contains("cannot all go to port 80"));
    }
}
