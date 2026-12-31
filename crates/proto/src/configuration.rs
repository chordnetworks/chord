//! What a connector is told to do, as the programs that act on it see it.
//!
//! [`ConnectorConfiguration`] is the content of a desired-state document in
//! Chord's own types: relays as [`HttpsUrl`]s, the connector's network as an
//! [`OverlayNetwork`] and its address in it as an [`OverlayAddress`], what
//! it may reach and who may reach it as a [`ConnectorPolicy`], the roots as
//! [`TrustAnchors`], and the local ports it listens on in proxy mode as
//! [`Port`]s. The control plane builds
//! one and signs it; the agent receives one from a verified document. Neither
//! ever handles the protobuf message it travels as — that conversion happens
//! here, once, in both directions.
//!
//! Building one *is* validating it. Every field is checked as the value is
//! constructed, so a configuration that exists is a configuration an agent can
//! apply, and the rule "validate completely before switching" needs no second
//! pass: a document that verifies and converts is a document that is usable.

use std::net::Ipv4Addr;

use chord_common::{
    ConnectorId, ConnectorPolicy, Grant, GrantProtocol, HttpsUrl, OverlayAddress, OverlayNetwork,
    OverlayNetworkError, PolicyError, Port, PortRange,
};
use chord_identity::{AnchorError, TrustAnchors};
use thiserror::Error;

use crate::v1;

/// More relays than this is not a priority list; it is a mistake.
const MAX_RELAYS: usize = 16;

/// Why a configuration is not one an agent could act on.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigurationError {
    #[error("no relays to connect to")]
    NoRelays,

    #[error("{0} relays is more than any priority list needs")]
    TooManyRelays(usize),

    #[error("relay {url:?} is not a usable address: {reason}")]
    BadRelay { url: String, reason: String },

    #[error("{0:?} is not an IPv4 overlay address")]
    BadAddress(String),

    #[error("no overlay network named")]
    NoNetwork,

    #[error("overlay network unusable: {0}")]
    BadNetwork(#[from] OverlayNetworkError),

    #[error("{address} is not an address a connector may hold in {network}")]
    AddressNotInNetwork {
        address: OverlayAddress,
        network: OverlayNetwork,
    },

    #[error("policy unusable: {0}")]
    BadPolicy(#[from] PolicyError),

    #[error("a grant names protocol number {0}, which this program does not know")]
    UnknownGrantProtocol(i32),

    #[error("{0} is not a port")]
    BadPort(u32),

    #[error("{0:?} is not an IPv4 range")]
    BadRange(String),

    #[error("a grant names {0:?}, which is not a connector's id")]
    BadConnector(String),

    #[error("trust anchors unusable: {0}")]
    BadTrustAnchors(#[from] AnchorError),

    #[error("renewing at {0}% of a certificate's lifetime is not between 1 and 99")]
    BadRenewalPoint(u32),
}

/// When a connector should renew its certificate, if the control plane says
/// otherwise than the agent's built-in default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RenewalOverrides {
    /// Renew once this percentage of the certificate's lifetime has passed.
    renew_at_percent_of_lifetime: Option<u8>,
}

impl RenewalOverrides {
    /// No overrides: the agent's defaults apply.
    pub fn none() -> Self {
        Self::default()
    }

    pub fn renew_at_percent_of_lifetime(percent: u8) -> Result<Self, ConfigurationError> {
        if (1..=99).contains(&percent) {
            Ok(Self {
                renew_at_percent_of_lifetime: Some(percent),
            })
        } else {
            Err(ConfigurationError::BadRenewalPoint(u32::from(percent)))
        }
    }

    pub fn renew_at(&self) -> Option<u8> {
        self.renew_at_percent_of_lifetime
    }
}

/// Everything a desired-state document tells one connector, schema 1 to 5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorConfiguration {
    relays: Vec<HttpsUrl>,
    overlay_network: OverlayNetwork,
    overlay_address: OverlayAddress,
    policy: ConnectorPolicy,
    trust_anchors: TrustAnchors,
    renewal: RenewalOverrides,
    ports: Vec<Port>,
}

impl ConnectorConfiguration {
    #[expect(
        clippy::too_many_arguments,
        reason = "one argument per field of the document, each checked here"
    )]
    pub fn new(
        relays: Vec<HttpsUrl>,
        overlay_network: OverlayNetwork,
        overlay_address: OverlayAddress,
        policy: ConnectorPolicy,
        trust_anchors: TrustAnchors,
        renewal: RenewalOverrides,
        ports: Vec<Port>,
    ) -> Result<Self, ConfigurationError> {
        if relays.is_empty() {
            return Err(ConfigurationError::NoRelays);
        }
        if relays.len() > MAX_RELAYS {
            return Err(ConfigurationError::TooManyRelays(relays.len()));
        }
        if !overlay_network.can_assign(overlay_address) {
            return Err(ConfigurationError::AddressNotInNetwork {
                address: overlay_address,
                network: overlay_network,
            });
        }
        policy.check_for(overlay_network, overlay_address)?;
        Ok(Self {
            relays,
            overlay_network,
            overlay_address,
            policy,
            trust_anchors,
            renewal,
            ports,
        })
    }

    /// Where to open the data tunnel, most preferred first. Never empty.
    /// Names, not addresses: they are looked up when dialled.
    pub fn relays(&self) -> &[HttpsUrl] {
        &self.relays
    }

    /// The customer's network this connector belongs to.
    pub fn overlay_network(&self) -> OverlayNetwork {
        self.overlay_network
    }

    /// The address this connector was assigned in its network. In schema 1
    /// the relay still assigns the address over CONNECT-IP; an agent told
    /// something different by its relay refuses the tunnel.
    pub fn overlay_address(&self) -> OverlayAddress {
        self.overlay_address
    }

    /// What this connector may reach, and who may reach it. The agent's own
    /// copy: the relay holds the same policy, and the relay's is the one that
    /// decides.
    pub fn policy(&self) -> &ConnectorPolicy {
        &self.policy
    }

    /// The roots this connector should trust from now on.
    pub fn trust_anchors(&self) -> &TrustAnchors {
        &self.trust_anchors
    }

    pub fn renewal(&self) -> RenewalOverrides {
        self.renewal
    }

    /// The local ports this connector listens on in proxy mode, each
    /// standing for a host and port. A port permits nothing: what it
    /// carries is checked against the policy like any other packet.
    pub fn ports(&self) -> &[Port] {
        &self.ports
    }

    /// The protobuf message this configuration travels as.
    pub(crate) fn to_wire(&self) -> v1::DesiredState {
        v1::DesiredState {
            relays: self
                .relays
                .iter()
                .map(|url| v1::RelayEndpoint {
                    url: url.to_string(),
                })
                .collect(),
            overlay_address: self.overlay_address.to_string(),
            trust_anchors: self.trust_anchors.der().to_vec(),
            renewal: self.renewal.renew_at().map(|percent| v1::RenewalOverrides {
                renew_at_percent_of_lifetime: Some(u32::from(percent)),
            }),
            overlay_network: Some(v1::OverlayNetwork {
                id: self.overlay_network.id().to_string(),
                range: self.overlay_network.range().to_string(),
            }),
            policy: Some(policy_to_wire(&self.policy)),
            ports: self.ports.iter().map(port_to_wire).collect(),
        }
    }

    /// Reads a configuration out of the protobuf message, checking every field.
    pub(crate) fn from_wire(wire: v1::DesiredState) -> Result<Self, ConfigurationError> {
        let relays = wire
            .relays
            .into_iter()
            .map(|relay| {
                HttpsUrl::parse(&relay.url).map_err(|error| ConfigurationError::BadRelay {
                    url: relay.url.clone(),
                    reason: error.to_string(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let overlay_address = address_from_wire(&wire.overlay_address)?;
        let network = wire.overlay_network.ok_or(ConfigurationError::NoNetwork)?;
        let overlay_network = OverlayNetwork::parse(&network.id, &network.range)?;
        // A document compiled before policies existed carries none. Deny by
        // default makes that the policy of a connector with no bindings.
        let policy = match wire.policy {
            Some(policy) => policy_from_wire(policy)?,
            None => ConnectorPolicy::none(),
        };
        let trust_anchors = TrustAnchors::from_der(wire.trust_anchors)?;
        let renewal = match wire
            .renewal
            .and_then(|renewal| renewal.renew_at_percent_of_lifetime)
        {
            None => RenewalOverrides::none(),
            Some(percent) => u8::try_from(percent)
                .map_err(|_| ConfigurationError::BadRenewalPoint(percent))
                .and_then(RenewalOverrides::renew_at_percent_of_lifetime)?,
        };
        let ports = wire
            .ports
            .into_iter()
            .map(port_from_wire)
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(
            relays,
            overlay_network,
            overlay_address,
            policy,
            trust_anchors,
            renewal,
            ports,
        )
    }
}

fn address_from_wire(text: &str) -> Result<OverlayAddress, ConfigurationError> {
    text.parse::<Ipv4Addr>()
        .map(OverlayAddress::new)
        .map_err(|_| ConfigurationError::BadAddress(text.to_owned()))
}

fn policy_to_wire(policy: &ConnectorPolicy) -> v1::ConnectorPolicy {
    v1::ConnectorPolicy {
        may_reach: policy.may_reach().iter().map(grant_to_wire).collect(),
        reachable_by: policy.reachable_by().iter().map(grant_to_wire).collect(),
    }
}

fn grant_to_wire(grant: &Grant) -> v1::Grant {
    let protocol = match grant.protocol() {
        GrantProtocol::Tcp => v1::GrantProtocol::Tcp,
        GrantProtocol::Udp => v1::GrantProtocol::Udp,
        GrantProtocol::Icmp => v1::GrantProtocol::Icmp,
        GrantProtocol::Any => v1::GrantProtocol::Any,
    };
    v1::Grant {
        address: grant.address().to_string(),
        range: grant
            .range_behind()
            .map(|range| range.to_string())
            .unwrap_or_default(),
        protocol: protocol.into(),
        ports: grant
            .ports()
            .iter()
            .map(|range| v1::PortRange {
                first: u32::from(range.first()),
                last: u32::from(range.last()),
            })
            .collect(),
        network: grant.network_elsewhere().map(|network| v1::OverlayNetwork {
            id: network.id().to_string(),
            range: network.range().to_string(),
        }),
        connector_id: grant
            .connector()
            .map(|connector| connector.to_string())
            .unwrap_or_default(),
    }
}

fn policy_from_wire(wire: v1::ConnectorPolicy) -> Result<ConnectorPolicy, ConfigurationError> {
    let grants = |wire: Vec<v1::Grant>| {
        wire.into_iter()
            .map(grant_from_wire)
            .collect::<Result<Vec<_>, _>>()
    };
    Ok(ConnectorPolicy::new(
        grants(wire.may_reach)?,
        grants(wire.reachable_by)?,
    ))
}

fn grant_from_wire(wire: v1::Grant) -> Result<Grant, ConfigurationError> {
    // A protocol added by a later control plane is refused, not skipped: an
    // agent that dropped the grants it could not read would be running a
    // policy nobody wrote.
    let protocol = match v1::GrantProtocol::try_from(wire.protocol) {
        Ok(v1::GrantProtocol::Tcp) => GrantProtocol::Tcp,
        Ok(v1::GrantProtocol::Udp) => GrantProtocol::Udp,
        Ok(v1::GrantProtocol::Icmp) => GrantProtocol::Icmp,
        Ok(v1::GrantProtocol::Any) => GrantProtocol::Any,
        Ok(v1::GrantProtocol::Unspecified) | Err(_) => {
            return Err(ConfigurationError::UnknownGrantProtocol(wire.protocol));
        }
    };
    let ports = wire
        .ports
        .into_iter()
        .map(port_range_from_wire)
        .collect::<Result<Vec<_>, _>>()?;
    let range = if wire.range.is_empty() {
        None
    } else {
        Some(
            wire.range
                .parse()
                .map_err(|_| ConfigurationError::BadRange(wire.range.clone()))?,
        )
    };
    let address = address_from_wire(&wire.address)?;
    let grant = match range {
        None => Grant::new(address, protocol, ports)?,
        Some(range) => Grant::behind(address, range, protocol, ports)?,
    };
    let grant = match wire.network {
        None => grant,
        Some(network) => grant.elsewhere(OverlayNetwork::parse(&network.id, &network.range)?),
    };
    Ok(if wire.connector_id.is_empty() {
        grant
    } else {
        grant.with_connector(
            ConnectorId::parse(&wire.connector_id)
                .map_err(|_| ConfigurationError::BadConnector(wire.connector_id.clone()))?,
        )
    })
}

fn port_range_from_wire(wire: v1::PortRange) -> Result<PortRange, ConfigurationError> {
    Ok(PortRange::new(
        port_from_number(wire.first)?,
        port_from_number(wire.last)?,
    )?)
}

fn port_from_number(number: u32) -> Result<u16, ConfigurationError> {
    u16::try_from(number).map_err(|_| ConfigurationError::BadPort(number))
}

fn port_to_wire(port: &Port) -> v1::Port {
    v1::Port {
        local: Some(v1::PortRange {
            first: u32::from(port.local().first()),
            last: u32::from(port.local().last()),
        }),
        address: port.address().to_string(),
        port: u32::from(port.port()),
    }
}

fn port_from_wire(wire: v1::Port) -> Result<Port, ConfigurationError> {
    // A port with no local ports listens on nothing: refused, as port 0 is.
    let local = wire.local.ok_or(ConfigurationError::BadPort(0))?;
    let Ok(address) = wire.address.parse::<Ipv4Addr>() else {
        return Err(ConfigurationError::BadAddress(wire.address));
    };
    Ok(Port::new(
        port_range_from_wire(local)?,
        address,
        port_from_number(wire.port)?,
    )?)
}
