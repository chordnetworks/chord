//! Which relay to open the data tunnel to, and opening it.
//!
//! The relays come from the configuration in force: a priority list, most
//! preferred first. [`RelayChoice`] answers the node's questions about that
//! list, and [`open_tunnel`] works down it until one relay gives this agent
//! a tunnel with the address the configuration expects.
//!
//! `--relay` is a development override. It wins over the configuration, and
//! the agent says so every time it connects, because an agent pinned to a
//! relay by hand does not follow the control plane when it moves connectors.

use chord_common::{HttpsUrl, OverlayAddress, OverlayNetwork, TransportError};
use thiserror::Error;
use tracing::{info, warn};

use crate::client::RelayClient;
use crate::desired_state::ConfigurationWatch;
use crate::masque::ConnectIpTunnel;
use crate::observed::Mismatch;
use crate::tls::ClientTls;

/// Why no tunnel could be opened.
#[derive(Debug, Error)]
pub enum OpenError {
    #[error("no relay to connect to yet")]
    NoRelays,

    #[error("no relay could be reached: {}", .attempts.join("; "))]
    Unreachable { attempts: Vec<String> },

    /// Every relay answered, and none holds a document for this connector.
    #[error(
        "the relay does not know this connector (it answered 403): the connector may have been \
         removed or disabled, or the relay may not have the newest signed file"
    )]
    UnknownConnector,

    /// A relay assigned an address the configuration does not. The tunnel is
    /// refused: two sources of truth disagreeing about who this machine is
    /// is a fault to report, not something to guess past.
    #[error(
        "{relay} assigned {}, but the configuration says {}",
        .mismatch.assigned_by_relay,
        .mismatch.in_configuration
    )]
    AddressMismatch { relay: HttpsUrl, mismatch: Mismatch },
}

/// A tunnel, and the relay it is to.
#[derive(Debug)]
pub struct OpenedTunnel {
    pub tunnel: ConnectIpTunnel,
    pub relay: HttpsUrl,
}

/// The relays this agent may use, as the configuration and `--relay` say.
#[derive(Debug, Clone)]
pub struct RelayChoice {
    override_relay: Option<HttpsUrl>,
    configuration: ConfigurationWatch,
}

/// What one attempt to open a tunnel needs, taken from a [`RelayChoice`] at
/// one moment, so the attempt can run on its own task.
#[derive(Debug, Clone)]
pub struct Candidates {
    pub relays: Vec<HttpsUrl>,
    pub expected_address: Option<OverlayAddress>,
}

impl RelayChoice {
    pub fn new(override_relay: Option<HttpsUrl>, configuration: ConfigurationWatch) -> Self {
        Self {
            override_relay,
            configuration,
        }
    }

    pub fn is_overridden(&self) -> bool {
        self.override_relay.is_some()
    }

    /// The relays to try now, most preferred first, and the address a relay
    /// must assign.
    pub fn candidates(&self) -> Candidates {
        let configuration = self.configuration.borrow();
        let relays = match (&self.override_relay, configuration.as_ref()) {
            (Some(relay), _) => vec![relay.clone()],
            (None, Some(configuration)) => configuration.relays().to_vec(),
            (None, None) => Vec::new(),
        };
        Candidates {
            relays,
            expected_address: configuration
                .as_ref()
                .map(chord_proto::ConnectorConfiguration::overlay_address),
        }
    }

    /// This connector's network, once a configuration says which it is. With
    /// `--relay` a tunnel can be open before one does.
    pub fn network(&self) -> Option<OverlayNetwork> {
        self.configuration
            .borrow()
            .as_ref()
            .map(chord_proto::ConnectorConfiguration::overlay_network)
    }

    /// Whether `relay` is one the configuration names. Not "the first one":
    /// any relay on the list is a place this connector is meant to be.
    pub fn is_assigned(&self, relay: &HttpsUrl) -> bool {
        self.configuration
            .borrow()
            .as_ref()
            .is_some_and(|configuration| configuration.relays().contains(relay))
    }

    /// Waits until there is somewhere to connect: at once with `--relay`,
    /// otherwise until a configuration is in force.
    pub async fn wait_until_known(&mut self) {
        if self.override_relay.is_some() {
            return;
        }
        if self.configuration.borrow().is_none() {
            info!("no configuration yet; waiting for the control plane");
        }
        // An error means the control session is gone for good, which only
        // happens as the agent stops; there is nothing more to wait for.
        let _ = self.configuration.wait_for(Option::is_some).await;
    }

    /// Waits for the configuration to change.
    pub async fn changed(&mut self) -> bool {
        self.configuration.changed().await.is_ok()
    }
}

/// Opens a tunnel to the first of `candidates` that accepts this agent.
///
/// Each relay's name is looked up afresh. A relay that cannot be reached is
/// passed over for the next; a relay that assigns the wrong address stops
/// the attempt, because every relay reads the same table and the next would
/// say the same.
pub async fn open_tunnel(
    candidates: Candidates,
    tls: ClientTls,
    overridden: bool,
) -> Result<OpenedTunnel, OpenError> {
    if candidates.relays.is_empty() {
        return Err(OpenError::NoRelays);
    }
    if overridden {
        warn!("--relay overrides the relays the control plane assigned; for development only");
    }

    let mut attempts = Vec::new();
    let mut unknown_to_all = true;
    for relay in candidates.relays {
        info!(%relay, "connecting to relay");
        let tunnel = match establish(&relay, &tls).await {
            Ok(tunnel) => tunnel,
            Err(error) => {
                // Whether being unknown is worth a warning depends on how
                // long it has gone on, which only the caller can tell.
                if !matches!(error, TransportError::UnknownConnector) {
                    warn!(%relay, %error, "relay unreachable");
                    unknown_to_all = false;
                }
                attempts.push(format!("{relay}: {error}"));
                continue;
            }
        };

        let assigned = tunnel.assigned_address();
        if let Some(expected) = candidates.expected_address
            && assigned != expected
        {
            let _ = tunnel.close().await;
            return Err(OpenError::AddressMismatch {
                relay,
                mismatch: Mismatch {
                    in_configuration: expected,
                    assigned_by_relay: assigned,
                },
            });
        }
        return Ok(OpenedTunnel { tunnel, relay });
    }
    if unknown_to_all {
        return Err(OpenError::UnknownConnector);
    }
    Err(OpenError::Unreachable { attempts })
}

async fn establish(relay: &HttpsUrl, tls: &ClientTls) -> Result<ConnectIpTunnel, TransportError> {
    let unresolved = |reason: String| TransportError::Handshake {
        peer: relay.to_string(),
        reason,
    };
    let url = relay.clone();
    // The system resolver blocks, so it runs off the async threads.
    let endpoint = tokio::task::spawn_blocking(move || url.resolve())
        .await
        .map_err(|error| unresolved(error.to_string()))?
        .map_err(|error| unresolved(error.to_string()))?;
    let client = Box::pin(RelayClient::connect(endpoint, tls)).await?;
    ConnectIpTunnel::establish(client).await
}
