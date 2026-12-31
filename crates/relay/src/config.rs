//! Command-line and file configuration for the relay.

use std::net::SocketAddr;
use std::path::PathBuf;

use chord_common::{ConfigError, HttpsUrl, TrustDomain};
use chord_identity::TrustAnchors;
use chord_identity::client::{ClientIdentity, ClientTls, TlsTrust};
use chord_identity::verification::ConnectorTrust;
use clap::Args;

use crate::cluster::InstanceId;
use crate::control::ControlSettings;
use crate::print_traffic::TrafficPrinter;
use crate::signed_file::SignedFileSettings;

/// `chord relay run`'s flags, before files are read.
///
/// Each flag the relay's chart sets can be given as an environment variable
/// instead, as the other programs' are, so a cluster configures the relay the
/// way it configures everything else.
#[derive(Debug, Args)]
pub struct RelayConfig {
    /// UDP address to accept QUIC connections on.
    #[arg(long, env = "CHORD_RELAY_LISTEN", default_value = "0.0.0.0:443")]
    listen: SocketAddr,

    /// PEM certificate presented to agents, followed by the relay CA's, as
    /// `chord ca issue relay` writes it. It also names this relay to
    /// the control plane.
    #[arg(long, env = "CHORD_RELAY_CERT")]
    cert: PathBuf,

    /// PEM private key for `--cert`.
    #[arg(long, env = "CHORD_RELAY_KEY")]
    key: PathBuf,

    /// PEM certificate of the connector CA. A connector is admitted only if
    /// its client certificate was issued by this CA.
    #[arg(long, env = "CHORD_RELAY_CONNECTOR_CA")]
    connector_ca: PathBuf,

    /// Trust domain connector identities must be issued in. The default is
    /// development's, the one `chord ca init` makes, so a relay run beside
    /// it needs no flag; production says `chordnetworks.io`. A wrong one fails
    /// closed: every connector and document is refused.
    #[arg(long, env = "CHORD_TRUST_DOMAIN", default_value = TrustDomain::DEVELOPMENT)]
    trust_domain: TrustDomain,

    /// The control plane, which tells this relay about each connector it
    /// serves: `https://host:8445`. Until it has, the relay admits nobody.
    #[arg(
        long,
        env = "CHORD_RELAY_CONTROL_URL",
        required_unless_present = "configuration",
        conflicts_with = "configuration"
    )]
    control_url: Option<HttpsUrl>,

    /// A file `chord ca sign` wrote, to run from instead of a control plane.
    /// Every document in it must verify under `--ca`, or the relay does not
    /// start. A new file put in its place is taken without a restart.
    #[arg(long, env = "CHORD_RELAY_CONFIGURATION")]
    configuration: Option<PathBuf>,

    /// PEM certificate of Chord's root. The control plane's certificate, and
    /// the signer of every document it sends or the file holds, must chain to
    /// it.
    #[arg(long, env = "CHORD_RELAY_CA")]
    ca: PathBuf,

    /// etcd endpoint shared by every relay in the cluster, for example
    /// `http://10.0.0.5:2379`. Repeat for each etcd node, or separate them
    /// with commas in the environment. Supplying this turns on clustering,
    /// which needs the two peer flags as well.
    #[arg(
        long = "etcd",
        env = "CHORD_RELAY_ETCD",
        value_delimiter = ',',
        requires_all = ["peer_listen", "peer_advertise"]
    )]
    etcd_endpoints: Vec<String>,

    /// UDP address to receive packets forwarded by other relays on.
    #[arg(long, env = "CHORD_RELAY_PEER_LISTEN", requires = "etcd_endpoints")]
    peer_listen: Option<SocketAddr>,

    /// UDP address other relays should send forwarded packets to. Must be
    /// reachable from them, so it cannot be `0.0.0.0` and has no default.
    #[arg(long, env = "CHORD_RELAY_PEER_ADVERTISE", requires = "etcd_endpoints")]
    peer_advertise: Option<SocketAddr>,

    /// Root of the keys this cluster owns in etcd. Change it to run two
    /// separate clusters against one etcd.
    #[arg(long, env = "CHORD_RELAY_CLUSTER_PREFIX", default_value = "/chord/v1")]
    cluster_prefix: String,

    /// Seconds a relay's claims survive without a heartbeat. Lower means a
    /// crashed relay's addresses are reusable sooner, at the cost of more
    /// traffic to etcd.
    #[arg(long, env = "CHORD_RELAY_CLUSTER_LEASE_TTL", default_value_t = 10)]
    cluster_lease_ttl: i64,

    /// TCP address to serve Prometheus metrics on, at `/metrics`, for
    /// example `127.0.0.1:9100`. Off unless set. Bind it to a private or
    /// management address: the page tells anyone who reads it how many nodes
    /// this relay serves, how much traffic it carries, and when it fails.
    #[arg(long, env = "CHORD_RELAY_METRICS_LISTEN")]
    metrics_listen: Option<SocketAddr>,

    /// Print every packet this relay carries to its output, as bytes and as
    /// the text in them, to see for yourself what it can read. Everything not
    /// encrypted is printed as it is, passwords included. For a moment's
    /// look, never left on.
    #[arg(long, env = "CHORD_RELAY_PRINT_TRAFFIC")]
    print_traffic: bool,
}

impl RelayConfig {
    /// Reads and validates the referenced files.
    pub fn load(self) -> Result<LoadedRelayConfig, ConfigError> {
        let connector_ca = self.connector_ca.display().to_string();
        let connector_trust = ConnectorTrust::load(&self.connector_ca, self.trust_domain.clone())
            .map_err(|error| ConfigError::Invalid {
            path: connector_ca,
            reason: error.to_string(),
        })?;
        // clap's `requires_all` guarantees the peer flags are present
        // whenever an endpoint is, so the cluster is configured all or
        // nothing and a half-configured relay cannot start.
        let cluster = match (
            self.etcd_endpoints.is_empty(),
            self.peer_listen,
            self.peer_advertise,
        ) {
            (false, Some(peer_listen), Some(peer_advertise)) => Some(ClusterConfig {
                etcd_endpoints: self.etcd_endpoints,
                peer_listen,
                peer_advertise,
                key_prefix: self.cluster_prefix,
                lease_ttl_seconds: self.cluster_lease_ttl,
            }),
            _ => None,
        };

        let anchors = root_anchors(&self.ca)?;
        // clap allows exactly one of the two.
        let (control, signed_file) = match (self.control_url, self.configuration) {
            (Some(url), _) => (
                Some(ControlSettings {
                    url,
                    tls: ClientTls {
                        trust: TlsTrust::CaFile(self.ca.clone()),
                        identity: ClientIdentity::from_files(&self.cert, &self.key),
                    },
                    anchors,
                    trust_domain: self.trust_domain,
                }),
                None,
            ),
            (None, Some(path)) => (
                None,
                Some(SignedFileSettings {
                    path,
                    anchors,
                    trust_domain: self.trust_domain,
                }),
            ),
            (None, None) => {
                return Err(ConfigError::Invalid {
                    path: "--control-url".to_owned(),
                    reason: "is required unless --configuration is given".to_owned(),
                });
            }
        };

        Ok(LoadedRelayConfig {
            listen: self.listen,
            cert_path: readable_path(self.cert)?,
            key_path: readable_path(self.key)?,
            connector_trust,
            cluster,
            metrics_listen: self.metrics_listen,
            control,
            signed_file,
            print_traffic: self
                .print_traffic
                .then(|| TrafficPrinter::new(std::io::stdout())),
        })
    }
}

/// Validated configuration the server is built from.
#[derive(Debug)]
pub struct LoadedRelayConfig {
    pub listen: SocketAddr,
    pub cert_path: String,
    pub key_path: String,
    /// Which client certificates count as connectors.
    pub connector_trust: ConnectorTrust,
    /// `None` runs this relay on its own, exactly as it always has.
    pub cluster: Option<ClusterConfig>,
    /// Where to serve `/metrics`, or `None` to serve nothing.
    pub metrics_listen: Option<SocketAddr>,
    /// The control plane to be told by. `None` when the relay runs from a
    /// signed file, or where something else tells it, as tests do through
    /// [`RelayServer::held_documents`](crate::RelayServer::held_documents).
    pub control: Option<ControlSettings>,
    /// The file `chord ca sign` wrote, when the relay runs with no control
    /// plane.
    pub signed_file: Option<SignedFileSettings>,
    /// Where to print every packet carried, or `None` to print nothing.
    pub print_traffic: Option<TrafficPrinter>,
}

/// What a relay needs to join others in a cluster.
///
/// Present only when the operator asked for clustering. Everything in it
/// describes how to reach the other relays, directly or through etcd.
#[derive(Debug, Clone)]
pub struct ClusterConfig {
    /// Every etcd node, so the client can fail over between them.
    pub etcd_endpoints: Vec<String>,

    /// What the peer link binds locally, usually `0.0.0.0:7777`.
    pub peer_listen: SocketAddr,

    /// What other relays send to. This becomes this relay's identity in the
    /// cluster, so it must be an address they can actually reach.
    pub peer_advertise: SocketAddr,

    /// Root of this cluster's keys in etcd.
    pub key_prefix: String,

    /// How long claims outlive the last heartbeat. Also the worst case for
    /// how long a crashed relay's addresses stay unclaimable.
    pub lease_ttl_seconds: i64,
}

impl ClusterConfig {
    /// This relay's identity, which is the address its peers send to.
    pub fn instance(&self) -> InstanceId {
        InstanceId::new(self.peer_advertise)
    }
}

/// The roots in `path`, read now so a missing or unreadable file stops the
/// relay starting.
fn root_anchors(path: &PathBuf) -> Result<TrustAnchors, ConfigError> {
    let display = path.display().to_string();
    let pem = std::fs::read(path).map_err(|source| ConfigError::UnreadableFile {
        path: display.clone(),
        source,
    })?;
    TrustAnchors::from_pem(&pem).map_err(|error| ConfigError::Invalid {
        path: display,
        reason: error.to_string(),
    })
}

/// Checks the file exists now so a typo fails at startup rather than on the
/// first connection, and converts it to the string form tokio-quiche wants.
fn readable_path(path: PathBuf) -> Result<String, ConfigError> {
    let display = path.display().to_string();
    std::fs::metadata(&path).map_err(|source| ConfigError::UnreadableFile {
        path: display.clone(),
        source,
    })?;
    path.into_os_string()
        .into_string()
        .map_err(|_| ConfigError::Invalid {
            path: display,
            reason: "path is not valid UTF-8".to_owned(),
        })
}
