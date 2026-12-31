//! The relay's top-level component.
//!
//! `RelayServer` owns the listening socket, accepts QUIC connections, and
//! spawns one task per connection. From Milestone 2 it also wires accepted
//! CONNECT-IP sessions into the session registry and router.
//!
//! Every connection is authenticated before it is served. The TLS handshake
//! demands and verifies a connector certificate (see `identity.rs`); this
//! module then reads which connector the handshake proved, and only then
//! starts answering HTTP/3 requests on the connection, knowing who sent them.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chord_common::TransportError;
use futures::StreamExt;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::settings::{CertificateKind, Hooks, QuicSettings, TlsCertificatePaths};
use tokio_quiche::{ConnectionParams, InitialQuicConnection, ServerH3Driver};
use tracing::{debug, error, info, warn};

use crate::auth::ConnectorAuthenticator;
use crate::cluster::{self, Cluster};
use crate::config::LoadedRelayConfig;
use crate::connection::ConnectionHandler;
use crate::control;
use crate::documents::HeldDocuments;
use crate::expiry_warnings;
use crate::identity::{self, RequireConnectorCertificates};
use crate::overlay::Overlay;
use crate::print_traffic::{self, TrafficPrinter};
use crate::reached::ReachedLedger;
use crate::signed_file;
use chord_identity::verification::ConnectorTrust;

/// How long a stopping relay waits for its connections to close after
/// telling them it is stopping. Connectors close within a round trip; the
/// bound is for one that never answers, so a stop cannot hang.
const CLOSE_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct RelayServer {
    config: LoadedRelayConfig,
    socket: UdpSocket,
    overlay: Arc<Overlay>,
    /// The other relays, or `None` when this one runs on its own.
    cluster: Option<Arc<Cluster>>,
    /// Hands tokio-quiche the TLS context that demands connector
    /// certificates, built before anything listens.
    tls: Arc<RequireConnectorCertificates>,
    /// What the control plane has told this relay, which admission and every
    /// session act on.
    documents: Arc<HeldDocuments>,
    reached: Arc<ReachedLedger>,
    /// The signed file's modification time as read at start, so a change
    /// made before the relay serves is still taken.
    signed_file_seen: Option<SystemTime>,
}

impl RelayServer {
    /// Binds the listening socket. Binding is separate from serving so a
    /// caller (such as a test) can learn the chosen port before serving.
    pub async fn bind(config: LoadedRelayConfig) -> Result<Self, TransportError> {
        // Joining before anything else can connect: a relay that cannot see
        // the directory must not admit nodes, because it would hand out
        // addresses another relay may already have given away.
        let cluster = cluster::join(config.cluster.as_ref())
            .await
            .map_err(|error| TransportError::Configure {
                action: "join the relay cluster".to_owned(),
                reason: error.to_string(),
            })?;

        Self::bind_with(config, cluster).await
    }

    /// Binds a relay into a cluster that has already been joined.
    ///
    /// The same relay `bind` builds, minus the joining: it is how tests run
    /// two clustered relays against an in-memory directory instead of etcd.
    pub async fn bind_clustered(
        config: LoadedRelayConfig,
        cluster: Arc<Cluster>,
    ) -> Result<Self, TransportError> {
        Self::bind_with(config, Some(cluster)).await
    }

    async fn bind_with(
        config: LoadedRelayConfig,
        cluster: Option<Arc<Cluster>>,
    ) -> Result<Self, TransportError> {
        let socket =
            UdpSocket::bind(config.listen)
                .await
                .map_err(|source| TransportError::Bind {
                    address: config.listen.to_string(),
                    source,
                })?;

        // Built here, before the listener exists, so a bad certificate or key
        // stops the relay starting instead of leaving it unauthenticated.
        let tls_context = identity::server_context(
            &config.connector_trust,
            Path::new(&config.cert_path),
            Path::new(&config.key_path),
        )
        .map_err(|error| TransportError::Configure {
            action: "configure TLS".to_owned(),
            reason: error.to_string(),
        })?;
        let tls = RequireConnectorCertificates::new(tls_context);

        let documents = Arc::new(HeldDocuments::new());
        let mut signed_file_seen = None;
        if let Some(file) = &config.signed_file {
            signed_file_seen = signed_file::modified(&file.path);
            let held = signed_file::hold_all(file, &documents).map_err(|error| {
                TransportError::Configure {
                    action: "run from the signed file".to_owned(),
                    reason: error.to_string(),
                }
            })?;
            // A file with no connectors is how `chord server init` leaves
            // one, so the first start says plainly that it is not a fault.
            if held == 0 {
                info!(file = %file.path.display(), "serving no connectors yet: the signed file names none");
            } else {
                info!(file = %file.path.display(), connectors = held, "holding every document in the signed file");
            }
        }
        let authenticator = ConnectorAuthenticator::new(Arc::clone(&documents));
        let overlay = match cluster.clone() {
            Some(cluster) => Overlay::clustered(authenticator, cluster),
            None => Overlay::new(authenticator),
        };

        Ok(Self {
            config,
            socket,
            overlay,
            cluster,
            tls,
            documents,
            reached: Arc::new(ReachedLedger::new()),
            signed_file_seen,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.socket.local_addr().map_err(TransportError::Interface)
    }

    /// What the control plane has told this relay, as it is told it. A test
    /// running a relay without a control plane tells it here instead.
    pub fn held_documents(&self) -> Arc<HeldDocuments> {
        Arc::clone(&self.documents)
    }

    /// Serves connections until the process is asked to stop.
    pub async fn run(self) -> Result<(), TransportError> {
        self.run_until(chord_common::shutdown::requested()).await
    }

    /// Serves connections until `shutdown` resolves.
    pub async fn run_until(self, shutdown: impl Future<Output = ()>) -> Result<(), TransportError> {
        let listen = self.local_addr()?;
        let params = connection_params(&self.config, &self.tls);

        let mut listeners =
            tokio_quiche::listen([self.socket], params, DefaultMetrics).map_err(|source| {
                TransportError::Bind {
                    address: listen.to_string(),
                    source,
                }
            })?;
        let Some(mut accepted) = listeners.pop() else {
            return Err(TransportError::Http(
                "listener produced no accept stream".to_owned(),
            ));
        };

        // Says which relay this is in the cluster, or that there isn't one.
        let identity = match &self.cluster {
            Some(cluster) => cluster.instance().to_string(),
            None => "standalone".to_owned(),
        };
        let control = match (&self.config.control, &self.config.signed_file) {
            (Some(control), _) => control.url.to_string(),
            (None, Some(file)) => format!("none: signed file {}", file.path.display()),
            (None, None) => "none".to_owned(),
        };
        info!(
            %listen,
            trust_domain = %self.config.connector_trust.trust_domain(),
            cluster = %identity,
            %control,
            "relay started"
        );
        if self.config.print_traffic.is_some() {
            print_traffic::warn_that_it_is_on();
        }
        let control_session = self.config.control.clone().map(|settings| {
            tokio::spawn(control::keep_control_session(
                settings,
                Arc::clone(&self.documents),
                Arc::clone(&self.reached),
            ))
        });
        let signed_file_tasks =
            signed_file_tasks(&self.config, &self.documents, self.signed_file_seen);

        // Packets other relays forward to us arrive on their own socket, not
        // on any agent's connection, so they need a task of their own. It is
        // owned here rather than inside the cluster module so that nothing
        // below the overlay has to know the overlay exists.
        let cluster_tasks: Vec<_> = self
            .cluster
            .iter()
            .flat_map(|cluster| {
                [
                    tokio::spawn(deliver_peer_packets(
                        Arc::clone(cluster),
                        Arc::clone(&self.overlay),
                    )),
                    tokio::spawn(end_sessions_for_lost_addresses(
                        Arc::clone(cluster),
                        Arc::clone(&self.overlay),
                    )),
                ]
            })
            .collect();

        let (stopping, stopping_watch) = watch::channel(false);
        let mut connections = JoinSet::new();
        let mut shutdown = std::pin::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                next = accepted.next() => match next {
                    Some(Ok(connection)) => {
                        connections.spawn(serve_connection(
                            connection,
                            self.config.connector_trust.clone(),
                            Arc::clone(&self.overlay),
                            Arc::clone(&self.reached),
                            self.config.print_traffic.clone(),
                            stopping_watch.clone(),
                        ));
                    }
                    Some(Err(error)) => warn!(%error, "rejected incoming connection"),
                    None => {
                        error!("listener closed unexpectedly");
                        break;
                    }
                },
                // Finished connections are taken out as they end, so the set
                // holds only the ones still open when the relay stops.
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }

        close_connections(stopping, connections).await;
        for task in cluster_tasks
            .into_iter()
            .chain(control_session)
            .chain(signed_file_tasks)
        {
            task.abort();
        }
        if let Some(cluster) = &self.cluster {
            cluster.shutdown().await;
        }

        info!("relay stopped");
        Ok(())
    }
}

/// Tells every open connection the relay is stopping, and waits a little for
/// them to close.
///
/// Without this the connections would die with the process and each
/// connector would notice only when its idle timeout ran out. Told, it
/// reconnects at once, to whichever relay is still running. The cluster
/// claims are kept until this returns, so packets keep flowing meanwhile.
async fn close_connections(stopping: watch::Sender<bool>, mut connections: JoinSet<()>) {
    stopping.send_replace(true);
    let all_closed = async { while connections.join_next().await.is_some() {} };
    if tokio::time::timeout(CLOSE_GRACE, all_closed).await.is_err() {
        warn!(
            open = connections.len(),
            "some connections had not closed when the relay stopped"
        );
    }
}

/// Completes one connection's handshake, learns which connector it is, and
/// serves its requests.
///
/// The handshake runs to completion before anything is served, which is the
/// point of driving it here rather than letting tokio-quiche start the
/// connection in one step: the identity is read once, from the certificate
/// the handshake verified, and handed to the handler that will act on it.
async fn serve_connection(
    connection: InitialQuicConnection<UdpSocket, DefaultMetrics>,
    trust: ConnectorTrust,
    overlay: Arc<Overlay>,
    reached: Arc<ReachedLedger>,
    printer: Option<TrafficPrinter>,
    stopping: watch::Receiver<bool>,
) {
    let peer = connection.peer_addr();
    let h3_settings = Http3Settings {
        enable_extended_connect: true,
        ..Http3Settings::default()
    };
    let (driver, controller) = ServerH3Driver::new(h3_settings);

    let mut running = match connection.handshake(driver).await {
        Ok((_, running)) => running,
        // Refused certificates are logged and counted where they were
        // refused. What arrives here without a reason is every other failed
        // handshake — including a client that sent no certificate at all.
        Err(error) => {
            debug!(%peer, %error, "handshake failed");
            return;
        }
    };

    let connector = match trust.verified_connector(running.ssl()) {
        Ok(connector) => connector,
        Err(refusal) => {
            // Unreachable while the TLS context is ours; see
            // `RequireConnectorCertificates`. Dropping the connection
            // without serving it is the safe answer if it ever is reached.
            error!(%peer, %refusal, "handshake completed without a verified connector; dropping it");
            return;
        }
    };
    InitialQuicConnection::<UdpSocket, DefaultMetrics>::resume(running);

    info!(%peer, %connector, "connector connected");
    ConnectionHandler::new(peer, connector, controller, overlay, reached, printer)
        .serve(stopping)
        .await;
}

/// Hands every packet arriving from another relay to the overlay, which
/// delivers it to whichever of this relay's nodes owns the address in the
/// packet's network.
///
/// Runs until the socket itself fails; malformed datagrams are dropped by the
/// link without reaching here.
async fn deliver_peer_packets(cluster: Arc<Cluster>, overlay: Arc<Overlay>) {
    loop {
        match cluster.next_peer_packet().await {
            Ok(forwarded) => overlay.deliver_from_peer(forwarded).await,
            Err(error) => {
                error!(%error, "peer link failed; this relay can no longer receive forwarded packets");
                return;
            }
        }
    }
}

/// Ends the session for any address this relay has stopped owning.
///
/// The cluster reports the fact; the overlay owns session lifecycle and acts
/// on it. Normally this task waits forever and does nothing, which is what a
/// healthy cluster looks like.
async fn end_sessions_for_lost_addresses(cluster: Arc<Cluster>, overlay: Arc<Overlay>) {
    while let Some(address) = cluster.next_lost_address().await {
        overlay.evict_address(address).await;
    }
}

/// What runs beside the connections when the relay is told by a signed file:
/// following it, and warning before anything expires. `seen` is the file's
/// modification time when it was read at start.
fn signed_file_tasks(
    config: &LoadedRelayConfig,
    documents: &Arc<HeldDocuments>,
    seen: Option<SystemTime>,
) -> Vec<JoinHandle<()>> {
    let Some(settings) = &config.signed_file else {
        return Vec::new();
    };
    vec![
        tokio::spawn(signed_file::follow(
            settings.clone(),
            Arc::clone(documents),
            seen,
        )),
        tokio::spawn(expiry_warnings::warn_daily(
            config.cert_path.clone().into(),
            settings.clone(),
        )),
    ]
}

fn connection_params<'a>(
    config: &'a LoadedRelayConfig,
    tls_context: &Arc<RequireConnectorCertificates>,
) -> ConnectionParams<'a> {
    let mut settings = QuicSettings::default();
    settings.enable_dgram = true;

    let tls = TlsCertificatePaths {
        cert: config.cert_path.as_str(),
        private_key: config.key_path.as_str(),
        kind: CertificateKind::X509,
    };

    // `verify_peer` stays off. Turning it on makes quiche reset the context's
    // verification to its own default after the hook has built it, which
    // would silently drop both the demand for a client certificate and the
    // callback that checks it.
    let hooks = Hooks {
        connection_hook: Some(Arc::clone(tls_context) as _),
    };
    ConnectionParams::new_server(settings, tls, hooks)
}
