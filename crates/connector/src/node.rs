//! The agent's top-level component: one node on the overlay network.
//!
//! An `OverlayNode` shuffles packets between two neighbours, with two
//! background tasks alongside it:
//!
//! ```text
//! TunInterface  <-- packets -->  OverlayNode  <-- packets -->  ConnectIpTunnel  ──  a relay
//!                                 ▲       │
//!                   configuration │       │ tunnel status
//!                                 │       ▼
//!                               control session  ──  control gateway
//!                               certificate renewal  ──  control gateway
//! ```
//!
//! Everything protocol- or OS-specific lives inside those neighbours.
//!
//! **Two modes.** In TUN mode the interface is `chord0`, a device the kernel
//! routes through. In proxy mode it is a user-space stack in this process
//! ([`UserSpaceInterface`]), which needs no privileges: there are then no
//! kernel routes and nothing behind the machine is passed on to, so what is
//! said below about routes and fronting is TUN mode's alone. Instead it
//! listens on the ports its configuration names ([`Listeners`]), each
//! carried through the same stack; TUN mode ignores them.
//!
//! **Which relay.** The control plane says, in a signed document the control
//! session verifies and applies: a priority list of relays and the address
//! this connector should have. The node waits for one — received now, or
//! saved from an earlier run — before it dials anything, unless `--relay`
//! overrides it for development.
//!
//! **Lifecycle.** The interface is persistent and outlives the process,
//! with its routes. A node with a saved configuration takes the interface
//! back, with the address it names, before it dials a relay, so a restart
//! never leaves the machine without it. A node with none yet connects to a
//! relay first and creates the interface once the tunnel has worked, so
//! the kernel never has a route into the overlay before a tunnel has worked
//! at least once. The routes are whatever the relay says while the tunnel is
//! established, less what is already there, and a later advertisement
//! replaces them without restarting anything. If the relay connection
//! drops, the node keeps the interface, drops whatever the kernel sends
//! meanwhile, and re-establishes the tunnel with backoff, working down the
//! relay list. Keeping the routes during an outage means overlay traffic is
//! discarded locally rather than leaking to the default route. Stopping
//! closes the tunnel and leaves the rest for the next run; `uninstall`
//! removes it for good. So does the node itself, when the control session
//! says this connector was deleted in Chord (decision 022): it removes what
//! it set up and its identity, says so, and waits to be stopped.
//!
//! **Its own copy of the policy.** Every packet the kernel sends is checked
//! against this machine's copy of its policy before it goes into the tunnel
//! ([`LocalPolicy`]). A refused one goes nowhere, and the kernel is handed
//! the same notice the relay would have sent. Every packet the tunnel
//! delivers is noted first, so the machine's answers are recognised. A newer
//! configuration's policy is followed at once.
//!
//! **Encryption.** What that check lets go to another connector is encrypted
//! before it goes into the tunnel, and what the tunnel delivers is opened
//! before anything else looks at it ([`Encryption`]), so a relay carries what
//! it cannot read. The keys belong to the two connectors and outlive a tunnel;
//! a new tunnel only has new ones agreed.
//!
//! **What is behind it.** When a binding lets another machine reach a range
//! on this machine's local network, the node sets the machine up to pass that
//! traffic on ([`Fronting`]), and only then offers the range to its relay,
//! which routes nothing there until it has been offered. It offers again on
//! every new tunnel. The setup stays when the node stops, like the routes. The other way round,
//! a route its relay offers into a range behind another connector is
//! installed unless it overlaps a network this machine is on.
//!
//! **Moving relays, make-before-break.** When a new configuration no longer
//! names the relay in use, the node opens a tunnel to a relay it does name
//! while the old tunnel goes on carrying traffic, switches to the new one
//! once it is up with the right address, and only then closes the old one.
//! If the new relay cannot be reached the old tunnel stays, the tunnel status
//! says the node is not on an assigned relay, and the move is tried again.

use std::path::Path;
use std::time::{Duration, Instant};

use chord_common::{
    Backoff, ConnectorId, IpPacket, IpTunnel, NetworkInterface, OverlayAddress, OverlayNetwork,
    Port, Route, TransportError, icmp,
};
use chord_proto::v1::AckResult;
use ipnet::Ipv4Net;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::config::{ConfigurationSource, ConnectorMode, ResolvedAgentConfig, UninstallConfig};
use crate::control::{ControlSettings, keep_control_session};
use crate::desired_state::ConfigurationKeeper;
use crate::desired_state::ConfigurationWatch;
use crate::encryption::Encryption;
use crate::enroll::{EnrollError, EnrollmentRequest, enroll};
use crate::expiry;
use crate::fronting::Fronting;
use crate::identity::{IdentityStore, OwnCertificate};
use crate::identity_secret::SecretError;
use crate::local_policy::{LocalPolicy, Outgoing};
use crate::masque::{ConnectIpTunnel, TunnelEvent};
use crate::observed::TunnelStatus;
use crate::ports::Listeners;
use crate::relays::{OpenError, OpenedTunnel, RelayChoice, open_tunnel};
use crate::renewal::{RenewalSettings, keep_renewed};
use crate::routes::RouteSet;
use crate::signed_file;
use crate::state::{StateError, StateStore};
use crate::tun::{TunConfig, TunInterface};
use crate::uninstall::remove_everything;
use crate::user_space::{SharedStack, UserSpaceInterface};

const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the relay has to say which addresses it will carry. A relay that
/// says nothing is not an error — the advertisement is optional in RFC 9484 —
/// so the node warns and falls back to the network its configuration names.
const ROUTE_TIMEOUT: Duration = Duration::from_secs(2);

/// How long a relay may go on not knowing this connector before that is worth
/// a warning. One just added is known within moments: a relay looks at its
/// signed file every two seconds.
const RELAY_LEARNS_WITHIN: Duration = Duration::from_secs(5);

/// How often encryption is asked whether it has something to say again.
const ENCRYPTION_INTERVAL: Duration = Duration::from_millis(250);

const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(30);

/// How often to try again to reach an assigned relay while stuck on another.
const MOVE_RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// How long closing a tunnel may take. The tunnel being closed is no longer
/// in use, and its relay may already have ended it, so this never waits long.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Why a node could not start, or could not keep running.
///
/// Transport failures are the recoverable ones: the node reconnects and
/// carries on. The other variants are decisions this node has taken about
/// what the relay told it, and none of them are retryable.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error(
        "{dir} holds the identity of connector {held}, but this agent was started \
         to join as connector {requested}; to join as {requested}, remove {dir} \
         (for a container, its volume) and start again"
    )]
    IdentityBelongsToADifferentConnector {
        dir: String,
        held: ConnectorId,
        requested: ConnectorId,
    },

    #[error(transparent)]
    Transport(#[from] TransportError),

    #[error(
        "relay assigned {assigned} but this node is configured with {previous}; \
         an interface in use cannot be re-addressed"
    )]
    AddressChanged {
        previous: OverlayAddress,
        assigned: OverlayAddress,
    },

    /// There is no identity to present and no token to get one with.
    #[error(
        "no connector identity in {dir}; enroll once with --connector, \
         --enrollment-token and --enroll-url"
    )]
    NotEnrolled { dir: String },

    #[error(transparent)]
    Enrollment(#[from] EnrollError),

    /// On Kubernetes, the secret the identity is kept in could not be read,
    /// so the connector cannot tell whether it has one already.
    #[error("cannot read this connector's identity from its Kubernetes secret: {0}")]
    IdentitySecret(#[from] SecretError),

    /// The identity on disk cannot be read: a damaged certificate or trust
    /// bundle.
    #[error("cannot use this connector's identity: {0}")]
    Identity(String),

    /// Which connectors this one has encrypted with is saved, and cannot be
    /// read. Going on could send one of them something readable.
    #[error(
        "cannot tell which connectors this one has encrypted with, so it does not start: {0}. \
         Put the file back, or delete it to begin again, after which traffic with a connector \
         that does not answer can go readable"
    )]
    EncryptedWith(StateError),

    /// Running from a signed file, there is no document for this connector
    /// in it, or its document was refused.
    #[error("cannot run from the signed file: {0}")]
    SignedFile(String),
}

#[derive(Debug)]
pub struct OverlayNode {
    config: ResolvedAgentConfig,
    /// The address the relay assigned when the first tunnel was established.
    /// The interface is configured with it and it never changes: a relay that
    /// assigns a different one on reconnect stops the node.
    address: OverlayAddress,
    /// The tunnel carrying traffic, and the relay it is to.
    connection: OpenedTunnel,
    relays: RelayChoice,
    interface: Interface,
    /// The kernel routes into the overlay, kept in step with the relay's
    /// advertisements for as long as the node runs. None in proxy mode.
    routes: Option<RouteSet>,
    /// What this machine may send, by its own copy of its policy.
    local_policy: LocalPolicy,
    /// What makes packets between this machine and other connectors readable
    /// to nobody else.
    encryption: Encryption,
    encryption_due: tokio::time::Interval,
    /// Changes when the certificate this connector proves itself with does.
    renewed: watch::Receiver<()>,
    /// Told each time what is saved about the connectors this one has
    /// encrypted with changes.
    encrypted_with_changed: watch::Sender<()>,
    /// Whether the last try to save that failed.
    encrypted_with_unsaved: bool,
    /// The configuration in force, for what it says about other connectors and
    /// about what is behind this machine.
    configuration: ConfigurationWatch,
    /// What this machine is set up to pass on to. None in proxy mode, which
    /// cannot pass anything on.
    fronting: Option<Fronting>,
    /// What this machine does with the ports its configuration names.
    ports: PortsHere,
    /// The ranges behind this machine last offered to the relay.
    offered: Vec<Route>,
    /// What the control session reports about the tunnel.
    status: watch::Sender<TunnelStatus>,
    /// A tunnel being opened to an assigned relay while `connection` goes on
    /// carrying traffic. On its own task, so forwarding never waits for it.
    moving: Option<JoinHandle<Result<OpenedTunnel, OpenError>>>,
    move_retry: tokio::time::Interval,
    /// Becomes true when the control session says this connector was deleted.
    removed: watch::Receiver<bool>,
    _background: BackgroundTasks,
}

/// Where packets for this machine are delivered and its own packets come
/// from: the kernel, through `chord0`, or a stack in this process.
#[derive(Debug)]
enum Interface {
    Tun(TunInterface),
    /// Shared with the connections the ports open through it.
    UserSpace(SharedStack),
}

impl Interface {
    /// What the log calls it.
    fn name(&self) -> &str {
        match self {
            Self::Tun(interface) => interface.name(),
            Self::UserSpace(_) => "proxy mode",
        }
    }
}

impl NetworkInterface for Interface {
    async fn read_packet(&mut self) -> Result<IpPacket, TransportError> {
        match self {
            Self::Tun(interface) => interface.read_packet().await,
            Self::UserSpace(interface) => interface.read_packet().await,
        }
    }

    async fn write_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        match self {
            Self::Tun(interface) => interface.write_packet(packet).await,
            Self::UserSpace(interface) => interface.write_packet(packet).await,
        }
    }
}

/// What `attach_interface` brings up: the interface; in TUN mode the kernel
/// routes and the fronting beside it, and in proxy mode the ports.
type Attached = (Interface, Option<RouteSet>, Option<Fronting>, PortsHere);

/// What this machine does with the ports its configuration names.
#[derive(Debug)]
enum PortsHere {
    /// Proxy mode listens on each, through its stack.
    Listening(Listeners),
    /// TUN mode has no use for them; whether that has been said.
    Ignored { said: bool },
}

/// The control session and certificate renewal, or with a signed file the
/// daily warnings, stopped when the node is dropped, including when it fails
/// to start.
#[derive(Debug)]
struct BackgroundTasks(Vec<JoinHandle<()>>);

impl Drop for BackgroundTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Why the forwarding loop stopped.
enum Stop {
    /// Ctrl-C, or told to terminate: shut down for good.
    Requested,
    /// This connector was deleted in Chord: remove what it set up.
    Removed,
    /// The tunnel failed: try to reconnect.
    TunnelLost(TransportError),
    /// The relay said something this node cannot act on: stop for good.
    Fatal(NodeError),
}

impl OverlayNode {
    /// Starts the control session, waits for a configuration, opens a tunnel
    /// to a relay it names, verifies it, and brings up the local interface
    /// and routes with the address the relay assigned.
    pub async fn connect(config: ResolvedAgentConfig) -> Result<Self, NodeError> {
        let identity = IdentityStore::new(&config.identity_dir);
        restore_identity(&config, &identity).await?;
        ensure_identity(&config.identity_dir, config.enrollment.as_ref()).await?;
        let certificate = identity.certificate().map_err(NodeError::Identity)?;
        let mut keeper = ConfigurationKeeper::load(
            StateStore::beside_identity(&config.identity_dir),
            certificate.connector,
            certificate.trust_domain.clone(),
            identity.trust_bundle().map_err(NodeError::Identity)?,
        );
        let mut relays = RelayChoice::new(config.relay_override.clone(), keeper.watch());
        let policy_configuration = keeper.watch();
        let configuration = keeper.watch();
        let (status, status_watch) = watch::channel(TunnelStatus::default());
        let (told_removed, removed) = watch::channel(false);
        let (renewed, identity_changed) = watch::channel(());
        let (encrypted_with_changed, encrypted_with) = watch::channel(());
        let mut background = match &config.source {
            ConfigurationSource::ControlPlane(url) => {
                let settings = ControlSettings {
                    url: url.clone(),
                    tls: config.tls.clone(),
                    identity,
                };
                control_plane_tasks(settings, keeper, renewed, status_watch, told_removed)
            }
            ConfigurationSource::SignedFile(path) => {
                apply_signed_file(&mut keeper, path, certificate.connector)?;
                signed_file_tasks(path, identity, keeper, told_removed)
            }
        };
        keep_identity_copied(
            &config,
            identity_changed.clone(),
            encrypted_with,
            &mut background,
        );

        let saved_address = configuration
            .borrow()
            .as_ref()
            .map(chord_proto::ConnectorConfiguration::overlay_address);
        let attached = match saved_address {
            Some(address) => Some(attach_interface(&config, address).await?),
            None => None,
        };

        let mut connection = open_first_tunnel(&mut relays, &config, &status).await;
        let address = connection.tunnel.assigned_address();
        let network = relays.network();

        let advertised = learn_routes(&mut connection.tunnel, address, network).await?;

        if let Some(network) = network {
            verify_tunnel(network.gateway(), address, &mut connection.tunnel).await?;
        } else {
            info!("no configuration yet, so no gateway to ping; tunnel not verified");
        }

        let (interface, mut routes, fronting, ports) = match (attached, saved_address) {
            (Some(attached), Some(previous)) if previous != address => {
                drop(attached);
                return Err(NodeError::AddressChanged {
                    previous,
                    assigned: address,
                });
            }
            (Some(attached), _) => attached,
            (None, _) => attach_interface(&config, address).await?,
        };
        if let Some(routes) = &mut routes {
            routes
                .apply_advertised(&kernel_prefixes(&advertised), network)
                .await?;
        }
        let encryption = start_encryption(&config.identity_dir, certificate, address)?;
        let mut node = Self {
            config,
            address,
            connection,
            relays,
            interface,
            routes,
            local_policy: LocalPolicy::new(address, policy_configuration),
            encryption,
            encryption_due: ticking_every(ENCRYPTION_INTERVAL),
            renewed: identity_changed,
            encrypted_with_changed,
            encrypted_with_unsaved: false,
            configuration,
            fronting,
            ports,
            offered: Vec::new(),
            status,
            moving: None,
            move_retry: ticking_every(MOVE_RETRY_INTERVAL),
            removed,
            _background: background,
        };
        node.report_connected();
        node.follow_configuration().await?;
        Ok(node)
    }

    /// Forwards packets between the interface and the tunnel until Ctrl-C,
    /// reconnecting whenever the relay connection drops.
    pub async fn run(mut self) -> Result<(), NodeError> {
        info!(
            interface = self.interface.name(),
            "forwarding packets; press Ctrl-C to disconnect"
        );
        let mut backoff = Backoff::new(RECONNECT_INITIAL_DELAY, RECONNECT_MAX_DELAY);

        let mut outcome = Ok(());
        let mut removed = false;
        loop {
            match self.forward_until_stopped().await {
                Stop::Requested => break,
                Stop::Removed => {
                    removed = true;
                    break;
                }
                Stop::TunnelLost(error) => {
                    warn!(%error, relay = %self.connection.relay, "relay connection lost; reconnecting");
                    self.report_disconnected(&error);
                }
                Stop::Fatal(error) => {
                    outcome = Err(error);
                    break;
                }
            }

            match self.reconnect(&mut backoff).await {
                Ok(connection) => {
                    self.connection = connection;
                    self.encryption.start_again(Instant::now());
                    if let Err(error) = self.accept_assigned_address() {
                        outcome = Err(error);
                        break;
                    }
                    backoff.reset();
                    self.report_connected();
                    info!(relay = %self.connection.relay, "tunnel re-established; forwarding packets");
                    // A relay knows what this machine can deliver to only
                    // from its own tunnel. A failure here is the new tunnel
                    // failing, which the loop above notices next.
                    if let Err(error) = self.offer_again().await {
                        warn!(%error, "could not offer the ranges behind this machine to the relay");
                    }
                }
                Err(Stop::Removed) => {
                    removed = true;
                    break;
                }
                Err(_) => break,
            }
        }

        if removed {
            let config = self.config.clone();
            self.stop().await;
            remove_from_machine(&config).await;
            chord_common::shutdown::requested().await;
            return Ok(());
        }
        self.stop().await;
        outcome
    }

    /// Checks that a freshly established tunnel still gives this node the
    /// address its interface already has.
    fn accept_assigned_address(&self) -> Result<(), NodeError> {
        let assigned = self.connection.tunnel.assigned_address();
        if assigned == self.address {
            return Ok(());
        }
        Err(self.address_changed(assigned))
    }

    async fn forward_until_stopped(&mut self) -> Stop {
        let mut removed = self.removed.clone();
        tokio::select! {
            stop = asked_to_stop(&mut removed) => stop,
            stop = self.forward_packets() => stop,
        }
    }

    /// Moves packets between the interface and the tunnel, reacts to anything
    /// else the relay says, and follows the configuration to another relay,
    /// until the node must stop.
    async fn forward_packets(&mut self) -> Stop {
        loop {
            tokio::select! {
                from_kernel = self.interface.read_packet() => {
                    let packet = match from_kernel {
                        Ok(packet) => packet,
                        // An interface failure is currently handled like a
                        // lost tunnel: the node reconnects, and fails again
                        // if the interface is really gone. See the backlog.
                        Err(error) => return Stop::TunnelLost(error),
                    };
                    match self.local_policy.check_outgoing(&packet, Instant::now()) {
                        Outgoing::Send => {
                            debug!(?packet, "kernel -> tunnel");
                            if let Err(error) = self.send_encrypted(packet).await {
                                return Stop::TunnelLost(error);
                            }
                        }
                        Outgoing::Refused { notice: Some(notice) } => self.deliver_to_kernel(&notice).await,
                        Outgoing::Refused { notice: None } => {}
                    }
                }
                from_relay = self.connection.tunnel.next_event() => match from_relay {
                    Ok(event) => {
                        if let Some(stop) = self.handle_tunnel_event(event).await {
                            return stop;
                        }
                    }
                    Err(error) => match self.moving.take() {
                        // The relay being left ends the old tunnel as soon as
                        // the new relay takes this node's address over, which
                        // can be before the new tunnel has finished opening
                        // here. That is the move working, not the tunnel being
                        // lost: wait for the new one rather than reconnect.
                        Some(moving) => {
                            if !self.finish_move(move_outcome(moving.await)).await {
                                return Stop::TunnelLost(error);
                            }
                        }
                        None => return Stop::TunnelLost(error),
                    },
                },
                true = self.relays.changed() => {
                    self.local_policy.follow_configuration();
                    if let Err(error) = self.follow_configuration().await {
                        return Stop::TunnelLost(error);
                    }
                    self.report_connected();
                    self.start_move_if_needed();
                }
                _ = self.encryption_due.tick() => {
                    self.encryption.tick(Instant::now());
                    if self.encrypted_with_unsaved {
                        self.save_who_encrypts();
                    }
                    if let Err(error) = self.send_what_encryption_has().await {
                        return Stop::TunnelLost(error);
                    }
                }
                // Nothing more comes once renewal has stopped, as when this
                // connector runs from a signed file.
                Ok(()) = self.renewed.changed() => self.prove_with_the_renewed_certificate(),
                _ = self.move_retry.tick(), if self.wants_move() => self.start_move_if_needed(),
                opened = join_move(&mut self.moving), if self.moving.is_some() => {
                    self.finish_move(opened).await;
                }
            }
        }
    }

    /// Sends a packet of this machine's as whoever it is for may have it, or
    /// what must be sent before it can go.
    async fn send_encrypted(&mut self, packet: IpPacket) -> Result<(), TransportError> {
        if let Some(packet) = self.encryption.seal(packet, Instant::now()) {
            return self.connection.tunnel.send_packet(&packet).await;
        }
        self.send_what_encryption_has().await
    }

    async fn send_what_encryption_has(&mut self) -> Result<(), TransportError> {
        while let Some(packet) = self.encryption.next_to_send() {
            self.connection.tunnel.send_packet(&packet).await?;
        }
        Ok(())
    }

    /// Hands the machine what a packet from the tunnel holds for it, and
    /// sends any answer encryption has.
    async fn receive_encrypted(&mut self, packet: IpPacket) -> Result<(), TransportError> {
        let now = Instant::now();
        if let Some(packet) = self.encryption.open(packet, now) {
            self.local_policy.note_incoming(&packet, now);
            self.deliver_to_kernel(&packet).await;
        }
        self.remember_who_encrypts();
        self.send_what_encryption_has().await
    }

    /// Keeps on disk which connectors this one has encrypted with, if there is
    /// another, so that none is ever talked to readable after a restart.
    fn remember_who_encrypts(&mut self) {
        if self.encryption.encrypted_with_if_changed().is_some() {
            self.save_who_encrypts();
        }
    }

    /// One failure is said once, and tried again each time encryption is due.
    fn save_who_encrypts(&mut self) {
        let state = StateStore::beside_identity(&self.config.identity_dir);
        match state.save_encrypted(self.encryption.encrypted_with()) {
            Ok(()) => {
                self.encrypted_with_unsaved = false;
                self.encrypted_with_changed.send_replace(());
            }
            Err(error) => {
                if !self.encrypted_with_unsaved {
                    warn!(%error, "could not save which connectors this one encrypts with; it knows until it restarts, and keeps trying");
                }
                self.encrypted_with_unsaved = true;
            }
        }
    }

    fn prove_with_the_renewed_certificate(&mut self) {
        match IdentityStore::new(&self.config.identity_dir).proof() {
            Ok(proof) => self.encryption.prove_with(proof, Instant::now()),
            Err(error) => {
                warn!(%error, "cannot show other connectors the renewed certificate; still showing the one before it");
            }
        }
    }

    /// Whether the relay in use is not one the configuration names, and no
    /// move is already under way.
    fn wants_move(&self) -> bool {
        self.moving.is_none()
            && !self.relays.is_overridden()
            && !self.relays.is_assigned(&self.connection.relay)
            && !self.relays.candidates().relays.is_empty()
    }

    /// Starts opening a tunnel to an assigned relay, alongside the current one.
    fn start_move_if_needed(&mut self) {
        if !self.wants_move() {
            return;
        }
        let candidates = self.relays.candidates();
        info!(
            from = %self.connection.relay,
            to = ?candidates.relays.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "the configuration names other relays; opening a tunnel there before closing this one"
        );
        self.moving = Some(tokio::spawn(open_tunnel(
            candidates,
            self.config.tls.clone(),
            false,
        )));
    }

    /// Switches to a newly opened tunnel and closes the old one, or keeps the
    /// old one if the new one did not open. Returns whether the node moved.
    async fn finish_move(&mut self, opened: Result<OpenedTunnel, OpenError>) -> bool {
        let opened = match opened {
            Ok(opened) => opened,
            Err(error) => {
                warn!(%error, relay = %self.connection.relay, "could not reach an assigned relay; staying on this one and trying again later");
                self.report_open_failure(&error);
                return false;
            }
        };
        let assigned = opened.tunnel.assigned_address();
        if assigned != self.address {
            error!(relay = %opened.relay, %assigned, current = %self.address, "the new relay assigned a different address; an interface in use cannot be re-addressed, so not moving");
            close_quietly(opened.tunnel).await;
            return false;
        }

        let previous = std::mem::replace(&mut self.connection, opened);
        info!(from = %previous.relay, to = %self.connection.relay, "moved relays");
        self.encryption.start_again(Instant::now());
        close_quietly(previous.tunnel).await;
        self.report_connected();
        if let Err(error) = self.offer_again().await {
            warn!(%error, "could not offer the ranges behind this machine to the new relay");
        }
        true
    }

    /// Puts in place what the configuration in force says about this
    /// machine: whom it encrypts with, its ports, and the ranges behind it. An
    /// error is the tunnel failing.
    async fn follow_configuration(&mut self) -> Result<(), TransportError> {
        if let Some(configuration) = self.configuration.borrow().as_ref() {
            self.encryption.follow(configuration, Instant::now());
        }
        self.remember_who_encrypts();
        self.follow_ports().await;
        self.front_what_is_behind().await
    }

    /// Listens on the ports the configuration names, in proxy mode.
    async fn follow_ports(&mut self) {
        let ports: Vec<Port> = self
            .configuration
            .borrow()
            .as_ref()
            .map(|configuration| configuration.ports().to_vec())
            .unwrap_or_default();
        match &mut self.ports {
            PortsHere::Listening(listeners) => listeners.follow(&ports).await,
            PortsHere::Ignored { said } if !*said && !ports.is_empty() => {
                warn!(?ports, "ports are ignored in TUN mode");
                *said = true;
            }
            PortsHere::Ignored { .. } => {}
        }
    }

    /// Sets this machine up to pass traffic on to the ranges its
    /// configuration says are behind it, and offers the relay those it can
    /// deliver to: only once it can, so the relay never routes traffic here
    /// that would go nowhere. An error is the tunnel failing.
    async fn front_what_is_behind(&mut self) -> Result<(), TransportError> {
        let wanted = self.configuration.borrow().as_ref().map(|configuration| {
            (
                configuration.overlay_network(),
                configuration.policy().callers_elsewhere(),
                configuration.policy().ranges_fronted(),
            )
        });
        let Some((network, callers_elsewhere, ranges)) = wanted else {
            return Ok(());
        };
        let Some(fronting) = &mut self.fronting else {
            // Called once for each configuration change, so the line is not
            // repeated while nothing changes.
            if let Some(refusal) = behind_in_proxy_mode(&ranges) {
                warn!(?ranges, "{refusal}");
            }
            return Ok(());
        };
        let deliverable = match fronting.apply(network, &callers_elsewhere, &ranges).await {
            Ok(deliverable) => deliverable,
            Err(error) => {
                warn!(%error, ?ranges, "cannot pass traffic on to the ranges behind this machine; not offering them to the relay");
                fronting.tear_down().await;
                Vec::new()
            }
        };
        let offer: Vec<Route> = deliverable.into_iter().map(Route::covering_range).collect();
        if offer != self.offered {
            self.offered = offer;
            info!(ranges = ?self.offered, "offering the relay the ranges behind this machine");
            self.connection.tunnel.offer_routes(&self.offered).await?;
        }
        Ok(())
    }

    /// Offers a new tunnel's relay what this machine already passes on to.
    async fn offer_again(&mut self) -> Result<(), TransportError> {
        if self.offered.is_empty() {
            return Ok(());
        }
        self.connection.tunnel.offer_routes(&self.offered).await
    }

    /// Acts on one thing the relay sent. Returns `Some` when the node must
    /// stop, `None` to keep forwarding.
    async fn handle_tunnel_event(&mut self, event: TunnelEvent) -> Option<Stop> {
        match event {
            TunnelEvent::Packet(packet) => {
                debug!(?packet, "tunnel -> kernel");
                self.receive_encrypted(packet)
                    .await
                    .err()
                    .map(Stop::TunnelLost)
            }
            TunnelEvent::AddressAssigned(assigned) if assigned == self.address => {
                debug!(%assigned, "relay repeated this node's address assignment");
                None
            }
            TunnelEvent::AddressAssigned(assigned) => {
                Some(Stop::Fatal(self.address_changed(assigned)))
            }
            TunnelEvent::RoutesAdvertised(routes) => {
                info!("the relay carries packets for {}", in_words(&routes));
                let network = self.relays.network();
                if let Some(installed) = &mut self.routes {
                    // A routing table this node could not update is not a
                    // reason to tear the tunnel down: the routes already
                    // installed keep working, and the next advertisement
                    // gets another go.
                    let applied = installed
                        .apply_advertised(&kernel_prefixes(&routes), network)
                        .await;
                    if let Err(error) = applied {
                        warn!(%error, "could not apply advertised routes");
                    }
                }
                None
            }
        }
    }

    /// Hands a packet to the kernel, through the interface. One the kernel
    /// will not take is lost, as a packet on any network can be.
    async fn deliver_to_kernel(&mut self, packet: &IpPacket) {
        if let Err(error) = self.interface.write_packet(packet).await {
            warn!(%error, "could not deliver packet to interface");
        }
    }

    /// Reports a reassignment this node cannot honour.
    ///
    /// The interface, its address, and every socket bound to it were set up
    /// for the original address. Re-addressing an interface that is in use
    /// would strand them, so a changed assignment stops the node rather than
    /// leaving it half working.
    fn address_changed(&self, assigned: OverlayAddress) -> NodeError {
        error!(
            previous = %self.address,
            %assigned,
            "relay assigned a different address; an interface in use cannot be re-addressed"
        );
        NodeError::AddressChanged {
            previous: self.address,
            assigned,
        }
    }

    /// Retries until a tunnel is established, working down the relay list.
    /// Returns why not if the agent is asked to stop first. Packets the
    /// kernel sends meanwhile are read and dropped so they do not pile up in
    /// the interface queue.
    async fn reconnect(&mut self, backoff: &mut Backoff) -> Result<OpenedTunnel, Stop> {
        if let Some(moving) = self.moving.take() {
            moving.abort();
        }
        let mut removed = self.removed.clone();
        loop {
            let delay = backoff.next_delay();
            info!(?delay, "waiting before reconnecting");
            tokio::select! {
                stop = asked_to_stop(&mut removed) => return Err(stop),
                () = self.drop_kernel_packets_for(delay) => {}
            }

            let attempt = open_tunnel(
                self.relays.candidates(),
                self.config.tls.clone(),
                self.relays.is_overridden(),
            );
            tokio::select! {
                stop = asked_to_stop(&mut removed) => return Err(stop),
                opened = attempt => match opened {
                    Ok(connection) => return Ok(connection),
                    Err(error) => {
                        warn!(%error, "reconnect attempt failed");
                        self.report_open_failure(&error);
                    }
                }
            }
        }
    }

    async fn drop_kernel_packets_for(&mut self, duration: Duration) {
        let deadline = tokio::time::sleep(duration);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => return,
                from_kernel = self.interface.read_packet() => match from_kernel {
                    Ok(packet) => debug!(?packet, "dropped: not connected"),
                    Err(error) => {
                        error!(%error, "interface failed while disconnected");
                        return;
                    }
                },
            }
        }
    }

    fn report_connected(&self) {
        let relay = self.connection.relay.clone();
        let on_assigned_relay = self.relays.is_assigned(&relay);
        self.status.send_modify(|status| {
            status.up = true;
            status.relay = Some(relay);
            status.on_assigned_relay = on_assigned_relay;
            status.address_mismatch = None;
        });
    }

    fn report_disconnected(&self, error: &TransportError) {
        self.status.send_modify(|status| {
            status.up = false;
            status.reconnects += 1;
            status.last_disconnect_reason = Some(error.to_string());
        });
    }

    fn report_open_failure(&self, error: &OpenError) {
        report_open_failure(&self.status, error);
    }

    /// Closes the tunnel and nothing else. The interface, its routes and
    /// what this machine passes on stay for the next run, which takes them
    /// back without the machine ever being told "no route".
    async fn stop(mut self) {
        if let Some(moving) = self.moving.take() {
            moving.abort();
        }
        if let Err(error) = self.connection.tunnel.close().await {
            debug!(%error, "tunnel did not close cleanly");
        }
        // Dropping `self.interface` closes the descriptor but leaves chord0,
        // which is persistent (in proxy mode it drops the stack); dropping the background tasks stops the
        // control session and renewal.
    }

    pub fn config(&self) -> &ResolvedAgentConfig {
        &self.config
    }

    /// The overlay address the relay assigned this node.
    pub fn address(&self) -> OverlayAddress {
        self.address
    }
}

/// Resolves when the node is asked to stop from outside: Ctrl-C or
/// `docker stop`, or the control session saying this connector was deleted.
async fn asked_to_stop(removed: &mut watch::Receiver<bool>) -> Stop {
    tokio::select! {
        () = chord_common::shutdown::requested() => Stop::Requested,
        Ok(_) = removed.wait_for(|removed| *removed) => Stop::Removed,
    }
}

/// Ticks every `period`, starting one period from now; a tick missed while
/// busy is not made up.
fn ticking_every(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval
}

/// On Kubernetes, a pod moved to another node starts with an empty folder,
/// and its identity is in the secret. Restored before enrolling, it is not
/// enrolled again, which its spent token could not do anyway.
pub(crate) async fn restore_identity(
    config: &ResolvedAgentConfig,
    identity: &IdentityStore,
) -> Result<(), NodeError> {
    if let Some(secret) = &config.identity_secret
        && !identity.is_enrolled()
    {
        secret.restore_into(identity).await?;
    }
    Ok(())
}

/// On Kubernetes, copies the identity into its secret now and after each
/// renewal, and which connectors it has encrypted with, for as long as the
/// node runs.
fn keep_identity_copied(
    config: &ResolvedAgentConfig,
    renewed: watch::Receiver<()>,
    encrypted: watch::Receiver<()>,
    background: &mut BackgroundTasks,
) {
    if let Some(secret) = config.identity_secret.clone() {
        let store = IdentityStore::new(&config.identity_dir);
        background
            .0
            .push(tokio::spawn(secret.keep_copied(store, renewed, encrypted)));
    }
}

/// What a connector deleted in Chord does to itself once its tunnel is
/// closed: removes what it set up on the machine, as `uninstall` would, then
/// its identity, and says what is left to do. The container is the one thing
/// it cannot remove from inside.
async fn remove_from_machine(config: &ResolvedAgentConfig) {
    if config.mode == ConnectorMode::Proxy {
        // Removing would ask the kernel, which proxy mode may not.
        info!("proxy mode set nothing up on this machine");
    } else {
        let uninstall = UninstallConfig {
            identity_dir: config.identity_dir.clone(),
            interface_name: config.interface_name.clone(),
        };
        match remove_everything(&uninstall).await {
            Ok(report) => {
                for line in report {
                    info!("{line}");
                }
            }
            Err(error) => warn!(%error, "could not remove everything this connector set up"),
        }
    }
    if let Err(error) = IdentityStore::new(&config.identity_dir).remove() {
        warn!(%error, "could not delete this connector's identity");
    }
    if let Some(secret) = &config.identity_secret
        && let Err(error) = secret.clear().await
    {
        warn!(%error, secret = secret.name(), "could not empty this connector's Kubernetes secret");
    }
    if let Some(secret) = &config.identity_secret {
        // Installed by the chart: its pod, token and secret are the
        // release's, and only helm removes them all.
        info!(
            secret = secret.name(),
            "This connector was deleted in Chord and has removed what it set up. \
             Remove it from the cluster with helm uninstall, naming the release \
             the Console's command installed (chord-connector-<its name>)."
        );
    } else {
        info!(
            "This connector was deleted in Chord and has removed what it set up. \
             Remove its container with docker rm -f chord-connector."
        );
    }
}

/// Waits for a configuration, then retries until a relay it names gives this
/// node a tunnel. There is no interface yet, so nothing is dropped meanwhile.
async fn open_first_tunnel(
    relays: &mut RelayChoice,
    config: &ResolvedAgentConfig,
    status: &watch::Sender<TunnelStatus>,
) -> OpenedTunnel {
    let mut backoff = Backoff::new(RECONNECT_INITIAL_DELAY, RECONNECT_MAX_DELAY);
    let mut unknown_since = None;
    loop {
        relays.wait_until_known().await;
        match open_tunnel(
            relays.candidates(),
            config.tls.clone(),
            relays.is_overridden(),
        )
        .await
        {
            Ok(connection) => return connection,
            Err(error) => {
                let delay = backoff.next_delay();
                let only_early = matches!(error, OpenError::UnknownConnector)
                    && unknown_since.get_or_insert_with(Instant::now).elapsed()
                        < RELAY_LEARNS_WITHIN;
                if only_early {
                    info!(retry_in = ?delay, "the relay does not know this connector yet; trying again");
                } else {
                    warn!(%error, retry_in = ?delay, "could not open a tunnel");
                }
                report_open_failure(status, &error);
                tokio::time::sleep(delay).await;
            }
        }
    }
}

fn report_open_failure(status: &watch::Sender<TunnelStatus>, error: &OpenError) {
    if let OpenError::AddressMismatch { mismatch, .. } = error {
        error!(%error, "refusing the tunnel: the relay and the configuration disagree about this connector's address");
        let mismatch = *mismatch;
        status.send_modify(|status| status.address_mismatch = Some(mismatch));
    }
}

/// Waits for the move in flight, if any. Never finishes if there is none,
/// which is what lets it sit in a `select!` beside the forwarding branches.
async fn join_move(
    moving: &mut Option<JoinHandle<Result<OpenedTunnel, OpenError>>>,
) -> Result<OpenedTunnel, OpenError> {
    let Some(handle) = moving.as_mut() else {
        return std::future::pending().await;
    };
    let opened = move_outcome(handle.await);
    *moving = None;
    opened
}

/// A move whose task stopped without an answer failed like any other.
fn move_outcome(
    joined: Result<Result<OpenedTunnel, OpenError>, tokio::task::JoinError>,
) -> Result<OpenedTunnel, OpenError> {
    joined.unwrap_or_else(|error| {
        Err(OpenError::Unreachable {
            attempts: vec![format!("the attempt stopped: {error}")],
        })
    })
}

/// Closes a tunnel that is no longer carrying traffic. Its relay may already
/// have ended it, so failing to close cleanly is expected and not waited on.
async fn close_quietly(tunnel: ConnectIpTunnel) {
    match tokio::time::timeout(CLOSE_TIMEOUT, tunnel.close()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => debug!(%error, "old tunnel did not close cleanly"),
        Err(_) => debug!("old tunnel took too long to close; dropped"),
    }
}

/// Makes sure this connector has an identity before it dials anything,
/// enrolling first if it has none and was given a token.
///
/// An identity already on disk always wins over a token. A token is single
/// use, so presenting one again would only fail; and an agent restarted with
/// its original command line must come back as the connector it already is.
///
/// Applies this connector's document from the signed file at `path`, as a
/// control session would apply one sent to it. Anything but applied, or
/// already applied by an earlier start, stops the connector: running on a
/// saved document the file no longer says would be running on something
/// nobody signed for.
fn apply_signed_file(
    keeper: &mut ConfigurationKeeper,
    path: &Path,
    connector: ConnectorId,
) -> Result<(), NodeError> {
    let document = signed_file::document_for(path, connector).map_err(NodeError::SignedFile)?;
    match keeper.receive(&document).ack {
        Some(ack) if ack.result == i32::from(AckResult::Applied) => {
            info!(file = %path.display(), generation = ack.generation, "running from the signed file");
            Ok(())
        }
        Some(ack) => Err(NodeError::SignedFile(format!(
            "{} holds a document this connector refused: {}",
            path.display(),
            ack.detail
        ))),
        None => Err(NodeError::SignedFile(format!(
            "{}'s document is older than the one this connector last applied, or could \
             not be saved; sign the file again",
            path.display()
        ))),
    }
}

/// What runs beside a node a control plane tells: the renewal of its
/// certificate, which says so on `renewed`, and the control session.
fn control_plane_tasks(
    settings: ControlSettings,
    keeper: ConfigurationKeeper,
    renewed: watch::Sender<()>,
    status: watch::Receiver<TunnelStatus>,
    told_removed: watch::Sender<bool>,
) -> BackgroundTasks {
    let renewal = RenewalSettings {
        control: settings.url.clone(),
        tls: settings.tls.clone(),
    };
    let identity = settings.identity.clone();
    BackgroundTasks(vec![
        tokio::spawn(keep_renewed(renewal, identity, keeper.watch(), renewed)),
        tokio::spawn(keep_control_session(settings, keeper, status, told_removed)),
    ])
}

/// What encrypts for the connector `certificate` names, at `address`. It
/// knows from `identity_dir` whom it has encrypted with before, and does not
/// start if that cannot be read.
fn start_encryption(
    identity_dir: &Path,
    certificate: OwnCertificate,
    address: OverlayAddress,
) -> Result<Encryption, NodeError> {
    let proof = IdentityStore::new(identity_dir)
        .proof()
        .map_err(NodeError::Identity)?;
    let encrypted_with = StateStore::beside_identity(identity_dir)
        .load_encrypted()
        .map_err(NodeError::EncryptedWith)?;
    Encryption::new(
        certificate.connector,
        certificate.trust_domain,
        address,
        proof,
        encrypted_with,
    )
    .map_err(|error| NodeError::Identity(format!("cannot make a key to encrypt with: {error}")))
}

/// What runs beside a node started from the signed file at `path`.
fn signed_file_tasks(
    path: &Path,
    identity: IdentityStore,
    keeper: ConfigurationKeeper,
    told_removed: watch::Sender<bool>,
) -> BackgroundTasks {
    BackgroundTasks(vec![
        tokio::spawn(hold_while_running(keeper, told_removed)),
        tokio::spawn(expiry::warn_daily(identity, path.to_owned())),
    ])
}

/// What a control session would hold while the node runs, held by a task
/// that only waits, so the configuration in force and the removal watch stay
/// open exactly as they do with a control plane. Nothing is ever sent on
/// either.
async fn hold_while_running(keeper: ConfigurationKeeper, told_removed: watch::Sender<bool>) {
    let _held = (keeper, told_removed);
    std::future::pending::<()>().await;
}

/// Makes sure `identity_dir` holds an identity, enrolling with `enrollment`
/// if it is empty. `chord connector run` calls it before anything else, and
/// `chord connector enroll` calls it alone.
pub(crate) async fn ensure_identity(
    identity_dir: &Path,
    enrollment: Option<&EnrollmentRequest>,
) -> Result<(), NodeError> {
    let store = IdentityStore::new(identity_dir);
    match (store.is_enrolled(), enrollment) {
        (true, Some(request)) => {
            let held = store.certificate().map_err(NodeError::Identity)?.connector;

            if request.connector != held {
                return Err(NodeError::IdentityBelongsToADifferentConnector {
                    dir: store.dir().display().to_string(),
                    held,
                    requested: request.connector,
                });
            }
            info!(identity_dir = %store.dir().display(), "already enrolled; not using the enrollment token");
            Ok(())
        }
        (true, None) => Ok(()),
        (false, Some(request)) => Ok(enroll(request, &store).await?),
        (false, None) => Err(NodeError::NotEnrolled {
            dir: store.dir().display().to_string(),
        }),
    }
}

/// Waits for the relay to say which addresses it will carry.
///
/// The relay advertises immediately after assigning an address, so in
/// practice this returns at once. RFC 9484 does not *require* an
/// advertisement, so rather than fail against a relay that never sends one,
/// the node falls back — loudly — to `network`, the one its configuration
/// names. Only an agent started with `--relay` can be here without one.
///
/// Packets that arrive meanwhile are dropped: there is no interface to
/// deliver them to yet.
async fn learn_routes(
    tunnel: &mut ConnectIpTunnel,
    address: OverlayAddress,
    network: Option<OverlayNetwork>,
) -> Result<Vec<Route>, NodeError> {
    let advertisement = async {
        loop {
            match tunnel.next_event().await? {
                TunnelEvent::RoutesAdvertised(routes) => {
                    info!("the relay carries packets for {}", in_words(&routes));
                    return Ok(routes);
                }
                TunnelEvent::Packet(packet) => {
                    debug!(?packet, "dropped: no interface yet");
                }
                TunnelEvent::AddressAssigned(assigned) if assigned == address => {}
                TunnelEvent::AddressAssigned(assigned) => {
                    return Err(NodeError::AddressChanged {
                        previous: address,
                        assigned,
                    });
                }
            }
        }
    };

    let Ok(advertised) = tokio::time::timeout(ROUTE_TIMEOUT, advertisement).await else {
        warn!(
            ?network,
            "relay advertised no routes within {ROUTE_TIMEOUT:?}; falling back to this connector's own network"
        );
        return Ok(network.into_iter().map(Route::covering).collect());
    };
    advertised
}

/// The addresses `routes` cover, for a person to read: "100.96.0.0/24,
/// 10.0.5.0/24".
fn in_words(routes: &[Route]) -> String {
    let mut ranges = Vec::new();
    for route in routes {
        for prefix in route.prefixes() {
            ranges.push(match route.protocol {
                Some(protocol) => format!("{prefix} ({protocol} only)"),
                None => prefix.to_string(),
            });
        }
    }
    ranges.join(", ")
}

/// The prefixes to install for a set of advertised routes.
///
/// A kernel route matches on destination alone, so a route restricted to one
/// IP protocol cannot be expressed as one. Those are reported and skipped
/// rather than installed too widely, which would carry traffic the relay
/// never offered to carry.
fn kernel_prefixes(routes: &[Route]) -> Vec<Ipv4Net> {
    routes
        .iter()
        .filter(|route| match route.protocol {
            None => true,
            Some(protocol) => {
                warn!(
                    %route,
                    %protocol,
                    "ignoring advertised route: a kernel route cannot be limited to one protocol"
                );
                false
            }
        })
        .flat_map(Route::prefixes)
        .collect()
}

/// Proves the tunnel carries packets both ways by pinging the relay's own
/// address in this connector's network. A relay that does not answer in time
/// is worth a warning and no more: the tunnel may still work.
async fn verify_tunnel(
    gateway: OverlayAddress,
    address: OverlayAddress,
    tunnel: &mut ConnectIpTunnel,
) -> Result<(), TransportError> {
    match tokio::time::timeout(PING_TIMEOUT, ping_gateway(gateway, address, tunnel)).await {
        Ok(Ok(())) => info!(%gateway, "tunnel verified: gateway answered our ping"),
        Ok(Err(error)) => return Err(error),
        Err(_) => warn!(
            %gateway,
            "gateway did not answer within {PING_TIMEOUT:?}; the relay may be dropping our packets"
        ),
    }
    Ok(())
}

/// Sends one ICMP echo request to the gateway and waits for its reply.
#[allow(clippy::cast_possible_truncation)]
async fn ping_gateway(
    gateway: OverlayAddress,
    address: OverlayAddress,
    tunnel: &mut ConnectIpTunnel,
) -> Result<(), TransportError> {
    // Only the low bits matter: the id just distinguishes our pings.
    let identifier = (std::process::id() & 0xffff) as u16;
    let request = icmp::echo_request(
        address.as_ipv4(),
        gateway.as_ipv4(),
        identifier,
        1,
        b"chord",
    );
    tunnel.send_packet(&request).await?;

    loop {
        let packet = tunnel.recv_packet().await?;
        if packet.source() == gateway.as_ipv4()
            && icmp::echo_identity(&packet) == Some((identifier, 1))
        {
            return Ok(());
        }
        debug!(
            ?packet,
            "received unrelated packet while waiting for ping reply"
        );
    }
}

/// Brings up the interface for this connector's mode with `address`. Proxy
/// mode touches nothing in the kernel, so it has no routes and no fronting.
async fn attach_interface(
    config: &ResolvedAgentConfig,
    address: OverlayAddress,
) -> Result<Attached, TransportError> {
    match config.mode {
        ConnectorMode::Proxy => {
            let stack = SharedStack::new(UserSpaceInterface::new(address)?);
            info!("running in proxy mode: no network device, no privileges needed");
            let ports = PortsHere::Listening(Listeners::new(stack.clone()));
            Ok((Interface::UserSpace(stack), None, None, ports))
        }
        ConnectorMode::Tun => {
            let (interface, routes, fronting) = attach_tun_interface(config, address).await?;
            let ports = PortsHere::Ignored { said: false };
            Ok((
                Interface::Tun(interface),
                Some(routes),
                Some(fronting),
                ports,
            ))
        }
    }
}

/// Why a range behind a proxy-mode connector is not offered to the relay,
/// when there is one.
fn behind_in_proxy_mode(ranges: &[Ipv4Net]) -> Option<&'static str> {
    (!ranges.is_empty()).then_some(
        "proxy mode cannot pass traffic on to a range behind this connector; nothing is offered to the relay",
    )
}

/// Creates `chord0` with `address`, or takes back the one an earlier run
/// left, along with the routes already in it. The routes the relay
/// advertises are applied by the caller, once a tunnel is up.
#[cfg(target_os = "linux")]
async fn attach_tun_interface(
    config: &ResolvedAgentConfig,
    address: OverlayAddress,
) -> Result<(TunInterface, RouteSet, Fronting), TransportError> {
    let netlink = crate::netlink::Netlink::connect()?;
    let interface =
        TunInterface::create(TunConfig::new(&config.interface_name, address), &netlink).await?;
    let fronting = Fronting::new(
        interface.name().to_owned(),
        netlink.clone(),
        StateStore::beside_identity(&config.identity_dir),
    );
    let mut routes = RouteSet::new(interface.name().to_owned(), interface.index(), netlink);
    routes.adopt_installed().await?;
    Ok((interface, routes, fronting))
}

#[cfg(not(target_os = "linux"))]
async fn attach_tun_interface(
    config: &ResolvedAgentConfig,
    address: OverlayAddress,
) -> Result<(TunInterface, RouteSet, Fronting), TransportError> {
    let interface = TunInterface::create(TunConfig::new(&config.interface_name, address)).await?;
    let fronting = Fronting::new(
        interface.name().to_owned(),
        StateStore::beside_identity(&config.identity_dir),
    );
    let routes = RouteSet::new(interface.name().to_owned(), 0);
    Ok((interface, routes, fronting))
}

#[cfg(test)]
mod tests {
    use chord_common::IpProtocol;

    use super::*;

    #[test]
    fn a_range_behind_a_proxy_mode_connector_is_reported_and_none_is_not() {
        let range: Ipv4Net = "10.0.5.0/24".parse().unwrap();
        assert!(behind_in_proxy_mode(&[range]).is_some());
        assert_eq!(behind_in_proxy_mode(&[]), None);
    }

    #[test]
    fn what_the_relay_carries_is_said_as_plain_ranges() {
        let network = Route::covering_range("100.96.0.0/24".parse().unwrap());
        let mut behind = Route::covering_range("10.0.5.0/24".parse().unwrap());
        assert_eq!(in_words(&[network, behind]), "100.96.0.0/24, 10.0.5.0/24");

        behind.protocol = Some(IpProtocol::Tcp);
        assert_eq!(in_words(&[behind]), "10.0.5.0/24 (tcp only)");
    }
}
