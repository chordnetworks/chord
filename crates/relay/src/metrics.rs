//! Every metric this relay exposes, and the only place their names and label
//! values are written down.
//!
//! A metric is a number the relay keeps in memory and updates as it works;
//! something outside (Prometheus, Grafana Agent, the Datadog agent) fetches
//! `/metrics` every few seconds and stores what it finds. Call sites never see
//! a metric name or a label string: they call one function per metric and
//! pass one of the enums below.
//!
//! The enums are what keep the metrics page bounded. Every distinct label
//! value is a separate time series, held forever by this process and by the
//! monitoring system, so a label carrying an address or a session id would
//! grow without limit. Because a caller can only pass a variant, that mistake
//! does not compile, and the set of values each label can take is exactly the
//! enum declaration.
//!
//! Metric names and label values are an interface: dashboards and alerts are
//! built on them, so renaming one breaks work outside this repository.
//!
//! Recording is a handful of atomic updates and never waits on a scrape, so
//! it is safe on the packet path. When no exporter is installed — in tests,
//! or when `--metrics-listen` is not given — every function here does
//! nothing.

use std::net::SocketAddr;
use std::time::Duration;

use ::metrics::{
    Unit, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};
use chord_common::Refusal;
use metrics_exporter_prometheus::{BuildError, Matcher, PrometheusBuilder};

const SESSIONS_ACTIVE: &str = "chord_relay_sessions_active";
const ADMISSIONS: &str = "chord_relay_admissions_total";
const EVICTIONS: &str = "chord_relay_evictions_total";
const PACKETS_FORWARDED: &str = "chord_relay_packets_forwarded_total";
const BYTES_FORWARDED: &str = "chord_relay_bytes_forwarded_total";
const PACKETS_DROPPED: &str = "chord_relay_packets_dropped_total";
const MIRROR_ENTRIES: &str = "chord_relay_cluster_mirror_entries";
const MIRROR_UPDATES: &str = "chord_relay_cluster_mirror_updates_total";
const WATCH_RESTARTS: &str = "chord_relay_cluster_watch_restarts_total";
const LEASE_LOST: &str = "chord_relay_cluster_lease_lost_total";
const RECLAIMS: &str = "chord_relay_cluster_reclaims_total";
const CLAIMS: &str = "chord_relay_cluster_claims_total";
const CLAIM_DURATION: &str = "chord_relay_cluster_claim_duration_seconds";
const PEER_DATAGRAMS: &str = "chord_relay_peer_datagrams_total";
const PEER_DATAGRAMS_INVALID: &str = "chord_relay_peer_datagrams_invalid_total";
const PEER_DELIVERED: &str = "chord_relay_peer_delivered_total";

/// Bucket boundaries for how long an etcd claim takes, in seconds. A healthy
/// etcd on a local network answers in a millisecond or two; the upper buckets
/// exist to catch the call that took seconds, which is the one a user noticed.
/// Without explicit buckets the exporter renders a summary instead, which
/// cannot be aggregated across relays.
const CLAIM_DURATION_BUCKETS: &[f64] = &[0.001, 0.005, 0.025, 0.1, 0.5, 1.0, 5.0];

/// Starts serving `/metrics` on `listen` and routes everything recorded from
/// here on to it.
///
/// The listener runs on its own task, so a slow or hung scraper never touches
/// forwarding. `listen` should be a private address: the page says how many
/// nodes this relay serves, how much traffic it carries and when it is
/// failing.
pub fn serve(listen: SocketAddr) -> Result<(), BuildError> {
    PrometheusBuilder::new()
        .with_http_listener(listen)
        .set_buckets_for_metric(
            Matcher::Full(CLAIM_DURATION.to_owned()),
            CLAIM_DURATION_BUCKETS,
        )?
        .install()?;
    describe_all();
    Ok(())
}

/// The `# HELP` line for every metric, so the page explains itself to
/// whoever reads it by hand.
fn describe_all() {
    describe_gauge!(SESSIONS_ACTIVE, "Nodes currently connected to this relay.");
    describe_counter!(
        ADMISSIONS,
        "Attempts to join the overlay through this relay, by outcome."
    );
    describe_counter!(EVICTIONS, "Sessions that ended, by why they ended.");
    describe_counter!(
        PACKETS_FORWARDED,
        "Packets this relay's nodes sent that were passed on, by where they went."
    );
    describe_counter!(
        BYTES_FORWARDED,
        Unit::Bytes,
        "Bytes of the packets counted by chord_relay_packets_forwarded_total."
    );
    describe_counter!(
        PACKETS_DROPPED,
        "Packets thrown away, by why. A packet no binding permits is one of these."
    );
    describe_gauge!(
        MIRROR_ENTRIES,
        "Addresses this relay believes are claimed across the whole cluster."
    );
    describe_counter!(
        MIRROR_UPDATES,
        "Changes to the address directory delivered by the etcd watch."
    );
    describe_counter!(
        WATCH_RESTARTS,
        "Times the etcd watch broke and the directory copy was rebuilt."
    );
    describe_counter!(
        LEASE_LOST,
        "Times this relay's etcd lease was lost while running. Should be zero."
    );
    describe_counter!(
        RECLAIMS,
        "Addresses this relay tried to take back after losing its lease, by outcome."
    );
    describe_counter!(
        CLAIMS,
        "Cluster-wide address claims made on admission, by outcome."
    );
    describe_histogram!(
        CLAIM_DURATION,
        Unit::Seconds,
        "How long a cluster-wide address claim took."
    );
    describe_counter!(
        PEER_DATAGRAMS,
        "Forwarded packets carried on the link between relays, by direction."
    );
    describe_counter!(
        PEER_DATAGRAMS_INVALID,
        "Datagrams on the peer port that were not valid forwarded packets, by why."
    );
    describe_counter!(
        PEER_DELIVERED,
        "Packets other relays forwarded here, by whether a session here took them."
    );
}

/// How an attempt to join the overlay through this relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionOutcome {
    Admitted,
    /// The client certificate does not chain to the connector CA. Refused
    /// during the TLS handshake.
    UntrustedIssuer,
    /// The client certificate is outside its validity dates. Refused during
    /// the TLS handshake.
    ExpiredCertificate,
    /// The client certificate is from the connector CA but does not name a
    /// connector in this relay's trust domain. Refused during the handshake.
    InvalidIdentity,
    /// A properly certified connector this relay holds no document for: it
    /// is not placed here, not enabled, or not compiled yet.
    UnknownConnector,
    /// Refused because the control plane has not caught this relay up since
    /// it started. Normal for a second or two after a restart; for longer,
    /// the relay cannot reach the control plane.
    NotSynced,
    /// Refused because the control plane has been away for over an hour, so
    /// what the relay holds is too old to admit anyone new on.
    Stale,
    /// Somebody already holds the node's address — usually the same node,
    /// reconnecting before its old session has been cleaned up.
    AddressInUse,
    /// The cluster directory could not be asked, so nobody can be admitted.
    DirectoryUnavailable,
    /// The node's configured address is outside the overlay, or none is left.
    AddressInvalid,
}

impl AdmissionOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::UntrustedIssuer => "untrusted_issuer",
            Self::ExpiredCertificate => "expired_certificate",
            Self::InvalidIdentity => "invalid_identity",
            Self::UnknownConnector => "unknown_connector",
            Self::NotSynced => "not_synced",
            Self::Stale => "stale",
            Self::AddressInUse => "address_in_use",
            Self::DirectoryUnavailable => "directory_unavailable",
            Self::AddressInvalid => "address_invalid",
        }
    }
}

/// Why a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictionReason {
    /// The tunnel closed in the ordinary way.
    Closed,
    /// The tunnel failed, or could not be set up.
    Error,
    /// The relay ended it because another relay now owns the address.
    AddressLost,
    /// The relay ended it because the control plane withdrew the connector:
    /// disabled, deleted or placed on other relays.
    Withdrawn,
    /// The relay ended it because the connector's newest document changes
    /// where it is: its network's range, after a resize, or its address. The
    /// agent reconnects at once and is given its routes afresh.
    PlacementChanged,
    /// The same connector connected again, after leaving this session
    /// without closing it: its process was killed, or its machine slept.
    Replaced,
}

impl EvictionReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Error => "error",
            Self::AddressLost => "address_lost",
            Self::Withdrawn => "withdrawn",
            Self::PlacementChanged => "placement_changed",
            Self::Replaced => "replaced",
        }
    }
}

/// Where a forwarded packet went. Not the overlay's `Destination`: that is
/// where a packet *might* go, including nowhere, and its variants must stay
/// free to change without adding a time series here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedTo {
    /// A node connected to this relay.
    Local,
    /// Another relay in the cluster.
    Remote,
    /// The relay's own gateway address.
    Gateway,
}

impl ForwardedTo {
    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
            Self::Gateway => "gateway",
        }
    }
}

/// Why a packet was thrown away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Nobody owns the destination address. The headline symptom of a stale
    /// directory copy.
    NoRoute,
    /// A node sent a packet claiming somebody else's source address.
    SpoofedSource,
    /// The destination node's queue is full: it is not reading fast enough.
    QueueFull,
    /// A node sent something that is not a valid packet.
    Malformed,
    /// A node sent to an address outside its own customer's network.
    OutsideNetwork,
    /// Nothing lets the node reach that address at all. The first thing to
    /// look for when one machine cannot reach another.
    NoBinding,
    /// The node may reach that address, but not with this protocol.
    ProtocolNotPermitted,
    /// The node may reach that address with this protocol, but not on this
    /// port.
    PortNotPermitted,
    /// What looked like an answer to a machine allowed to call, with no
    /// conversation it answers remembered: unprompted, or too late.
    NoConversation,
    /// Permitted, and crossing into another network whose connector another
    /// relay serves. Such a packet never goes over the link between relays.
    ElsewhereOnAnotherRelay,
}

impl DropReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::NoRoute => "no_route",
            Self::SpoofedSource => "spoofed_source",
            Self::QueueFull => "queue_full",
            Self::Malformed => "malformed",
            Self::OutsideNetwork => "outside_network",
            Self::NoBinding => "no_binding",
            Self::ProtocolNotPermitted => "protocol_not_permitted",
            Self::PortNotPermitted => "port_not_permitted",
            Self::NoConversation => "no_conversation",
            Self::ElsewhereOnAnotherRelay => "elsewhere_on_another_relay",
        }
    }
}

/// A packet the node's policy refused is thrown away under the reason it
/// was refused for, so the reason that is rising says what is missing.
impl From<Refusal> for DropReason {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Malformed => Self::Malformed,
            Refusal::OutsideNetwork => Self::OutsideNetwork,
            Refusal::NoBinding => Self::NoBinding,
            Refusal::ProtocolNotPermitted => Self::ProtocolNotPermitted,
            Refusal::PortNotPermitted => Self::PortNotPermitted,
            Refusal::NoConversation => Self::NoConversation,
        }
    }
}

/// What kind of change the etcd watch delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorUpdate {
    Put,
    Delete,
}

impl MirrorUpdate {
    fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Delete => "delete",
        }
    }
}

/// How taking an address back after a lost lease ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimOutcome {
    Ok,
    /// Another relay has it now, so the session here is ended.
    Taken,
}

impl ReclaimOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Taken => "taken",
        }
    }
}

/// How an attempt to claim an address in the cluster ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    Ok,
    /// Another relay already holds the address.
    Conflict,
    /// The directory could not answer.
    Error,
}

impl ClaimOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Conflict => "conflict",
            Self::Error => "error",
        }
    }
}

/// Which way a datagram crossed the peer link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDirection {
    Sent,
    Received,
}

impl PeerDirection {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Received => "received",
        }
    }
}

/// Why a datagram on the peer port was not a forwarded packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidPeerDatagram {
    TooShort,
    BadMagic,
    BadVersion,
    /// The header was ours but the payload is not an IP packet.
    Unparseable,
}

impl InvalidPeerDatagram {
    fn as_str(self) -> &'static str {
        match self {
            Self::TooShort => "too_short",
            Self::BadMagic => "bad_magic",
            Self::BadVersion => "bad_version",
            Self::Unparseable => "unparseable",
        }
    }
}

/// Whether a packet another relay forwarded here found a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDelivery {
    Delivered,
    /// No node here owns the address: the sending relay's directory copy
    /// disagrees with ours.
    NoSession,
}

impl PeerDelivery {
    fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::NoSession => "no_session",
        }
    }
}

/// Sets how many sessions are live. Only the session registry calls this,
/// from its own count, so the gauge cannot drift from what the registry holds.
pub fn sessions_active(count: usize) {
    gauge!(SESSIONS_ACTIVE).set(as_gauge(count));
}

pub fn admission(outcome: AdmissionOutcome) {
    counter!(ADMISSIONS, "outcome" => outcome.as_str()).increment(1);
}

pub fn eviction(reason: EvictionReason) {
    counter!(EVICTIONS, "reason" => reason.as_str()).increment(1);
}

/// Counts a packet one of this relay's nodes sent, once, where it was passed
/// on. A packet crossing to another relay is counted here as `Remote` and not
/// again by the relay that receives it, so summing across relays counts each
/// packet once.
pub fn packet_forwarded(to: ForwardedTo, bytes: usize) {
    counter!(PACKETS_FORWARDED, "destination" => to.as_str()).increment(1);
    counter!(BYTES_FORWARDED, "destination" => to.as_str()).increment(as_counter(bytes));
}

pub fn packet_dropped(reason: DropReason) {
    counter!(PACKETS_DROPPED, "reason" => reason.as_str()).increment(1);
}

/// Sets how many addresses the local copy of the directory holds. Every relay
/// in a healthy cluster reports the same number.
pub fn cluster_mirror_entries(count: usize) {
    gauge!(MIRROR_ENTRIES).set(as_gauge(count));
}

pub fn cluster_mirror_update(kind: MirrorUpdate) {
    counter!(MIRROR_UPDATES, "kind" => kind.as_str()).increment(1);
}

pub fn cluster_watch_restarted() {
    counter!(WATCH_RESTARTS).increment(1);
}

pub fn cluster_lease_lost() {
    counter!(LEASE_LOST).increment(1);
}

pub fn cluster_reclaim(outcome: ReclaimOutcome) {
    counter!(RECLAIMS, "outcome" => outcome.as_str()).increment(1);
}

pub fn cluster_claim(outcome: ClaimOutcome, elapsed: Duration) {
    counter!(CLAIMS, "outcome" => outcome.as_str()).increment(1);
    histogram!(CLAIM_DURATION).record(elapsed.as_secs_f64());
}

pub fn peer_datagram(direction: PeerDirection) {
    counter!(PEER_DATAGRAMS, "direction" => direction.as_str()).increment(1);
}

pub fn peer_datagram_invalid(reason: InvalidPeerDatagram) {
    counter!(PEER_DATAGRAMS_INVALID, "reason" => reason.as_str()).increment(1);
}

pub fn peer_delivered(outcome: PeerDelivery) {
    counter!(PEER_DELIVERED, "outcome" => outcome.as_str()).increment(1);
}

/// Gauges are `f64`. Counts this small are represented exactly.
#[allow(clippy::cast_precision_loss)]
fn as_gauge(count: usize) -> f64 {
    count as f64
}

fn as_counter(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}
