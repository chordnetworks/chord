//! What the organization's connectors reach in customers' networks, counted
//! for the log both sides read.
//!
//! Two parts, one per owner:
//!
//! ```text
//! SessionForwarder ── each packet ──► ReachedCounts   one per session, no lock
//!                  ── every minute ─► ReachedLedger   one per relay, shared
//! control session  ── every minute ─► drain() ──► the control plane
//! ```
//!
//! A count is kept per host, protocol, port and hour, never per connection:
//! decision 020. Nothing about what a packet carries is kept, only its length.
//!
//! Both parts are bounded, because what is counted is decided by whatever the
//! connector chooses to send: a permission for a range on every port could
//! otherwise be made to fill the relay's memory with keys.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use chord_common::{ConnectorId, IpPacket, IpProtocol, OverlayNetworkId, Transport};
use chord_proto::v1::ReachedCount;
use tracing::warn;

/// How many different hosts, protocols and ports one session counts between
/// two hand-overs. Far more than any real application reaches in a minute.
pub const MAX_KEYS: usize = 1024;

/// How many records the relay holds while it waits to report them. Reached
/// only if the control plane is away for a long time; past it, new counts are
/// dropped rather than the relay running out of memory.
pub const MAX_HELD: usize = 100_000;

const HOUR_SECONDS: u64 = 3600;

/// One host, protocol and port in a customer's network, in one hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Reaching {
    network: OverlayNetworkId,
    host: Ipv4Addr,
    protocol: IpProtocol,
    port: Option<u16>,
    hour_start: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Count {
    sent: u64,
    received: u64,
    first: SystemTime,
    last: SystemTime,
}

impl Count {
    fn add(&mut self, other: Count) {
        self.sent = self.sent.saturating_add(other.sent);
        self.received = self.received.saturating_add(other.received);
        self.first = self.first.min(other.first);
        self.last = self.last.max(other.last);
    }
}

/// One packet that crossed into or out of a customer's network, worked out
/// before the packet is handed on, and counted once it has been.
#[derive(Debug, Clone, Copy)]
pub struct Crossing {
    network: OverlayNetworkId,
    host: Ipv4Addr,
    protocol: IpProtocol,
    port: Option<u16>,
    bytes: u64,
    sent: bool,
}

impl Crossing {
    /// A packet the connector sent to a host in `network`.
    pub fn sent(network: OverlayNetworkId, packet: &IpPacket) -> Self {
        let port = ports(packet).map(|(_, destination)| destination);
        Self::new(network, packet.destination(), packet, port, true)
    }

    /// A packet a host in `network` sent the connector.
    pub fn received(network: OverlayNetworkId, packet: &IpPacket) -> Self {
        let port = ports(packet).map(|(source, _)| source);
        Self::new(network, packet.source(), packet, port, false)
    }

    fn new(
        network: OverlayNetworkId,
        host: Ipv4Addr,
        packet: &IpPacket,
        port: Option<u16>,
        sent: bool,
    ) -> Self {
        Self {
            network,
            host,
            protocol: packet.protocol(),
            port,
            bytes: u64::try_from(packet.len()).unwrap_or(u64::MAX),
            sent,
        }
    }
}

/// The ports of a TCP or UDP packet, source first. A later piece of a split
/// packet carries none, and is counted without a port.
fn ports(packet: &IpPacket) -> Option<(u16, u16)> {
    match packet.transport().ok()? {
        Transport::Tcp {
            source_port,
            destination_port,
            ..
        }
        | Transport::Udp {
            source_port,
            destination_port,
        } => Some((source_port, destination_port)),
        _ => None,
    }
}

/// What one session's connector reached since its counts were last handed
/// over. Owned by the session's forwarding task, so it needs no lock.
#[derive(Debug, Default)]
pub struct ReachedCounts {
    counts: HashMap<Reaching, Count>,
    /// Packets not counted because [`MAX_KEYS`] was reached.
    uncounted: u64,
}

impl ReachedCounts {
    pub fn count(&mut self, crossing: Crossing, now: SystemTime) {
        let reaching = Reaching {
            network: crossing.network,
            host: crossing.host,
            protocol: crossing.protocol,
            port: crossing.port,
            hour_start: hour_start(now),
        };
        let count = Count {
            sent: if crossing.sent { crossing.bytes } else { 0 },
            received: if crossing.sent { 0 } else { crossing.bytes },
            first: now,
            last: now,
        };
        if let Some(counted) = self.counts.get_mut(&reaching) {
            counted.add(count);
        } else if self.counts.len() < MAX_KEYS {
            self.counts.insert(reaching, count);
        } else {
            self.uncounted = self.uncounted.saturating_add(1);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty() && self.uncounted == 0
    }
}

/// Every session's counts, held until the control session reports them.
#[derive(Debug, Default)]
pub struct ReachedLedger {
    held: Mutex<HashMap<(ConnectorId, Reaching), Count>>,
}

impl ReachedLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds what `connector`'s session counted to what is held.
    pub fn deposit(&self, connector: ConnectorId, counts: ReachedCounts) {
        if counts.uncounted > 0 {
            warn!(%connector, uncounted = counts.uncounted, limit = MAX_KEYS,
                "reached more hosts and ports in a minute than are counted; some traffic is missing from the log");
        }
        let mut held = self.lock();
        let mut dropped = 0_usize;
        for (reaching, count) in counts.counts {
            let key = (connector, reaching);
            if let Some(counted) = held.get_mut(&key) {
                counted.add(count);
            } else if held.len() < MAX_HELD {
                held.insert(key, count);
            } else {
                dropped += 1;
            }
        }
        if dropped > 0 {
            warn!(%connector, dropped, limit = MAX_HELD,
                "holding as many counts as allowed while waiting to report them; dropped the newest");
        }
    }

    /// Everything held, as the control plane is sent it, leaving nothing.
    pub fn drain(&self) -> Vec<ReachedCount> {
        self.lock()
            .drain()
            .map(|((connector, reaching), count)| ReachedCount {
                connector_id: connector.to_string(),
                network_id: reaching.network.to_string(),
                host: reaching.host.to_string(),
                protocol: u32::from(u8::from(reaching.protocol)),
                port: reaching.port.map_or(0, u32::from),
                hour_start_unix_seconds: i64::try_from(reaching.hour_start).unwrap_or(i64::MAX),
                bytes_sent: count.sent,
                bytes_received: count.received,
                first_at_unix_millis: unix_millis(count.first),
                last_at_unix_millis: unix_millis(count.last),
            })
            .collect()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<(ConnectorId, Reaching), Count>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The start of the hour `at` is in, in seconds since the Unix epoch. A clock
/// set before 1970 counts everything in that first hour.
fn hour_start(at: SystemTime) -> u64 {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    seconds - seconds % HOUR_SECONDS
}

fn unix_millis(at: SystemTime) -> i64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |since| {
        i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;

    use super::*;

    const APP: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
    const POSTGRES: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 5);
    const CONNECTOR: &str = "00000000-0000-4000-8000-00000000000a";
    const NETWORK: &str = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20";

    fn network() -> OverlayNetworkId {
        OverlayNetworkId::parse(NETWORK).unwrap()
    }

    fn connector() -> ConnectorId {
        ConnectorId::parse(CONNECTOR).unwrap()
    }

    /// A TCP packet of 40 bytes, header and all.
    fn tcp(
        source: Ipv4Addr,
        source_port: u16,
        destination: Ipv4Addr,
        destination_port: u16,
    ) -> IpPacket {
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = u8::from(IpProtocol::Tcp);
        bytes[12..16].copy_from_slice(&source.octets());
        bytes[16..20].copy_from_slice(&destination.octets());
        bytes[20..22].copy_from_slice(&source_port.to_be_bytes());
        bytes[22..24].copy_from_slice(&destination_port.to_be_bytes());
        bytes[32] = 0x50;
        bytes[33] = 0x10;
        IpPacket::parse(Bytes::from(bytes)).unwrap()
    }

    /// Ten past two, one day in 2026.
    fn at_ten_past_two() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_793_066_400 + 600)
    }

    fn drained(counts: ReachedCounts) -> Vec<ReachedCount> {
        let ledger = ReachedLedger::new();
        ledger.deposit(connector(), counts);
        ledger.drain()
    }

    #[test]
    fn what_is_sent_and_its_answers_add_up_under_one_host_and_port() {
        let mut counts = ReachedCounts::default();
        let now = at_ten_past_two();
        counts.count(
            Crossing::sent(network(), &tcp(APP, 40_000, POSTGRES, 5432)),
            now,
        );
        counts.count(
            Crossing::received(network(), &tcp(POSTGRES, 5432, APP, 40_000)),
            now,
        );
        counts.count(
            Crossing::received(network(), &tcp(POSTGRES, 5432, APP, 40_001)),
            now + Duration::from_secs(5),
        );

        let reported = drained(counts);

        assert_eq!(reported.len(), 1);
        let count = &reported[0];
        assert_eq!(count.connector_id, CONNECTOR);
        assert_eq!(count.network_id, NETWORK);
        assert_eq!(count.host, "10.20.0.5");
        assert_eq!(count.protocol, u32::from(u8::from(IpProtocol::Tcp)));
        assert_eq!(count.port, 5432);
        assert_eq!(count.bytes_sent, 40);
        assert_eq!(count.bytes_received, 80);
        assert_eq!(count.hour_start_unix_seconds, 1_793_066_400);
        assert_eq!(count.last_at_unix_millis - count.first_at_unix_millis, 5000);
    }

    #[test]
    fn the_same_host_and_port_in_two_hours_is_two_records() {
        let mut counts = ReachedCounts::default();
        let packet = tcp(APP, 40_000, POSTGRES, 5432);
        counts.count(Crossing::sent(network(), &packet), at_ten_past_two());
        counts.count(
            Crossing::sent(network(), &packet),
            at_ten_past_two() + Duration::from_secs(3600),
        );

        assert_eq!(drained(counts).len(), 2);
    }

    #[test]
    fn past_the_limit_a_new_port_is_not_counted() {
        let mut counts = ReachedCounts::default();
        let now = at_ten_past_two();
        for port in 0..=u16::try_from(MAX_KEYS).unwrap() {
            counts.count(
                Crossing::sent(network(), &tcp(APP, 40_000, POSTGRES, port)),
                now,
            );
        }

        assert_eq!(counts.uncounted, 1);
        assert_eq!(drained(counts).len(), MAX_KEYS);
    }

    #[test]
    fn a_drain_leaves_nothing_held() {
        let ledger = ReachedLedger::new();
        let mut counts = ReachedCounts::default();
        counts.count(
            Crossing::sent(network(), &tcp(APP, 40_000, POSTGRES, 5432)),
            at_ten_past_two(),
        );
        ledger.deposit(connector(), counts);

        assert_eq!(ledger.drain().len(), 1);
        assert_eq!(ledger.drain(), [] as [chord_proto::v1::ReachedCount; 0]);
    }
}
