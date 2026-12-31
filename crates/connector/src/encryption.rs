//! Encrypting what this connector sends other connectors, so that a relay in
//! between carries packets it cannot read.
//!
//! [`Encryption`] stands between the interface and the tunnel. Every packet
//! passes through it once, each way:
//!
//! ```text
//! this machine  ── seal ──▶  tunnel  ──▶  relay  ──▶  the other connector
//! this machine  ◀── open ──  tunnel  ◀──  relay  ◀──
//! ```
//!
//! It holds one [`Pair`] for each connector the signed permissions name, and
//! picks which one a packet belongs to. The pair does the rest: proves the
//! two to each other, agrees keys, and seals and opens. The design is
//! `WireGuard`'s, from the `gotatun-noise` library, unchanged; what Chord adds
//! is the proof of who is at each end, which is the certificate each already
//! has.
//!
//! **Readable packets.** A connector too old to encrypt is still talked to,
//! readable, as is one the signed permissions do not name. Once a connector
//! has proved itself here, nothing is sent to it or accepted from it readable
//! again, in this run or a later one: [`EncryptedWith`] is kept on disk. An
//! envelope says that it is one (see `chord_common`'s `packet::envelope`), so
//! neither mistake is possible: an envelope handed to the machine as it is,
//! or a readable packet opened as one.
//!
//! **The relay's own address** is neither sealed for nor expected to seal. It
//! answers pings and says when it refused a packet.
//!
//! Some calls have more to send than the packet they were given: a hello, a
//! key message, packets that were waiting for a key. Those are queued, and
//! the caller sends them from [`Encryption::next_to_send`]. Nothing here
//! waits, spawns or touches a socket.

mod pair;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Instant, SystemTime};

use boring::error::ErrorStack;
use chord_common::protocol::key_agreement::KeyAgreement;
use chord_common::{ConnectorId, ConnectorPolicy, IpPacket, OverlayAddress, TrustDomain, icmp};
use chord_identity::{OwnProof, TrustAnchors};
use chord_proto::ConnectorConfiguration;
use tracing::debug;

use pair::{Own, Pair};

/// The connectors this one has encrypted with, which it never again talks to
/// readable.
pub type EncryptedWith = BTreeMap<ConnectorId, Encrypted>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encrypted {
    /// Where the connector was. Signed permissions made by an older `chord`
    /// give an address and no connector, and must not undo what is here.
    pub at: OverlayAddress,
    /// When the two first agreed a key, from when neither sends the other
    /// anything readable. `None` if only this connector is known to keep to
    /// that, because the other has proved who it is and no more.
    pub agreed: Option<SystemTime>,
}

/// Which connector of `encrypted_with` is at `address`: if there are two, the
/// one a key was agreed with last.
pub fn encrypted_with_at(
    encrypted_with: &EncryptedWith,
    address: OverlayAddress,
) -> Option<(ConnectorId, Encrypted)> {
    encrypted_with
        .iter()
        .filter(|(_, encrypted)| encrypted.at == address)
        .max_by_key(|(_, encrypted)| encrypted.agreed)
        .map(|(connector, encrypted)| (*connector, *encrypted))
}

/// Every packet between this machine and the overlay, sealed and opened.
#[derive(Debug)]
pub struct Encryption {
    own: Own,
    /// `None` until a configuration says who is where. Until then every
    /// packet goes and comes readable, as `--relay` allows for development.
    peers: Option<Peers>,
    pairs: BTreeMap<OverlayAddress, Pair>,
    encrypted_with: EncryptedWith,
    /// Whether `encrypted_with` has changed since it was last asked for.
    changed: bool,
    to_send: VecDeque<IpPacket>,
}

/// What the configuration in force says about other connectors.
#[derive(Debug)]
struct Peers {
    policy: ConnectorPolicy,
    relay: OverlayAddress,
    /// The addresses at which the signed permissions name no connector.
    unnamed: BTreeSet<OverlayAddress>,
}

impl Peers {
    /// The connector traffic with `address` is exchanged with: the one there,
    /// or the one it is behind.
    fn of(
        &self,
        pairs: &BTreeMap<OverlayAddress, Pair>,
        address: OverlayAddress,
    ) -> OverlayAddress {
        if pairs.contains_key(&address) {
            return address;
        }
        self.policy
            .reached_through(address.as_ipv4())
            .unwrap_or(address)
    }
}

impl Encryption {
    /// For the connector `connector` at `address`, proving itself with
    /// `proof`. It makes a new key, which is never written down.
    pub fn new(
        connector: ConnectorId,
        trust_domain: TrustDomain,
        address: OverlayAddress,
        proof: OwnProof,
        encrypted_with: EncryptedWith,
    ) -> Result<Self, ErrorStack> {
        Ok(Self {
            own: Own::new(connector, trust_domain, address, proof)?,
            peers: None,
            pairs: BTreeMap::new(),
            encrypted_with,
            changed: false,
            to_send: VecDeque::new(),
        })
    }

    /// Takes up a newer configuration: whom to encrypt with, and the roots
    /// they are checked against. A connector still permitted keeps its keys.
    pub fn follow(&mut self, configuration: &ConnectorConfiguration, now: Instant) {
        self.follow_policy(
            configuration.policy(),
            configuration.overlay_network().gateway(),
            configuration.trust_anchors(),
            now,
        );
    }

    fn follow_policy(
        &mut self,
        policy: &ConnectorPolicy,
        relay: OverlayAddress,
        anchors: &TrustAnchors,
        now: Instant,
    ) {
        self.own.anchors = Some(anchors.clone());
        let mut unnamed = BTreeSet::new();
        let mut kept = BTreeMap::new();
        for (address, named) in policy.peers() {
            // Permissions signed by an older `chord` do not undo what is known.
            let connector = named.or_else(|| {
                encrypted_with_at(&self.encrypted_with, address).map(|(connector, _)| connector)
            });
            let Some(connector) = connector else {
                unnamed.insert(address);
                continue;
            };
            let pair = self
                .pairs
                .remove(&address)
                .filter(|pair| pair.connector() == connector)
                .unwrap_or_else(|| {
                    let encrypted_before = self.encrypted_with.contains_key(&connector);
                    Pair::new(connector, address, encrypted_before, now)
                });
            if let Some(encrypted) = self.encrypted_with.get_mut(&connector)
                && encrypted.at != address
            {
                encrypted.at = address;
                self.changed = true;
            }
            kept.insert(address, pair);
        }
        self.pairs = kept;
        self.peers = Some(Peers {
            policy: policy.clone(),
            relay,
            unnamed,
        });
    }

    /// Proves this connector with a renewed certificate from now on, and
    /// shows it to every other. The keys in use carry on.
    pub fn prove_with(&mut self, proof: OwnProof, now: Instant) {
        self.own.proof = proof;
        for pair in self.pairs.values_mut() {
            pair.state_again(now);
        }
    }

    /// Agrees new keys with every connector, over a tunnel that is new. The
    /// keys in use belong to the two connectors and not to the relay, so they
    /// carry on until the new ones are agreed.
    pub fn start_again(&mut self, now: Instant) {
        for pair in self.pairs.values_mut() {
            pair.start_again(&self.own, now, &mut self.to_send);
        }
    }

    /// What to send in place of `packet`, which this machine's policy lets it
    /// send. `None` if it waits for a key, or may not go at all.
    pub fn seal(&mut self, packet: IpPacket, now: Instant) -> Option<IpPacket> {
        if packet.is_envelope() {
            // No operating system sets that flag, so some program wrote it.
            // Sent readable, it would be taken for what it is not.
            debug!(?packet, "not sent: it is marked as encrypted, and is not");
            return None;
        }
        let Some(peers) = &self.peers else {
            return Some(packet);
        };
        let destination = peers.of(&self.pairs, OverlayAddress::new(packet.destination()));
        match self.pairs.get_mut(&destination) {
            Some(pair) => pair.seal(packet, &self.own, now, &mut self.to_send),
            None if destination == peers.relay || peers.unnamed.contains(&destination) => {
                Some(packet)
            }
            None => {
                // The policy that let it go is newer or older than this one,
                // for the moment it takes both to be read.
                debug!(
                    ?packet,
                    "not sent: no permission is shared with whoever is there"
                );
                None
            }
        }
    }

    /// What `packet`, from the tunnel, holds for this machine, if anything.
    pub fn open(&mut self, packet: IpPacket, now: Instant) -> Option<IpPacket> {
        let source = OverlayAddress::new(packet.source());
        let Some(peers) = &self.peers else {
            return Some(packet).filter(|packet| !packet.is_envelope());
        };
        if source == peers.relay {
            // Whatever a relay says is readable and proved by nothing, so
            // no more is taken from it than it has to say.
            return Some(packet)
                .filter(|packet| !packet.is_envelope() && icmp::is_reply_or_refusal(packet));
        }
        let source = peers.of(&self.pairs, source);
        let unnamed = peers.unnamed.contains(&source);
        let Some(pair) = self.pairs.get_mut(&source) else {
            if unnamed && !packet.is_envelope() {
                return Some(packet);
            }
            debug!(
                ?packet,
                "dropped: no permission is shared with whoever sent it"
            );
            return None;
        };

        if KeyAgreement::is_in(&packet) {
            // Only from the connector itself: whatever is behind it has no
            // part in this.
            if packet.source() == source.as_ipv4() {
                pair.agree(&packet, &self.own, now, &mut self.to_send);
            }
            if !pair.may_be_readable() {
                self.remember(source);
            }
            return None;
        }
        if !packet.is_envelope() {
            if pair.may_be_readable() {
                return Some(packet);
            }
            debug!(?packet, "dropped: readable, from a connector that encrypts");
            return None;
        }
        pair.open(&packet, &self.own, &mut self.to_send)
    }

    /// Does what time asks for: hellos again, new keys, and an end to
    /// waiting. Called a few times a second.
    pub fn tick(&mut self, now: Instant) {
        for pair in self.pairs.values_mut() {
            pair.tick(&self.own, now, &mut self.to_send);
        }
    }

    /// The next packet to send that no call to [`Self::seal`] returned.
    pub fn next_to_send(&mut self) -> Option<IpPacket> {
        self.to_send.pop_front()
    }

    /// Every connector encrypted with, to be kept on disk, if that has
    /// changed since the last time this was asked.
    pub fn encrypted_with_if_changed(&mut self) -> Option<&EncryptedWith> {
        std::mem::take(&mut self.changed).then_some(&self.encrypted_with)
    }

    /// Every connector encrypted with.
    pub fn encrypted_with(&self) -> &EncryptedWith {
        &self.encrypted_with
    }

    /// Remembers for good that the connector at `address` encrypts: from its
    /// first proof, since nothing goes to it readable after that.
    fn remember(&mut self, address: OverlayAddress) {
        let Some(pair) = self.pairs.get(&address) else {
            return;
        };
        let encrypted = self
            .encrypted_with
            .entry(pair.connector())
            .or_insert_with(|| {
                self.changed = true;
                Encrypted {
                    at: address,
                    agreed: None,
                }
            });
        if encrypted.agreed.is_none() && pair.has_agreed() {
            encrypted.agreed = Some(SystemTime::now());
            self.changed = true;
        }
    }
}

#[cfg(test)]
mod tests;
