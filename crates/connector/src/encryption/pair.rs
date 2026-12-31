//! This connector and one other: who the other is, the keys they share, and
//! what waits until there are some.
//!
//! ```text
//!            a hello accepted          a session made
//!   asking ───────────────────▶ proved ─────────────▶ encrypting
//!     │                            ▲
//!     │ two seconds, no answer     │ a hello accepted, however late
//!     ▼                            │
//!   readable ──────────────────────┘
//! ```
//!
//! A pair remembered from an earlier run starts by asking too, but never
//! becomes readable: what it cannot encrypt in time it drops.
//!
//! **A hello** says which `WireGuard` key a connector uses, signed with its
//! certificate's key (`chord_common::protocol::key_agreement`). Each says the
//! time of the newest one its sender accepted, so each side knows whether its
//! own arrived. Then `WireGuard` runs as published: its library is the
//! [`Tunn`] here, and its messages travel inside ours. Everything the
//! library's own types touch is in this file.
//!
//! **Asking.** Half a second after the first hello, then twice as long each
//! time up to 30 seconds, for as long as nothing answers. A new tunnel starts
//! it over. Only the packets of the first two seconds wait: after that this
//! connector is known not to answer, and what it is sent goes readable at
//! once.
//!
//! Everything here arrives through a relay that may have altered it, so
//! nothing may panic, and nothing is believed before it is checked.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use boring::error::ErrorStack;
use bytes::{Bytes, BytesMut};
use chord_common::protocol::key_agreement::{Hello, KeyAgreement, WIREGUARD_KEY_LEN};
use chord_common::{Backoff, ConnectorId, INTERFACE_MTU, IpPacket, OverlayAddress, TrustDomain};
use chord_identity::{OwnProof, TrustAnchors, verify_peer};
use gotatun_crypto::x25519::{PublicKey, StaticSecret};
use gotatun_noise::index_table::IndexTable;
use gotatun_noise::rate_limiter::RateLimiter;
use gotatun_noise::{Tunn, TunnResult};
use gotatun_packet::{Packet, WgKind};
use tracing::{debug, info, warn};

/// How long a packet waits for a key, and how long a connector is waited for
/// before it is taken to be one that cannot encrypt.
const LONGEST_WAIT: Duration = Duration::from_secs(2);

/// The most packets waiting for one connector's key.
const MOST_WAITING: usize = 256;

/// How far apart hellos are while no answer comes: this at first, then twice
/// as far each time.
const FIRST_HELLOS_APART: Duration = Duration::from_millis(500);
const HELLOS_AT_MOST_APART: Duration = Duration::from_secs(30);

/// Checking a hello costs two signatures, so a flood of them is not checked.
/// Two connectors starting at once need three each.
const MOST_HELLOS_CHECKED_A_SECOND: u32 = 5;

/// `WireGuard`'s messages checked in a second before their sender has to show
/// that it can receive an answer.
const HANDSHAKES_A_SECOND: u64 = 20;

/// What `WireGuard` rounds a packet up to before it encrypts it, so that its
/// exact length does not show.
const PADDED_TO: usize = 16;

/// What this connector shows every other: who it is, and the key it made
/// when it started.
pub(super) struct Own {
    connector: ConnectorId,
    trust_domain: TrustDomain,
    address: OverlayAddress,
    pub(super) proof: OwnProof,
    /// The roots another connector's certificate must lead to. `None` until
    /// a configuration has given them.
    pub(super) anchors: Option<TrustAnchors>,
    secret: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
}

impl std::fmt::Debug for Own {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private keys never appear in a log line.
        f.debug_struct("Own")
            .field("connector", &self.connector)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl Own {
    pub(super) fn new(
        connector: ConnectorId,
        trust_domain: TrustDomain,
        address: OverlayAddress,
        proof: OwnProof,
    ) -> Result<Self, ErrorStack> {
        let mut secret = [0; WIREGUARD_KEY_LEN];
        boring::rand::rand_bytes(&mut secret)?;
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret);
        Ok(Self {
            connector,
            trust_domain,
            address,
            proof,
            anchors: None,
            limiter: Arc::new(RateLimiter::new(&public, HANDSHAKES_A_SECOND)),
            secret,
            public,
        })
    }
}

/// When to ask the other connector again, until it answers.
#[derive(Debug)]
struct Asking {
    next: Instant,
    apart: Backoff,
}

impl Asking {
    fn from(now: Instant) -> Self {
        Self {
            next: now,
            apart: Backoff::new(FIRST_HELLOS_APART, HELLOS_AT_MOST_APART),
        }
    }

    /// Whether it is time to ask. If so, the next time is put off.
    fn is_due(&mut self, now: Instant) -> bool {
        let due = self.next <= now;
        if due {
            self.next = now + self.apart.next_delay();
        }
        due
    }
}

/// The other connector, once it has proved which one it is.
struct Proved {
    key: [u8; WIREGUARD_KEY_LEN],
    /// When the certificate that proved it ends, and so must this.
    until: SystemTime,
    tunn: Tunn,
    /// Whether it has shown that it knows this connector's key too. Then it
    /// also sends nothing readable, and not before.
    agreed: bool,
}

impl Proved {
    fn has_a_session(&self) -> bool {
        self.tunn.time_since_last_handshake().is_some()
    }
}

/// This connector and one other.
pub(super) struct Pair {
    connector: ConnectorId,
    address: OverlayAddress,
    /// Whether the other has proved itself here, now or in an earlier run, so
    /// that nothing goes readable.
    only_encrypted: bool,
    /// When this connector stated its key to the other, in milliseconds since
    /// 1970: the `time` of its hellos.
    stated: u64,
    /// The `time` of the newest hello accepted from the other.
    newest_seen: u64,
    /// `None` once the other has said that the newest statement arrived.
    asking: Option<Asking>,
    proved: Option<Proved>,
    /// Since when the other has been waited for.
    waiting_since: Instant,
    /// Whether the wait has once been long enough to say it cannot encrypt.
    /// It stays said, so nothing waits for this connector a second time.
    never_answered: bool,
    waiting: VecDeque<(Instant, IpPacket)>,
    /// Whether the log has said that packets are being dropped.
    said_dropping: bool,
    checked: ThisSecond,
}

impl std::fmt::Debug for Pair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pair")
            .field("connector", &self.connector)
            .field("address", &self.address)
            .field("only_encrypted", &self.only_encrypted)
            .field("proved", &self.proved.is_some())
            .finish_non_exhaustive()
    }
}

impl Pair {
    /// With the connector `connector` at `address`. `encrypted_before` says
    /// that the two have encrypted in an earlier run.
    pub(super) fn new(
        connector: ConnectorId,
        address: OverlayAddress,
        encrypted_before: bool,
        now: Instant,
    ) -> Self {
        Self {
            connector,
            address,
            only_encrypted: encrypted_before,
            stated: milliseconds_since_1970(),
            newest_seen: 0,
            asking: Some(Asking::from(now)),
            proved: None,
            waiting_since: now,
            never_answered: false,
            waiting: VecDeque::new(),
            said_dropping: false,
            checked: ThisSecond::default(),
        }
    }

    pub(super) fn connector(&self) -> ConnectorId {
        self.connector
    }

    pub(super) fn may_be_readable(&self) -> bool {
        !self.only_encrypted
    }

    pub(super) fn has_agreed(&self) -> bool {
        self.proved.as_ref().is_some_and(|proved| proved.agreed)
    }

    /// States the key again, later than before, because the certificate that
    /// proves it is a new one.
    pub(super) fn state_again(&mut self, now: Instant) {
        self.stated = milliseconds_since_1970().max(self.stated.saturating_add(1));
        self.asking = Some(Asking::from(now));
    }

    /// Agrees keys again over a new tunnel, using what there is meanwhile.
    pub(super) fn start_again(&mut self, own: &Own, now: Instant, send: &mut VecDeque<IpPacket>) {
        self.asking = Some(Asking::from(now));
        self.waiting_since = now;
        self.start_a_session(true, own, send);
    }

    /// See [`Encryption::seal`](super::Encryption::seal).
    pub(super) fn seal(
        &mut self,
        packet: IpPacket,
        own: &Own,
        now: Instant,
        send: &mut VecDeque<IpPacket>,
    ) -> Option<IpPacket> {
        if self.never_answered && !self.only_encrypted {
            return Some(packet);
        }
        // What waits goes first, and none does while there is a session:
        // whatever makes one sends what waits.
        if self.waiting.is_empty()
            && let Some(proved) = &mut self.proved
        {
            match seal_now(&mut proved.tunn, &packet) {
                Sealed::Envelope(envelope) => return Some(envelope),
                Sealed::Refused => return None,
                Sealed::NoSession => {}
            }
        }
        self.start_a_session(false, own, send);
        if self.waiting.len() < MOST_WAITING {
            self.waiting.push_back((now, packet));
        }
        None
    }

    /// The packet in `envelope`, if the other connector sealed it and nobody
    /// has altered any of it since.
    pub(super) fn open(
        &mut self,
        envelope: &IpPacket,
        own: &Own,
        send: &mut VecDeque<IpPacket>,
    ) -> Option<IpPacket> {
        let proved = self.proved.as_mut()?;
        let sealed = Packet::from_bytes(BytesMut::from(envelope.sealed_packet()));
        let Ok(WgKind::Data(sealed)) = sealed.try_into_wg() else {
            debug!(?envelope, "dropped: what is inside is not a sealed packet");
            return None;
        };
        let mut opened = match proved.tunn.handle_incoming_packet(WgKind::Data(sealed)) {
            TunnResult::WriteToTunnel(opened) => opened,
            other => {
                debug!(?envelope, reason = ?other, "dropped: it does not open");
                return None;
            }
        };
        self.note_a_session(own, send);
        let inside = IpPacket::parse_padded(std::mem::take(opened.buf_mut()).freeze()).ok()?;
        if inside.is_envelope() || !envelope.is_envelope_of(&inside) {
            debug!(
                ?envelope,
                "dropped: its readable part is not that of the packet inside"
            );
            return None;
        }
        Some(inside)
    }

    /// Takes a message about keys from the other connector's address.
    pub(super) fn agree(
        &mut self,
        packet: &IpPacket,
        own: &Own,
        now: Instant,
        send: &mut VecDeque<IpPacket>,
    ) {
        match KeyAgreement::decode(packet.payload()) {
            Ok(KeyAgreement::Hello(hello)) => self.accept_hello(&hello, own, now, send),
            Ok(KeyAgreement::WireGuard(message)) => self.accept_message(&message, own, send),
            Err(error) => {
                debug!(connector = %self.connector, %error, "dropped a message about keys");
            }
        }
    }

    fn accept_hello(
        &mut self,
        hello: &Hello,
        own: &Own,
        now: Instant,
        send: &mut VecDeque<IpPacket>,
    ) {
        if !self.checked.has_room(now) {
            return;
        }
        let until = match self.check(hello, own) {
            Ok(until) => until,
            Err(reason) => {
                warn!(connector = %self.connector, address = %self.address, %reason,
                    "refused a connector's proof of who it is");
                return;
            }
        };

        // One recorded earlier changes nothing, whoever sends it now. If it is
        // the connector itself, whose clock has gone back, the answer tells it
        // what time to state.
        if hello.time < self.newest_seen {
            if hello.asks {
                self.answer(own, send);
            }
            return;
        }
        // The other has accepted a later statement than this one, so this
        // machine's clock has gone back since. State it later than that.
        if hello.newest_seen > self.stated {
            self.stated = hello.newest_seen.saturating_add(1);
            self.asking = Some(Asking::from(now));
        }
        let mine_arrived = hello.newest_seen == self.stated;
        if mine_arrived {
            self.asking = None;
        }

        self.take_up(hello, until, own);
        if mine_arrived {
            self.start_a_session(false, own, send);
        }
        if hello.asks {
            self.answer(own, send);
        }
    }

    /// Checks who made `hello`, and returns until when it can be relied on.
    fn check(&self, hello: &Hello, own: &Own) -> Result<SystemTime, String> {
        let anchors = own
            .anchors
            .as_ref()
            .ok_or("no configuration has given the roots to check it against")?;
        let peer = verify_peer(
            &hello.certificates,
            anchors,
            &own.trust_domain,
            self.connector,
        )
        .map_err(|refusal| refusal.to_string())?;
        let signed = hello.signed_bytes(self.connector, own.connector);
        if !peer.has_signed(&signed, &hello.signature) {
            return Err("the certificate it shows is not what signed it".to_owned());
        }
        let ends = u64::try_from(peer.not_after_unix).unwrap_or(0);
        Ok(UNIX_EPOCH + Duration::from_secs(ends))
    }

    /// Uses the key a checked hello states from now on.
    fn take_up(&mut self, hello: &Hello, until: SystemTime, own: &Own) {
        self.newest_seen = hello.time;
        if !self.only_encrypted {
            info!(connector = %self.connector, address = %self.address,
                "this connector can encrypt; nothing goes to it readable from now on");
        }
        self.only_encrypted = true;
        match &mut self.proved {
            Some(proved) if proved.key == hello.key => proved.until = until,
            _ => {
                self.proved = Some(Proved {
                    key: hello.key,
                    until,
                    tunn: Tunn::new(
                        own.secret.clone(),
                        PublicKey::from(hello.key),
                        None,
                        None,
                        IndexTable::from_os_rng(),
                        Arc::clone(&own.limiter),
                    ),
                    agreed: false,
                });
            }
        }
    }

    /// Tells the other connector that its hello arrived, and states this
    /// one's key to it.
    fn answer(&self, own: &Own, send: &mut VecDeque<IpPacket>) {
        self.send_hello(false, own, send);
    }

    fn send_hello(&self, asks: bool, own: &Own, send: &mut VecDeque<IpPacket>) {
        let mut hello = Hello {
            time: self.stated,
            newest_seen: self.newest_seen,
            asks,
            key: *own.public.as_bytes(),
            signature: Bytes::new(),
            certificates: own
                .proof
                .certificates()
                .iter()
                .map(|der| Bytes::copy_from_slice(der))
                .collect(),
        };
        match own
            .proof
            .sign(&hello.signed_bytes(own.connector, self.connector))
        {
            Ok(signature) => hello.signature = Bytes::from(signature),
            Err(error) => {
                warn!(%error, "cannot sign a proof of which connector this is");
                return;
            }
        }
        self.send_message(&KeyAgreement::Hello(hello), own, send);
    }

    fn send_message(&self, message: &KeyAgreement, own: &Own, send: &mut VecDeque<IpPacket>) {
        match message.between(own.address.as_ipv4(), self.address.as_ipv4()) {
            Ok(packet) => send.push_back(packet),
            Err(error) => {
                warn!(connector = %self.connector, %error, "cannot send a message about keys");
            }
        }
    }

    fn send_wireguard(&self, message: WgKind, own: &Own, send: &mut VecDeque<IpPacket>) {
        let message = Bytes::copy_from_slice(Packet::from(message).as_ref());
        self.send_message(&KeyAgreement::WireGuard(message), own, send);
    }

    /// Asks for a session, unless there is one or one is being made. With
    /// `another`, asks for a new one whatever there is.
    fn start_a_session(&mut self, another: bool, own: &Own, send: &mut VecDeque<IpPacket>) {
        let Some(proved) = &mut self.proved else {
            return;
        };
        if proved.has_a_session() && !another {
            return;
        }
        if let Some(start) = proved.tunn.format_handshake_initiation(another) {
            self.send_wireguard(start.into(), own, send);
        }
    }

    /// Takes one of `WireGuard`'s own messages.
    fn accept_message(&mut self, message: &Bytes, own: &Own, send: &mut VecDeque<IpPacket>) {
        let Some(proved) = &mut self.proved else {
            return;
        };
        let from = SocketAddr::from((self.address.as_ipv4(), 0));
        let message = Packet::from_bytes(BytesMut::from(message.as_ref()));
        let checked = match own.limiter.verify_packet(from, message) {
            Ok(checked) => checked,
            Err(TunnResult::WriteToNetwork(reply)) => {
                self.send_wireguard(reply, own, send);
                return;
            }
            Err(refused) => {
                debug!(connector = %self.connector, reason = ?refused, "dropped a message about keys");
                return;
            }
        };
        let is_a_start = matches!(checked, WgKind::HandshakeInit(_));
        match proved.tunn.handle_incoming_packet(checked) {
            TunnResult::WriteToNetwork(reply) => {
                proved.agreed = true;
                self.send_wireguard(reply, own, send);
                // A start may be one the relay recorded and repeats, so it
                // is no sign that the other is there. It has still made a
                // session, and what waits must not wait for more than that:
                // the message that would say more can be lost.
                if is_a_start {
                    self.send_what_waits(own, send);
                } else {
                    self.note_a_session(own, send);
                }
            }
            // Empty, as it always is here: a packet travels in an envelope,
            // where its readable part can be held against it.
            TunnResult::WriteToTunnel(_) => self.note_a_session(own, send),
            TunnResult::Done => {}
            TunnResult::Err(error) => {
                debug!(connector = %self.connector, ?error, "dropped a message about keys");
            }
        }
    }

    /// Notes that the other connector holds the same keys, and sends what was
    /// waiting for them.
    fn note_a_session(&mut self, own: &Own, send: &mut VecDeque<IpPacket>) {
        if self.said_dropping {
            info!(connector = %self.connector, address = %self.address, "encrypting again");
            self.said_dropping = false;
        }
        self.send_what_waits(own, send);
    }

    fn send_what_waits(&mut self, own: &Own, send: &mut VecDeque<IpPacket>) {
        let Some(proved) = &mut self.proved else {
            return;
        };
        while let Some((since, packet)) = self.waiting.pop_front() {
            match seal_now(&mut proved.tunn, &packet) {
                Sealed::Envelope(envelope) => send.push_back(envelope),
                Sealed::Refused => {}
                Sealed::NoSession => {
                    self.waiting.push_front((since, packet));
                    self.start_a_session(false, own, send);
                    return;
                }
            }
        }
    }

    /// See [`Encryption::tick`](super::Encryption::tick).
    pub(super) fn tick(&mut self, own: &Own, now: Instant, send: &mut VecDeque<IpPacket>) {
        if self
            .proved
            .as_ref()
            .is_some_and(|proved| proved.until <= SystemTime::now())
        {
            info!(connector = %self.connector, "the certificate this connector proved itself with has ended, and so do its keys");
            self.proved = None;
            self.asking = Some(Asking::from(now));
        }
        if self
            .asking
            .as_mut()
            .is_some_and(|asking| asking.is_due(now))
        {
            self.send_hello(true, own, send);
        }
        if let Some(proved) = &mut self.proved
            && let Ok(Some(message)) = proved.tunn.update_timers()
        {
            self.send_wireguard(message, own, send);
        }
        self.stop_waiting(now, send);
    }

    /// Ends the wait of packets that have waited long enough: readable, to a
    /// connector that has never answered, and dropped to any other.
    fn stop_waiting(&mut self, now: Instant, send: &mut VecDeque<IpPacket>) {
        let long_enough = |since| now.saturating_duration_since(since) >= LONGEST_WAIT;
        if self.may_be_readable() {
            if !long_enough(self.waiting_since) {
                return;
            }
            if !self.never_answered {
                self.never_answered = true;
                info!(connector = %self.connector, address = %self.address,
                    "this connector has not answered, so what it is sent is not encrypted; it may not be connected, or may be too old to encrypt");
            }
            send.extend(self.waiting.drain(..).map(|(_, packet)| packet));
            return;
        }
        let before = self.waiting.len();
        self.waiting.retain(|(since, _)| !long_enough(*since));
        if self.waiting.len() < before && !self.said_dropping {
            self.said_dropping = true;
            warn!(connector = %self.connector, address = %self.address,
                "dropping what is sent to this connector: it encrypts, there is no key in use with it, and it is not answering");
        }
    }
}

/// What became of a packet to be sealed.
enum Sealed {
    Envelope(IpPacket),
    NoSession,
    /// It is not one a relay would carry.
    Refused,
}

fn seal_now(tunn: &mut Tunn, packet: &IpPacket) -> Sealed {
    let bytes = packet.as_bytes();
    let padded = bytes
        .len()
        .next_multiple_of(PADDED_TO)
        .min(INTERFACE_MTU)
        .max(bytes.len());
    let mut to_seal = BytesMut::with_capacity(padded + chord_common::SEALING_OVERHEAD);
    to_seal.extend_from_slice(bytes);
    to_seal.resize(padded, 0);
    let Ok(sealed) = tunn.encapsulate_with_session(Packet::from_bytes(to_seal)) else {
        return Sealed::NoSession;
    };
    match packet.envelope(sealed.into_bytes().as_ref()) {
        Ok(envelope) => Sealed::Envelope(envelope),
        Err(error) => {
            debug!(?packet, %error, "not sent: it cannot be sealed");
            Sealed::Refused
        }
    }
}

/// How many hellos have been checked in the second now passing.
#[derive(Debug, Default)]
struct ThisSecond {
    began: Option<Instant>,
    checked: u32,
}

impl ThisSecond {
    fn has_room(&mut self, now: Instant) -> bool {
        let still_passing = self
            .began
            .is_some_and(|began| now.saturating_duration_since(began) < Duration::from_secs(1));
        if !still_passing {
            self.began = Some(now);
            self.checked = 0;
        }
        self.checked += 1;
        self.checked <= MOST_HELLOS_CHECKED_A_SECOND
    }
}

fn milliseconds_since_1970() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or_default()
}

#[cfg(test)]
impl Pair {
    pub(super) fn states_the_time(&mut self, time: u64) {
        self.stated = time;
    }
}
