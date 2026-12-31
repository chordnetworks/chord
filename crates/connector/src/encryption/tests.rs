//! Two connectors with nothing between them but the packets each test
//! carries, drops, repeats or alters.

use std::net::Ipv4Addr;
use std::time::Duration;

use bytes::Bytes;
use chord_ca::{DevPki, DevPkiOptions, pki_files};
use chord_common::protocol::key_agreement::{Hello, KEY_AGREEMENT_PROTOCOL};
use chord_common::{Grant, GrantProtocol, IpProtocol, icmp};

use super::*;

const WEB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 2);
const DB: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 3);
const RELAY: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 1);
/// A host behind db.
const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);
const PHRASE: &[u8] = b"the phrase nobody in between may read";

const A_TICK: Duration = Duration::from_millis(250);

fn web_id() -> ConnectorId {
    ConnectorId::parse("00000000-0000-4000-8000-00000000000a").unwrap()
}

fn db_id() -> ConnectorId {
    ConnectorId::parse("00000000-0000-4000-8000-00000000000b").unwrap()
}

fn development() -> TrustDomain {
    TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
}

/// web, which may reach db and a host behind it, and db.
struct Two {
    pki: DevPki,
    now: Instant,
    web: Encryption,
    db: Encryption,
}

impl Two {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("chord-encryption-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let options = DevPkiOptions {
            trust_domain: development(),
            server_names: vec!["localhost".to_owned()],
            server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
        };
        let pki = DevPki::create(&dir, &options).unwrap();
        let now = Instant::now();
        let web = started(&pki, web_id(), EncryptedWith::new(), now);
        let db = started(&pki, db_id(), EncryptedWith::new(), now);
        Self { pki, now, web, db }
    }

    /// Ticks both and carries everything either has to send, until neither
    /// has more. Returns what the relay in between saw.
    fn settle(&mut self) -> Vec<IpPacket> {
        self.web.tick(self.now);
        self.db.tick(self.now);
        let mut seen = Vec::new();
        loop {
            let from_web = everything_from(&mut self.web);
            let from_db = everything_from(&mut self.db);
            if from_web.is_empty() && from_db.is_empty() {
                return seen;
            }
            for packet in from_web {
                seen.push(packet.clone());
                assert_eq!(self.db.open(packet, self.now), None);
            }
            for packet in from_db {
                seen.push(packet.clone());
                assert_eq!(self.web.open(packet, self.now), None);
            }
        }
    }

    fn agreed(name: &str) -> Self {
        let mut two = Self::new(name);
        two.settle();
        two
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
    }
}

/// The connector `connector` as it is when its process starts, with the
/// permissions between web and db in force.
fn started(
    pki: &DevPki,
    connector: ConnectorId,
    encrypted_with: EncryptedWith,
    now: Instant,
) -> Encryption {
    let address = if connector == web_id() { WEB } else { DB };
    let mut encryption = Encryption::new(
        connector,
        development(),
        OverlayAddress::new(address),
        proof(pki, connector),
        encrypted_with,
    )
    .unwrap();
    follow(&mut encryption, pki, connector, true, now);
    encryption
}

fn proof(pki: &DevPki, connector: ConnectorId) -> OwnProof {
    let identity = pki
        .identity_lasting(connector, Duration::from_secs(60 * 60))
        .unwrap();
    OwnProof::from_pem(
        identity.private_key_pem.as_bytes(),
        identity.certificate_pem.as_bytes(),
    )
    .unwrap()
}

/// Gives `connector` the permissions between web and db, which say which
/// connector is where if they are `naming` them.
fn follow(
    encryption: &mut Encryption,
    pki: &DevPki,
    connector: ConnectorId,
    naming: bool,
    now: Instant,
) {
    let is_web = connector == web_id();
    let (address, other) = if is_web {
        (DB, db_id())
    } else {
        (WEB, web_id())
    };
    let address = OverlayAddress::new(address);
    let grants = [
        Grant::new(address, GrantProtocol::Any, vec![]).unwrap(),
        Grant::behind(
            address,
            "10.0.5.0/24".parse().unwrap(),
            GrantProtocol::Any,
            vec![],
        )
        .unwrap(),
    ]
    .map(|grant| {
        if naming {
            grant.with_connector(other)
        } else {
            grant
        }
    })
    .to_vec();
    let policy = if is_web {
        ConnectorPolicy::new(grants, vec![])
    } else {
        ConnectorPolicy::new(vec![], grants)
    };
    let root = std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap();
    let anchors = TrustAnchors::from_pem(&root).unwrap();
    encryption.follow_policy(&policy, OverlayAddress::new(RELAY), &anchors, now);
}

fn everything_from(encryption: &mut Encryption) -> Vec<IpPacket> {
    std::iter::from_fn(|| encryption.next_to_send()).collect()
}

fn hellos_in(packets: &[IpPacket]) -> Vec<Hello> {
    packets
        .iter()
        .filter(|packet| KeyAgreement::is_in(packet))
        .filter_map(|packet| match KeyAgreement::decode(packet.payload()) {
            Ok(KeyAgreement::Hello(hello)) => Some(hello),
            _ => None,
        })
        .collect()
}

/// A packet of every kind the relay treats differently, holding the phrase:
/// TCP, UDP, a ping, another protocol, and a later piece of a split packet.
fn one_of_each(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<IpPacket> {
    let with_header = |header: &[u8]| [header, PHRASE].concat();
    let between = |protocol, transport: &[u8]| {
        IpPacket::between(source, destination, protocol, transport).unwrap()
    };
    let mut tcp = [0; 20];
    tcp[..4].copy_from_slice(&[0x9c, 0x40, 0x15, 0x38]);
    tcp[12] = 0x50;
    let mut udp = [0; 8];
    udp[..4].copy_from_slice(&[0x9c, 0x40, 0x00, 0x35]);
    let whole = between(IpProtocol::Udp, &with_header(&udp));
    let mut later_piece = whole.as_bytes().to_vec();
    later_piece[6..8].copy_from_slice(&[0x00, 0xb9]);
    vec![
        between(IpProtocol::Tcp, &with_header(&tcp)),
        whole,
        icmp::echo_request(source, destination, 7, 1, PHRASE),
        between(IpProtocol::Other(132), PHRASE),
        between(KEY_AGREEMENT_PROTOCOL, PHRASE),
        IpPacket::parse(Bytes::from(later_piece)).unwrap(),
    ]
}

fn holds_the_phrase(packet: &IpPacket) -> bool {
    packet
        .as_bytes()
        .windows(PHRASE.len())
        .any(|window| window == PHRASE)
}

/// `packet` with one byte changed.
fn altered(packet: &IpPacket, at: usize) -> IpPacket {
    let mut bytes = packet.as_bytes().to_vec();
    bytes[at] ^= 0x01;
    IpPacket::parse(Bytes::from(bytes)).unwrap()
}

#[test]
fn two_connectors_encrypt_and_the_contents_are_not_in_what_was_sent() {
    let mut two = Two::new("encrypt");
    // Sent before there is any key: it waits, and is not lost.
    let first = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    assert_eq!(two.web.seal(first.clone(), two.now), None);

    let mut arrived = Vec::new();
    two.web.tick(two.now);
    two.db.tick(two.now);
    for _ in 0..5 {
        for packet in everything_from(&mut two.web) {
            assert!(!holds_the_phrase(&packet));
            arrived.extend(two.db.open(packet, two.now));
        }
        for packet in everything_from(&mut two.db) {
            assert_eq!(two.web.open(packet, two.now), None);
        }
    }
    assert_eq!(arrived, [first]);

    // Every kind of packet, both ways, to and from db and the host behind it.
    for other in [DB, HOST] {
        for packet in one_of_each(WEB, other) {
            let sent = two.web.seal(packet.clone(), two.now).unwrap();
            assert!(sent.is_envelope() && !holds_the_phrase(&sent), "{sent:?}");
            assert_eq!(two.db.open(sent, two.now), Some(packet));
        }
        for packet in one_of_each(other, WEB) {
            let sent = two.db.seal(packet.clone(), two.now).unwrap();
            assert!(sent.is_envelope() && !holds_the_phrase(&sent), "{sent:?}");
            assert_eq!(two.web.open(sent, two.now), Some(packet));
        }
    }

    // Each has the other to remember, once.
    let remembered = two.web.encrypted_with_if_changed().unwrap();
    assert_eq!(remembered[&db_id()].at, OverlayAddress::new(DB));
    assert_eq!(two.web.encrypted_with_if_changed(), None);
    assert!(two.db.encrypted_with_if_changed().is_some());

    // Nothing more is said once both have heard.
    two.pass(Duration::from_secs(3));
    assert_eq!(two.settle(), []);
}

/// The relay's own address is as it always was, both ways.
#[test]
fn what_the_relay_itself_says_is_readable() {
    let mut two = Two::agreed("relay");
    let ping = icmp::echo_request(WEB, RELAY, 7, 1, b"relay?");
    assert_eq!(two.web.seal(ping.clone(), two.now), Some(ping.clone()));
    let reply = icmp::echo_reply(&ping).unwrap();
    assert_eq!(two.web.open(reply.clone(), two.now), Some(reply));
}

#[test]
fn a_restarted_connector_is_talked_to_again() {
    let mut two = Two::agreed("restart");
    let kept = two.db.encrypted_with_if_changed().cloned().unwrap();
    two.pass(Duration::from_secs(60));
    two.db = started(&two.pki, db_id(), kept, two.now);

    // What web sends with the old key is lost; the hello from db mends it.
    let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now), None);
    two.settle();
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now).as_ref(), Some(&ping));
    let reply = icmp::echo_reply(&ping).unwrap();
    let sent = two.db.seal(reply.clone(), two.now).unwrap();
    assert_eq!(two.web.open(sent, two.now), Some(reply));
}

/// Every one of the messages that agree keys is lost once, and packets
/// arrive in any order, some never and some twice.
#[test]
fn lost_and_reordered_packets_do_not_stop_the_rest() {
    for lost in 0..6 {
        let mut two = Two::new(&format!("lost-{lost}"));
        let mut carried = 0;
        for _ in 0..8 {
            two.web.tick(two.now);
            two.db.tick(two.now);
            for _ in 0..5 {
                for packet in everything_from(&mut two.web) {
                    if carried != lost {
                        assert_eq!(two.db.open(packet, two.now), None);
                    }
                    carried += 1;
                }
                for packet in everything_from(&mut two.db) {
                    if carried != lost {
                        assert_eq!(two.web.open(packet, two.now), None);
                    }
                    carried += 1;
                }
            }
            two.pass(A_TICK);
        }
        let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
        let sent = two.web.seal(ping.clone(), two.now);
        assert!(sent.is_some(), "with message {lost} lost");
        assert_eq!(two.db.open(sent.unwrap(), two.now), Some(ping));
    }

    let mut two = Two::agreed("reordered");
    let pings: Vec<IpPacket> = (0..5)
        .map(|sequence| icmp::echo_request(WEB, DB, 7, sequence, PHRASE))
        .collect();
    let sent: Vec<IpPacket> = pings
        .iter()
        .map(|ping| two.web.seal(ping.clone(), two.now).unwrap())
        .collect();
    let mut open = |which: usize| two.db.open(sent[which].clone(), two.now);
    for which in [4, 0, 2, 1] {
        assert_eq!(open(which).as_ref(), Some(&pings[which]));
    }
    assert_eq!(open(2), None, "the same one again");
}

/// The relay may read a header, and cannot change what it says.
#[test]
fn a_changed_header_is_refused() {
    let mut two = Two::agreed("changed");
    for packet in one_of_each(WEB, DB) {
        let readable = two.web.seal(packet.clone(), two.now).unwrap();
        let sealed_from = readable.len() - readable.sealed_packet().len();
        // Not the version, the lengths or the mark, whose change makes it no
        // packet or no envelope at all.
        for at in (1..sealed_from).filter(|at| ![2, 3].contains(at)) {
            let sent = two.web.seal(packet.clone(), two.now).unwrap();
            assert_eq!(two.db.open(altered(&sent, at), two.now), None, "byte {at}");
        }
        let sent = two.web.seal(packet, two.now).unwrap();
        assert_eq!(two.db.open(altered(&sent, sent.len() - 1), two.now), None);
    }
}

/// Neither is ever taken for the other, whatever the protocol.
#[test]
fn an_envelope_and_a_readable_packet_are_never_mistaken_for_each_other() {
    let mut two = Two::agreed("mistaken");
    for packet in one_of_each(WEB, DB) {
        let envelope = two.web.seal(packet.clone(), two.now).unwrap();
        assert!(envelope.is_envelope() && !packet.is_envelope());

        // An envelope db cannot open is not handed to its machine: not from
        // a connector it has no key for, nor before any configuration.
        let mut stranger = started(&two.pki, db_id(), EncryptedWith::new(), two.now);
        assert_eq!(stranger.open(envelope.clone(), two.now), None);
        follow(&mut stranger, &two.pki, db_id(), false, two.now);
        assert_eq!(stranger.open(envelope.clone(), two.now), None);
        stranger.peers = None;
        assert_eq!(stranger.open(envelope.clone(), two.now), None);

        // Nor is one with its mark taken off, or a program's own packet with
        // the mark put on. The mark is in the byte that holds the flags.
        let mut bytes = envelope.as_bytes().to_vec();
        bytes[6] = packet.as_bytes()[6];
        let unmarked = IpPacket::parse(Bytes::from(bytes)).unwrap();
        assert_eq!(two.db.open(unmarked, two.now), None);
        let mut bytes = packet.as_bytes().to_vec();
        bytes[6] = envelope.as_bytes()[6];
        let marked = IpPacket::parse(Bytes::from(bytes)).unwrap();
        assert_eq!(two.web.seal(marked, two.now), None);
    }
}

/// An older connector, or one that is not there: only the first packets wait.
#[test]
fn a_connector_that_never_answers_is_talked_to_readable() {
    let mut two = Two::new("never");
    let ping = |sequence| icmp::echo_request(WEB, DB, 7, sequence, PHRASE);
    assert_eq!(two.web.seal(ping(1), two.now), None);
    let mut hellos = Vec::new();
    for _ in 0..8 {
        two.web.tick(two.now);
        let sent = everything_from(&mut two.web);
        assert!(sent.iter().all(KeyAgreement::is_in), "only hellos yet");
        hellos.extend(hellos_in(&sent));
        two.pass(A_TICK);
    }
    assert_eq!(hellos.len(), 3, "at once, and after 0.5 and 1.5 seconds");
    assert!(hellos.iter().all(|hello| hello.asks));

    two.web.tick(two.now);
    let sent = everything_from(&mut two.web);
    assert!(sent.contains(&ping(1)), "readable, once it has waited");
    assert_eq!(two.web.seal(ping(2), two.now), Some(ping(2)), "at once");
    let reply = icmp::echo_reply(&ping(2)).unwrap();
    assert_eq!(two.web.open(reply.clone(), two.now), Some(reply));
    assert_eq!(two.web.encrypted_with_if_changed(), None);

    // A new tunnel asks again, and makes nobody wait again. However long
    // nothing answers, it is asked at least every 30 seconds.
    two.web.start_again(two.now);
    assert_eq!(two.web.seal(ping(3), two.now), Some(ping(3)));
    for _ in 0..10 {
        two.web.tick(two.now);
        assert_eq!(hellos_in(&everything_from(&mut two.web)).len(), 1);
        two.pass(Duration::from_secs(30));
    }

    // It is updated, and says so itself.
    two.pass(Duration::from_secs(60 * 60));
    two.settle();
    assert!(two.web.seal(ping(4), two.now).unwrap().is_envelope());
}

#[test]
fn a_pair_that_has_encrypted_never_sends_or_accepts_readable() {
    let mut two = Two::agreed("never-back");
    let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    let from_db = icmp::echo_request(DB, WEB, 7, 1, PHRASE);
    let kept = two.web.encrypted_with_if_changed().cloned().unwrap();
    assert_eq!(two.web.open(from_db.clone(), two.now), None);

    // web restarts, and db is now an older connector that never answers.
    two.web = started(&two.pki, web_id(), kept, two.now);
    for _ in 0..100 {
        assert_eq!(two.web.seal(ping.clone(), two.now), None);
        assert_eq!(two.web.open(from_db.clone(), two.now), None);
        two.web.tick(two.now);
        let sent = everything_from(&mut two.web);
        assert!(sent.iter().all(KeyAgreement::is_in));
        two.pass(A_TICK);
    }

    // Nor do permissions that stop saying who is there undo it.
    follow(&mut two.web, &two.pki, web_id(), false, two.now);
    assert_eq!(two.web.seal(ping.clone(), two.now), None);
    assert_eq!(two.web.open(from_db, two.now), None);

    // It is back, and asked within 30 seconds. What waited too long was
    // dropped.
    two.pass(Duration::from_secs(30));
    two.settle();
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now), Some(ping));
}

/// Permissions signed by an older `chord` give an address and no connector,
/// so there is nobody to hold a proof against.
#[test]
fn a_connector_the_permissions_do_not_name_is_talked_to_readable() {
    let mut two = Two::new("unnamed");
    follow(&mut two.web, &two.pki, web_id(), false, two.now);
    let ping = icmp::echo_request(WEB, HOST, 7, 1, PHRASE);
    assert_eq!(two.web.seal(ping.clone(), two.now), Some(ping.clone()));
    let reply = icmp::echo_reply(&ping).unwrap();
    assert_eq!(two.web.open(reply.clone(), two.now), Some(reply));
    two.web.tick(two.now);
    assert_eq!(everything_from(&mut two.web), []);

    let from_nobody = icmp::echo_request(Ipv4Addr::new(100, 96, 0, 9), WEB, 7, 1, PHRASE);
    assert_eq!(two.web.open(from_nobody, two.now), None);
}

/// What a relay recorded and sends again later is of no use to it.
#[test]
fn an_older_hello_does_not_replace_a_newer_one() {
    let mut two = Two::new("older");
    let seen = two.settle();
    let recorded: Vec<IpPacket> = seen
        .into_iter()
        .filter(|packet| packet.source() == DB)
        .collect();
    assert_ne!(hellos_in(&recorded), []);

    // db restarts, with a new key.
    std::thread::sleep(Duration::from_millis(5));
    two.db = started(&two.pki, db_id(), EncryptedWith::new(), two.now);
    two.pass(Duration::from_secs(5));
    two.settle();

    for packet in recorded {
        assert_eq!(two.web.open(packet, two.now), None);
    }
    everything_from(&mut two.web);
    let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now), Some(ping));
}

/// A clock that has gone back states a time the other has already passed,
/// and is told so.
#[test]
fn a_connector_whose_clock_went_back_is_still_heard() {
    let mut two = Two::new("clock");
    let pair = two.db.pairs.values_mut().next().unwrap();
    pair.states_the_time(u64::MAX / 2);
    two.settle();
    two.db = started(&two.pki, db_id(), EncryptedWith::new(), two.now);
    for _ in 0..8 {
        two.settle();
        two.pass(A_TICK);
    }
    let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now), Some(ping));
}

/// Another connector's certificate proves nothing at db's address, however
/// good it is.
#[test]
fn another_connectors_proof_is_refused() {
    let mut two = Two::new("another");
    let mut impostor = Encryption::new(
        db_id(),
        development(),
        OverlayAddress::new(DB),
        proof(&two.pki, web_id()),
        EncryptedWith::new(),
    )
    .unwrap();
    follow(&mut impostor, &two.pki, db_id(), true, two.now);
    two.db = impostor;
    two.settle();
    two.pass(Duration::from_secs(2));
    two.settle();
    assert_eq!(two.web.encrypted_with_if_changed(), None);
    let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    assert_eq!(two.web.seal(ping.clone(), two.now), Some(ping));
}

/// A renewed certificate, and a new tunnel, agree again without a packet
/// waiting for it.
#[test]
fn agreeing_again_interrupts_nothing() {
    let mut two = Two::agreed("again");
    let renewed = proof(&two.pki, web_id());
    two.web.prove_with(renewed, two.now);
    two.db.start_again(two.now);
    let ping = icmp::echo_request(WEB, DB, 7, 1, PHRASE);
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now), Some(ping.clone()));
    two.pass(Duration::from_secs(1));
    let said = two.settle();
    assert_ne!(hellos_in(&said), []);
    let sent = two.web.seal(ping.clone(), two.now).unwrap();
    assert_eq!(two.db.open(sent, two.now), Some(ping));
    two.pass(Duration::from_secs(10));
    assert_eq!(hellos_in(&two.settle()), [], "both have heard");
}

/// It is remembered from the other's first proof: from then on nothing goes
/// readable, so a restart may not forget it, whatever the relay dropped.
#[test]
fn a_connector_is_remembered_from_its_first_proof() {
    let mut two = Two::new("first-proof");
    two.db.tick(two.now);
    for hello in everything_from(&mut two.db) {
        assert_eq!(two.web.open(hello, two.now), None);
    }
    let kept = two.web.encrypted_with_if_changed().cloned().unwrap();
    assert!(kept.contains_key(&db_id()));
}

/// The last message of a key agreement is lost, and whoever sent it has
/// nothing more to say. What db has waiting goes all the same.
#[test]
fn what_waits_goes_as_soon_as_there_is_a_key() {
    let mut two = Two::new("last-lost");
    let ping = |sequence| icmp::echo_request(DB, WEB, 7, sequence, PHRASE);
    // Each hears the other's hello, and only web's start is let through.
    two.web.tick(two.now);
    two.db.tick(two.now);
    assert_eq!(two.db.seal(ping(1), two.now), None);
    let mut envelopes = Vec::new();
    for _ in 0..4 {
        for packet in everything_from(&mut two.web) {
            two.db.open(packet, two.now);
        }
        for packet in everything_from(&mut two.db) {
            if packet.is_envelope() {
                envelopes.push(packet);
            } else if !is_a_start(&packet) {
                two.web.open(packet, two.now);
                // web's keepalive, which would tell db that web has the key.
                two.web.to_send.retain(|packet| {
                    !hellos_in(std::slice::from_ref(packet)).is_empty() || is_a_start(packet)
                });
            }
        }
    }
    assert_eq!(envelopes.len(), 1);
    assert_eq!(two.web.open(envelopes.remove(0), two.now), Some(ping(1)));
    for sequence in 2..10 {
        two.pass(Duration::from_secs(1));
        assert!(two.db.seal(ping(sequence), two.now).is_some());
    }
}

/// Whether `packet` holds the first message of a key agreement of
/// `WireGuard`'s, whose first byte is its type.
fn is_a_start(packet: &IpPacket) -> bool {
    matches!(KeyAgreement::decode(packet.payload()),
        Ok(KeyAgreement::WireGuard(message)) if message.first() == Some(&1))
}

/// A permission taken away stops traffic. It does not make it readable.
#[test]
fn nothing_goes_to_a_connector_no_permission_is_shared_with() {
    let mut two = Two::agreed("taken-away");
    let anchors = two.web.own.anchors.clone().unwrap();
    let relay = OverlayAddress::new(RELAY);
    two.web
        .follow_policy(&ConnectorPolicy::none(), relay, &anchors, two.now);
    let ping = |to| icmp::echo_request(WEB, to, 7, 1, PHRASE);
    assert_eq!(two.web.seal(ping(DB), two.now), None);
    assert_eq!(two.web.seal(ping(HOST), two.now), None);
    assert_eq!(two.web.seal(ping(RELAY), two.now), Some(ping(RELAY)));
}

/// A certificate that ended takes its keys with it, and the other is asked
/// for a newer one without waiting for it to think of it.
#[test]
fn a_connector_is_asked_again_when_its_certificate_ends() {
    let mut two = Two::new("ended");
    let short = two
        .pki
        .identity_lasting(db_id(), Duration::from_secs(2))
        .unwrap();
    let short = OwnProof::from_pem(
        short.private_key_pem.as_bytes(),
        short.certificate_pem.as_bytes(),
    )
    .unwrap();
    two.db.prove_with(short, two.now);
    two.settle();
    two.pass(Duration::from_secs(10));
    assert_eq!(hellos_in(&two.settle()), [], "both have heard");

    std::thread::sleep(Duration::from_millis(2500));
    two.web.tick(two.now);
    let asked = hellos_in(&everything_from(&mut two.web));
    assert!(asked.iter().any(|hello| hello.asks));
}

/// A relay can write its own address on anything. Only what a relay has
/// reason to say is taken from there, for this machine or one behind it.
#[test]
fn a_relays_own_address_may_only_answer_and_refuse() {
    let mut two = Two::agreed("relays-address");
    for to in [DB, HOST] {
        for packet in one_of_each(RELAY, to) {
            assert_eq!(two.db.open(packet.clone(), two.now), None, "{packet:?}");
        }
        let answer = icmp::echo_reply(&icmp::echo_request(to, RELAY, 7, 1, PHRASE)).unwrap();
        assert_eq!(two.db.open(answer.clone(), two.now), Some(answer));
        let sent = icmp::echo_request(to, WEB, 7, 1, PHRASE);
        let refusal = icmp::administratively_prohibited(&sent, RELAY).unwrap();
        assert_eq!(two.db.open(refusal.clone(), two.now), Some(refusal));
    }
}

/// web hears db, and db never hears web, so db still sends readable. web may
/// not say that the two encrypt until db has shown that it knows web's key.
#[test]
fn a_key_is_agreed_only_once_both_have_heard() {
    let mut two = Two::new("one-way");
    for _ in 0..40 {
        two.web.tick(two.now);
        two.db.tick(two.now);
        everything_from(&mut two.web);
        for packet in everything_from(&mut two.db) {
            two.web.open(packet, two.now);
        }
        two.pass(A_TICK);
    }
    assert_eq!(two.web.encrypted_with()[&db_id()].agreed, None);

    two.pass(Duration::from_secs(30));
    two.settle();
    assert!(two.web.encrypted_with()[&db_id()].agreed.is_some());
    assert!(two.db.encrypted_with()[&web_id()].agreed.is_some());
}
