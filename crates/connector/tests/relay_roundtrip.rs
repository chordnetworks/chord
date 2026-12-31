//! Starts a real relay in-process and connects a real agent client to it.
//!
//! The Milestone 1 tests cover the transport stack: UDP, QUIC handshake, TLS,
//! HTTP/3 settings, a request/response round trip, and a clean close. From
//! Milestone 9 every connection is mutually authenticated: each test builds a
//! throwaway PKI, and each connector presents a certificate issued by it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chord_ca::{DevPki, DevPkiOptions, IdentityShape, IssuedRelayCertificate, pki_files};
use chord_common::protocol::key_agreement::KeyAgreement;
use chord_common::{
    ConnectorId, ConnectorPolicy, Grant, GrantProtocol, HttpsEndpoint, HttpsUrl, OverlayAddress,
    OverlayNetwork, PortRange, RelayName, TrustDomain,
};
use chord_connector::client::RelayClient;
use chord_connector::relays::{Candidates, OpenError, open_tunnel};
use chord_connector::tls::{ClientIdentity, ClientTls, TlsTrust};
use chord_identity::TrustAnchors;
use chord_identity::verification::ConnectorTrust;
use chord_proto::{ConnectorConfiguration, RenewalOverrides, VerifiedDocument};
use chord_relay::config::LoadedRelayConfig;
use chord_relay::documents::HeldDocuments;
use chord_relay::server::RelayServer;
use tokio::sync::oneshot;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Connector A owns 100.96.0.2, connector B owns 100.96.0.3, both in one
/// customer's network. Connector C has a perfectly good certificate but no
/// document the relay has been told.
const CONNECTOR_A: &str = "11111111-1111-4111-8111-111111111111";
const CONNECTOR_B: &str = "22222222-2222-4222-8222-222222222222";
const CONNECTOR_C: &str = "33333333-3333-4333-8333-333333333333";

fn connector(id: &str) -> ConnectorId {
    ConnectorId::parse(id).unwrap()
}

/// The one customer's network connectors A and B are in.
fn acme() -> OverlayNetwork {
    OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/16").unwrap()
}

/// What a relay here is told, as a control plane would tell it: each
/// connector's network, its address there and what it may reach. The relays
/// in these tests have no control session; each test tells its relays
/// directly.
#[derive(Debug, Clone)]
struct Told(Vec<(ConnectorId, OverlayNetwork, OverlayAddress, ConnectorPolicy)>);

/// A and B, with a binding each way between them for any protocol. Most
/// tests here are about something other than policy, and this is what lets
/// their packets through.
fn a_and_b_bound_both_ways() -> Told {
    a_and_b(
        bound_both_ways_with(Ipv4Addr::new(100, 96, 0, 3)),
        bound_both_ways_with(Ipv4Addr::new(100, 96, 0, 2)),
    )
}

/// A at 100.96.0.2 and B at 100.96.0.3 in Acme, each with the policy given.
fn a_and_b(policy_of_a: ConnectorPolicy, policy_of_b: ConnectorPolicy) -> Told {
    let at = |last_octet| OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet));
    Told(vec![
        (connector(CONNECTOR_A), acme(), at(2), policy_of_a),
        (connector(CONNECTOR_B), acme(), at(3), policy_of_b),
    ])
}

/// Tells a relay's `documents` what `told` says, each connector's document
/// one generation on from any it holds, and that it has been told
/// everything. What a relay's control session does, minus the signatures:
/// those are checked where the session receives them, before anything here.
fn tell(documents: &HeldDocuments, pki: &TestPki, told: &Told) {
    let anchors =
        TrustAnchors::from_pem(&std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap()).unwrap();
    for (connector, network, address, policy) in &told.0 {
        let configuration = ConnectorConfiguration::new(
            vec![HttpsUrl::parse("https://127.0.0.1:4433").unwrap()],
            *network,
            *address,
            policy.clone(),
            anchors.clone(),
            RenewalOverrides::none(),
            Vec::new(),
        )
        .unwrap();
        documents.hold(&VerifiedDocument {
            target: *connector,
            generation: documents
                .get(*connector)
                .map_or(1, |held| held.generation + 1),
            config_hash: [0; 32],
            configuration,
        });
    }
    documents.mark_relay_synced();
}

/// The policy of a machine that may reach everything on the one at `peer`,
/// and that the one at `peer` may reach everything on.
fn bound_both_ways_with(peer: Ipv4Addr) -> ConnectorPolicy {
    let everything = || Grant::new(OverlayAddress::new(peer), GrantProtocol::Any, vec![]).unwrap();
    ConnectorPolicy::new(vec![everything()], vec![everything()])
}

fn development() -> TrustDomain {
    TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
}

/// A development PKI in its own directory, with an identity for connectors
/// A and B already issued, and a certificate for the relays the tests start.
struct TestPki {
    pki: DevPki,
    a: ClientTls,
    b: ClientTls,
    relay: IssuedRelayCertificate,
}

impl TestPki {
    fn new() -> Self {
        static NEXT_DIR: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("chord-test-{}-{unique}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let pki = DevPki::create(
            &dir,
            &DevPkiOptions {
                trust_domain: development(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        // Every relay here serves the same certificate. Nothing in these
        // tests asks a relay which one it is.
        let relay = pki
            .issue_relay_certificate(
                &RelayName::parse("test-1").unwrap(),
                &["localhost".to_owned()],
                &[Ipv4Addr::LOCALHOST.into()],
            )
            .unwrap();
        let mut test_pki = Self {
            a: placeholder_tls(),
            b: placeholder_tls(),
            pki,
            relay,
        };
        test_pki.a = test_pki.identity(CONNECTOR_A, &IdentityShape::Valid);
        test_pki.b = test_pki.identity(CONNECTOR_B, &IdentityShape::Valid);
        test_pki
    }

    /// Issues an identity for `id` in its own directory and returns the TLS
    /// configuration an agent holding it would use.
    fn identity(&self, id: &str, shape: &IdentityShape) -> ClientTls {
        static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed);
        let dir = self.pki.dir().join(format!("identity-{id}-{unique}"));
        self.pki.issue_identity(&dir, connector(id), shape).unwrap();
        self.tls_for(&dir)
    }

    fn tls_for(&self, identity_dir: &Path) -> ClientTls {
        ClientTls {
            trust: TlsTrust::CaFile(self.pki.path(pki_files::ROOT_CERT)),
            identity: ClientIdentity::in_directory(identity_dir),
        }
    }

    fn path(&self, file: &str) -> PathBuf {
        self.pki.path(file)
    }
}

/// Stands in until the real identities are issued, a moment later.
fn placeholder_tls() -> ClientTls {
    ClientTls {
        trust: TlsTrust::SystemRoots,
        identity: ClientIdentity::in_directory(Path::new("/nonexistent")),
    }
}

async fn start_relay(pki: &TestPki) -> (HttpsEndpoint, oneshot::Sender<()>) {
    start_relay_serving(pki, a_and_b_bound_both_ways()).await
}

/// A relay with no control session, which the test tells everything.
fn relay_config(pki: &TestPki) -> LoadedRelayConfig {
    LoadedRelayConfig {
        listen: (Ipv4Addr::LOCALHOST, 0).into(),
        cert_path: pki.relay.certificate.to_str().unwrap().to_owned(),
        key_path: pki.relay.key.to_str().unwrap().to_owned(),
        connector_trust: ConnectorTrust::load(
            &pki.path(pki_files::CONNECTOR_CA_CERT),
            development(),
        )
        .unwrap(),
        cluster: None,
        metrics_listen: None,
        signed_file: None,
        control: None,
        print_traffic: None,
    }
}

/// Runs a bound relay until the returned sender is dropped or used.
fn serve(server: RelayServer) -> (HttpsEndpoint, oneshot::Sender<()>) {
    let port = server.local_addr().unwrap().port();

    let (stop, stopped) = oneshot::channel();
    tokio::spawn(async move {
        let outcome = server
            .run_until(async {
                let _ = stopped.await;
            })
            .await;
        if let Err(error) = outcome {
            eprintln!("relay task failed: {error}");
        }
    });

    (
        HttpsEndpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap(),
        stop,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_connects_checks_health_and_closes() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut client = timeout(TEST_TIMEOUT, RelayClient::connect(relay, &pki.a))
        .await
        .unwrap()
        .unwrap();

    let health = timeout(TEST_TIMEOUT, client.health_check())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(health.status, 200);
    assert_eq!(&health.body[..], b"ok\n");

    timeout(TEST_TIMEOUT, client.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_rejects_untrusted_relay_certificate() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let result = timeout(
        TEST_TIMEOUT,
        RelayClient::connect(
            relay,
            &ClientTls {
                trust: TlsTrust::SystemRoots,
                identity: pki.a.identity.clone(),
            },
        ),
    )
    .await
    .unwrap();
    assert!(
        result.is_err(),
        "a development root must not be trusted by default"
    );

    let _ = stop_relay.send(());
}

/// A connector keeps trying for as long as a relay is away, so whatever a
/// failed attempt left open would add up until the process ran out of file
/// descriptors. The relay here receives and never answers, as one that is
/// down looks from a connector.
#[tokio::test(flavor = "multi_thread")]
async fn failed_attempts_to_reach_a_relay_leave_no_socket_open() {
    const ATTEMPTS: usize = 3;
    let pki = TestPki::new();
    let silent = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let relay = HttpsEndpoint::parse(&format!("https://{}", silent.local_addr().unwrap())).unwrap();

    let attempts = futures::future::join_all(
        (0..ATTEMPTS).map(|_| RelayClient::connect(relay.clone(), &pki.a)),
    );
    let mut dialled_from = HashSet::new();
    let mut buffer = [0; 2048];
    tokio::pin!(attempts);
    let outcomes = loop {
        tokio::select! {
            outcomes = &mut attempts => break outcomes,
            received = silent.recv_from(&mut buffer) => {
                dialled_from.insert(received.unwrap().1.port());
            }
        }
    };

    assert!(outcomes.iter().all(Result::is_err), "{outcomes:?}");
    assert_eq!(dialled_from.len(), ATTEMPTS);
    for port in dialled_from {
        assert_port_is_let_go(port).await;
    }
}

/// Waits for whoever holds a UDP port on this machine to close its socket,
/// which is when the port can be bound again.
async fn assert_port_is_let_go(port: u16) {
    let bound = async {
        while std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert!(
        timeout(TEST_TIMEOUT, bound).await.is_ok(),
        "the socket on port {port} is still open"
    );
}

// ---------------------------------------------------------------------------
// Milestone 2: CONNECT-IP session carrying packets both ways
// ---------------------------------------------------------------------------

use std::net::Ipv4Addr as Ip;

use chord_common::{IpTunnel, Route, icmp};
use chord_connector::masque::{ConnectIpTunnel, TunnelEvent};

const NODE_A: Ip = Ip::new(100, 96, 0, 2);
const NODE_B: Ip = Ip::new(100, 96, 0, 3);
const GATEWAY: Ip = Ip::new(100, 96, 0, 1);

async fn establish_tunnel(
    relay: HttpsEndpoint,
    tls: &ClientTls,
) -> Result<ConnectIpTunnel, String> {
    let client = timeout(TEST_TIMEOUT, RelayClient::connect(relay, tls))
        .await
        .unwrap()
        .map_err(|error| error.to_string())?;
    timeout(TEST_TIMEOUT, ConnectIpTunnel::establish(client))
        .await
        .unwrap()
        .map_err(|error| error.to_string())
}

// ---------------------------------------------------------------------------
// Milestone 5: the relay assigns each node its address over ADDRESS_ASSIGN
// ---------------------------------------------------------------------------

/// The agent is given no address at all: everything it configures locally
/// comes from the relay's `ADDRESS_ASSIGN` capsule.
#[tokio::test(flavor = "multi_thread")]
async fn relay_assigns_each_node_its_address() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let node_b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();

    assert_eq!(node_a.assigned_address(), OverlayAddress::new(NODE_A));
    assert_eq!(node_b.assigned_address(), OverlayAddress::new(NODE_B));

    // The assignment is usable: a ping sourced from it is not treated as
    // spoofed and the gateway answers.
    let request = icmp::echo_request(
        node_a.assigned_address().as_ipv4(),
        GATEWAY,
        0x5151,
        1,
        b"milestone-5",
    );
    node_a.send_packet(&request).await.unwrap();
    let reply = timeout(TEST_TIMEOUT, node_a.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.source(), GATEWAY);
    assert_eq!(reply.destination(), NODE_A);
    assert_eq!(icmp::echo_identity(&reply), Some((0x5151, 1)));

    timeout(TEST_TIMEOUT, node_a.close())
        .await
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

/// A node that reconnects must be told the same address, so the agent can
/// keep its interface. `OverlayNode` treats a different one as fatal.
#[tokio::test(flavor = "multi_thread")]
async fn a_reconnecting_node_is_assigned_the_same_address() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let first = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let assigned = first.assigned_address();
    timeout(TEST_TIMEOUT, first.close()).await.unwrap().unwrap();

    let again = establish_tunnel_with_retry(relay.clone(), &pki.a).await;
    assert_eq!(again.assigned_address(), assigned);

    timeout(TEST_TIMEOUT, again.close()).await.unwrap().unwrap();
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone 6: the relay advertises the addresses it will carry
// ---------------------------------------------------------------------------

/// What the relay says it will carry for the node at the other end of
/// `tunnel`. The advertisement arrives with the address assignment, so it is
/// waiting for the first caller that asks the tunnel what the relay has said.
async fn advertised_routes(tunnel: &mut ConnectIpTunnel) -> Vec<Route> {
    loop {
        match timeout(TEST_TIMEOUT, tunnel.next_event()).await.unwrap() {
            Ok(TunnelEvent::RoutesAdvertised(routes)) => return routes,
            // The relay also answers the agent's own ADDRESS_REQUEST, which
            // repeats the address it already volunteered.
            Ok(TunnelEvent::AddressAssigned(address)) => {
                assert_eq!(address, tunnel.assigned_address());
            }
            Ok(other) => panic!("expected a route advertisement, got {other:?}"),
            Err(error) => panic!("tunnel failed before advertising routes: {error}"),
        }
    }
}

/// The agent has no address range compiled into it: the relay says which
/// addresses it carries for this node, its own customer's network, right
/// after assigning an address.
#[tokio::test(flavor = "multi_thread")]
async fn relay_advertises_the_nodes_own_network() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut tunnel = establish_tunnel(relay, &pki.a).await.unwrap();
    let routes = advertised_routes(&mut tunnel).await;

    assert_eq!(routes, vec![Route::covering(acme())]);
    assert_eq!(
        routes
            .iter()
            .flat_map(Route::prefixes)
            .map(|prefix| prefix.to_string())
            .collect::<Vec<_>>(),
        ["100.96.0.0/16"],
        "the advertised range is the prefix the agent installs"
    );

    timeout(TEST_TIMEOUT, tunnel.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_ip_tunnel_carries_a_ping_to_the_gateway_and_back() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut tunnel = establish_tunnel(relay, &pki.a).await.unwrap();

    let request = icmp::echo_request(NODE_A, GATEWAY, 0x4242, 3, b"milestone-2");
    tunnel.send_packet(&request).await.unwrap();

    let reply = timeout(TEST_TIMEOUT, tunnel.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.source(), GATEWAY);
    assert_eq!(reply.destination(), NODE_A);
    assert_eq!(icmp::echo_identity(&reply), Some((0x4242, 3)));
    assert_eq!(&reply.payload()[8..], b"milestone-2");

    timeout(TEST_TIMEOUT, tunnel.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_drops_packets_with_a_spoofed_source() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut tunnel = establish_tunnel(relay, &pki.a).await.unwrap();

    let spoofed = icmp::echo_request(Ip::new(100, 96, 0, 9), GATEWAY, 1, 1, b"");
    tunnel.send_packet(&spoofed).await.unwrap();
    let genuine = icmp::echo_request(NODE_A, GATEWAY, 1, 2, b"");
    tunnel.send_packet(&genuine).await.unwrap();

    // Datagrams are ordered on the wire here, so the only reply must be to
    // the genuine request.
    let reply = timeout(TEST_TIMEOUT, tunnel.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(icmp::echo_identity(&reply), Some((1, 2)));

    timeout(TEST_TIMEOUT, tunnel.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_rejects_unknown_connectors_and_lets_a_returning_one_replace_itself() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let unknown = pki.identity(CONNECTOR_C, &IdentityShape::Valid);
    let error = establish_tunnel(relay.clone(), &unknown).await.unwrap_err();
    assert!(
        error.contains("403"),
        "a certified connector the relay has no address for should be answered with 403, got: {error}"
    );

    // A connector that restarted comes back before its old session has timed
    // out. It takes its own place at once, and the old session is closed.
    let mut first = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let second = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    assert_eq!(second.assigned_address(), OverlayAddress::new(NODE_A));
    let ended = timeout(TEST_TIMEOUT, first.recv_packet())
        .await
        .expect("the replaced session should end, not hang");
    assert!(
        ended.is_err(),
        "the replaced session should end, got {ended:?}"
    );

    timeout(TEST_TIMEOUT, second.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

/// A relay that stops on purpose tells its connectors why, at once, rather
/// than leaving each to find out when its idle timeout runs out (A28).
#[tokio::test(flavor = "multi_thread")]
async fn a_relay_that_stops_says_it_is_shutting_down() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;
    let mut tunnel = establish_tunnel(relay, &pki.a).await.unwrap();

    let _ = stop_relay.send(());
    let ended = timeout(Duration::from_secs(2), async {
        loop {
            if let Err(error) = tunnel.next_event().await {
                return error;
            }
        }
    })
    .await
    .expect("the tunnel should end as soon as the relay stops");

    assert!(
        matches!(ended, chord_common::TransportError::RelayShuttingDown),
        "the tunnel should end because the relay is shutting down, got {ended:?}"
    );
}

// ---------------------------------------------------------------------------
// Milestone 4: two nodes reach each other through the relay
// ---------------------------------------------------------------------------

/// Establishes a tunnel, retrying briefly while the relay may still be
/// evicting a previous session for the same connector (the 409 window).
async fn establish_tunnel_with_retry(relay: HttpsEndpoint, tls: &ClientTls) -> ConnectIpTunnel {
    for _ in 0..50 {
        match establish_tunnel(relay.clone(), tls).await {
            Ok(tunnel) => return tunnel,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    panic!("could not establish tunnel for {:?}", tls.identity);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_exchange_packets_through_the_relay() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();

    // A pings B: the relay must deliver the request to B's tunnel.
    let request = icmp::echo_request(NODE_A, NODE_B, 7, 1, b"hello b");
    node_a.send_packet(&request).await.unwrap();
    let received = timeout(TEST_TIMEOUT, node_b.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.source(), NODE_A);
    assert_eq!(received.destination(), NODE_B);
    assert_eq!(
        received.as_bytes(),
        request.as_bytes(),
        "relay must forward packets unmodified"
    );

    // B answers: the reply must come back to A.
    let reply = icmp::echo_reply(&received).unwrap();
    node_b.send_packet(&reply).await.unwrap();
    let received = timeout(TEST_TIMEOUT, node_a.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.source(), NODE_B);
    assert_eq!(icmp::echo_identity(&received), Some((7, 1)));

    // B goes away and comes back with a new session; A can reach it again.
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let mut node_b = establish_tunnel_with_retry(relay.clone(), &pki.b).await;

    let request = icmp::echo_request(NODE_A, NODE_B, 7, 2, b"hello again");
    node_a.send_packet(&request).await.unwrap();
    let received = timeout(TEST_TIMEOUT, node_b.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(icmp::echo_identity(&received), Some((7, 2)));

    timeout(TEST_TIMEOUT, node_a.close())
        .await
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_cannot_impersonate_another_node() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();

    // A sends a packet claiming to be B, addressed to B. It must be dropped.
    let forged = icmp::echo_request(NODE_B, NODE_B, 9, 1, b"forged");
    node_a.send_packet(&forged).await.unwrap();
    // Then a genuine one, which must be the first thing B sees.
    let genuine = icmp::echo_request(NODE_A, NODE_B, 9, 2, b"genuine");
    node_a.send_packet(&genuine).await.unwrap();

    let received = timeout(TEST_TIMEOUT, node_b.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.source(), NODE_A);
    assert_eq!(icmp::echo_identity(&received), Some((9, 2)));

    timeout(TEST_TIMEOUT, node_a.close())
        .await
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone 7: two relays, and a node on each of them
// ---------------------------------------------------------------------------

use std::sync::Arc;

use chord_relay::cluster::{Cluster, FakeDirectory, PeerLink};

/// A port nothing is listening on. The socket is closed before the relay
/// binds it, which is safe here because the relay binds it immediately and
/// nothing else in the test allocates ports.
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Two relays sharing one directory, each with its own peer link, as two
/// relays behind a load balancer would be.
///
/// The directory is the in-memory one, so the test needs no etcd; everything
/// else — the QUIC listeners, the peer links, the tunnels — is real.
async fn start_two_relays(
    pki: &TestPki,
) -> (
    (HttpsEndpoint, oneshot::Sender<()>),
    (HttpsEndpoint, oneshot::Sender<()>),
) {
    start_two_relays_serving(pki, &a_and_b_bound_both_ways()).await
}

/// The same, with both relays told `told`, as every relay in a region is.
async fn start_two_relays_serving(
    pki: &TestPki,
    told: &Told,
) -> (
    (HttpsEndpoint, oneshot::Sender<()>),
    (HttpsEndpoint, oneshot::Sender<()>),
) {
    let first_link = peer_link().await;
    let second_link = peer_link().await;

    let first_directory = FakeDirectory::new(first_link.instance());
    let second_directory = first_directory.shared(second_link.instance());

    let first = Cluster::new(Arc::new(first_directory), first_link);
    let second = Cluster::new(Arc::new(second_directory), second_link);

    let mut relays = Vec::new();
    for cluster in [first, second] {
        let relay = RelayServer::bind_clustered(relay_config(pki), cluster)
            .await
            .unwrap();
        tell(&relay.held_documents(), pki, told);
        relays.push(serve(relay));
    }
    let second = relays.pop().unwrap();
    let first = relays.pop().unwrap();
    (first, second)
}

async fn peer_link() -> Arc<PeerLink> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, free_udp_port()));
    PeerLink::bind(address, address).await.unwrap()
}

/// The milestone: two machines that landed on different relays reach each
/// other, and neither knows there is more than one relay.
#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_on_two_relays_exchange_packets() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) = start_two_relays(&pki).await;

    let mut node_a = establish_tunnel(first, &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(second, &pki.b).await.unwrap();

    // A's packet reaches the relay A is connected to, which has never heard
    // of B from any of its own sessions.
    let request = icmp::echo_request(NODE_A, NODE_B, 11, 1, b"hello from the other relay");
    node_a.send_packet(&request).await.unwrap();
    let received = timeout(TEST_TIMEOUT, node_b.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        received.as_bytes(),
        request.as_bytes(),
        "a packet must cross between relays unmodified"
    );

    // And back the other way, which crosses the link in the opposite
    // direction.
    let reply = icmp::echo_reply(&received).unwrap();
    node_b.send_packet(&reply).await.unwrap();
    let received = timeout(TEST_TIMEOUT, node_a.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.source(), NODE_B);
    assert_eq!(icmp::echo_identity(&received), Some((11, 1)));

    timeout(TEST_TIMEOUT, node_a.close())
        .await
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

/// Each relay still answers its own gateway pings. A ping to 100.96.0.1 never
/// crosses the cluster: whichever relay receives it replies.
#[tokio::test(flavor = "multi_thread")]
async fn each_relay_answers_its_own_gateway() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) = start_two_relays(&pki).await;

    let mut node_a = establish_tunnel(first, &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(second, &pki.b).await.unwrap();

    for (node, source, identifier) in [(&mut node_a, NODE_A, 21_u16), (&mut node_b, NODE_B, 22_u16)]
    {
        node.send_packet(&icmp::echo_request(
            source, GATEWAY, identifier, 1, b"gateway",
        ))
        .await
        .unwrap();
        let reply = timeout(TEST_TIMEOUT, node.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.source(), GATEWAY);
        assert_eq!(icmp::echo_identity(&reply), Some((identifier, 1)));
    }

    timeout(TEST_TIMEOUT, node_a.close())
        .await
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

/// A node moves relays make-before-break: it opens its tunnel to the new
/// relay while the old one is still up. The new relay admits it, the old
/// relay ends the old tunnel, and a node left behind on the old relay still
/// reaches it — now across the cluster.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_moves_relays_without_being_refused() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) = start_two_relays(&pki).await;

    let mut old_tunnel = establish_tunnel(first.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(first, &pki.b).await.unwrap();

    let mut new_tunnel = establish_tunnel(second, &pki.a)
        .await
        .expect("the relay a node moves to must admit it while its old tunnel is up");
    assert_eq!(new_tunnel.assigned_address(), OverlayAddress::new(NODE_A));

    let ended = timeout(TEST_TIMEOUT, old_tunnel.recv_packet())
        .await
        .expect("the old relay must end the tunnel the node moved away from");
    assert!(ended.is_err(), "the old tunnel must end, not deliver");

    let request = icmp::echo_request(NODE_B, NODE_A, 12, 1, b"where did you go");
    node_b.send_packet(&request).await.unwrap();
    let received = timeout(TEST_TIMEOUT, new_tunnel.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_bytes(), request.as_bytes());

    timeout(TEST_TIMEOUT, new_tunnel.close())
        .await
        .unwrap()
        .unwrap();
    timeout(TEST_TIMEOUT, node_b.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

// ---------------------------------------------------------------------------
// Milestone 12: two customers, kept apart even where their addresses collide
// ---------------------------------------------------------------------------

/// Globex's one connector. It holds the number connector A holds in Acme.
const GLOBEX_CONNECTOR: &str = "44444444-4444-4444-8444-444444444444";

/// A second customer, given the very range Acme has. The Management API
/// never allocates one range twice; the relay keeps customers apart without
/// relying on that.
fn globex() -> OverlayNetwork {
    OverlayNetwork::parse("6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64", "100.96.0.0/16").unwrap()
}

fn two_customers() -> Told {
    Told(vec![
        (
            connector(CONNECTOR_A),
            acme(),
            OverlayAddress::new(NODE_A),
            bound_both_ways_with(NODE_B),
        ),
        (
            connector(CONNECTOR_B),
            acme(),
            OverlayAddress::new(NODE_B),
            bound_both_ways_with(NODE_A),
        ),
        // Globex's machine has no bindings, in Globex or anywhere. What
        // keeps it from Acme's is that it is in another network: a binding
        // in Acme to the number it holds is not a binding to it.
        (
            connector(GLOBEX_CONNECTOR),
            globex(),
            OverlayAddress::new(NODE_A),
            ConnectorPolicy::none(),
        ),
    ])
}

/// The milestone: two customers whose addresses collide number for number.
/// Globex's machine is at the number A has in Acme, and shares a relay with
/// Acme's B while A is on the other. Each customer's packets reach its own
/// machines and never the other's.
#[tokio::test(flavor = "multi_thread")]
async fn two_customers_with_the_same_addresses_are_kept_apart() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) =
        start_two_relays_serving(&pki, &two_customers()).await;
    let globex_identity = pki.identity(GLOBEX_CONNECTOR, &IdentityShape::Valid);

    let mut node_a = establish_tunnel(first, &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(second.clone(), &pki.b).await.unwrap();
    let mut in_globex = establish_tunnel(second, &globex_identity)
        .await
        .expect("another customer holding the same number must not be refused");
    assert_eq!(in_globex.assigned_address(), node_a.assigned_address());

    // B asks for the number both A and Globex's machine hold. Globex's is on
    // B's own relay and A is across the cluster; the packet must go to A.
    let request = icmp::echo_request(NODE_B, NODE_A, 31, 1, b"for acme's machine");
    node_b.send_packet(&request).await.unwrap();
    let received = timeout(TEST_TIMEOUT, node_a.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.as_bytes(), request.as_bytes());

    // Globex's machine sends to B's number, which nobody in Globex holds. It
    // is told the packet was refused, in the words it would hear if a
    // machine were there. Then it pings its own gateway. Datagrams are
    // ordered here, so those two being all it hears means B's packet above
    // never reached it.
    let across_customers = icmp::echo_request(NODE_A, NODE_B, 32, 1, b"for another customer");
    in_globex.send_packet(&across_customers).await.unwrap();
    is_told_of_the_refusal_of(&mut in_globex, &across_customers).await;
    let ping = icmp::echo_request(NODE_A, GATEWAY, 32, 2, b"gateway");
    in_globex.send_packet(&ping).await.unwrap();
    let reply = timeout(TEST_TIMEOUT, in_globex.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.source(), GATEWAY);
    assert_eq!(icmp::echo_identity(&reply), Some((32, 2)));

    // The relay had Globex's packet for B's number before that ping, so if it
    // were ever going to reach B it would be there first. What B hears is A.
    let answer = icmp::echo_reply(&received).unwrap();
    node_a.send_packet(&answer).await.unwrap();
    let heard = timeout(TEST_TIMEOUT, node_b.recv_packet())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(heard.source(), NODE_A);
    assert_eq!(
        icmp::echo_identity(&heard),
        Some((31, 1)),
        "a packet from another customer's machine must not reach B"
    );

    for tunnel in [node_a, node_b, in_globex] {
        timeout(TEST_TIMEOUT, tunnel.close())
            .await
            .unwrap()
            .unwrap();
    }
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

// ---------------------------------------------------------------------------
// Milestone 13: a machine reaches only what a binding says it may
// ---------------------------------------------------------------------------
//
// Packets sent down one tunnel are handled in the order they were sent. So
// when a test sends packets that must be refused and then one that must
// pass, the first thing the other machine hears being the one that passes is
// what shows the others were refused.

use bytes::Bytes;
use chord_common::IpPacket;

/// The two policies one binding makes: A may reach `protocol` on `port` at
/// B, and B may answer A there. Nothing else is permitted, either way.
fn a_bound_to_b_on(protocol: GrantProtocol, port: u16) -> Told {
    let grant = |address: Ip| {
        let ports = vec![PortRange::new(port, port).unwrap()];
        Grant::new(OverlayAddress::new(address), protocol, ports).unwrap()
    };
    a_and_b(
        ConnectorPolicy::new(vec![grant(NODE_B)], vec![]),
        ConnectorPolicy::new(vec![], vec![grant(NODE_A)]),
    )
}

fn postgres_binding() -> Told {
    a_bound_to_b_on(GrantProtocol::Tcp, 5432)
}

fn dns_binding() -> Told {
    a_bound_to_b_on(GrantProtocol::Udp, 53)
}

fn no_bindings() -> Told {
    a_and_b(ConnectorPolicy::none(), ConnectorPolicy::none())
}

async fn start_relay_serving(pki: &TestPki, told: Told) -> (HttpsEndpoint, oneshot::Sender<()>) {
    let (relay, stop, _documents) = start_relay_holding(pki, &told).await;
    (relay, stop)
}

/// A relay told `told`, and what it holds, through which a test tells it
/// more while it runs.
async fn start_relay_holding(
    pki: &TestPki,
    told: &Told,
) -> (HttpsEndpoint, oneshot::Sender<()>, Arc<HeldDocuments>) {
    let relay = RelayServer::bind(relay_config(pki)).await.unwrap();
    let documents = relay.held_documents();
    tell(&documents, pki, told);
    let (endpoint, stop) = serve(relay);
    (endpoint, stop, documents)
}

/// An IPv4 packet of `protocol` carrying `payload`.
fn ip_packet(protocol: u8, source: Ip, destination: Ip, payload: &[u8]) -> IpPacket {
    let mut bytes = vec![0u8; 20];
    bytes[0] = 0x45;
    let total = u16::try_from(bytes.len() + payload.len()).unwrap();
    bytes[2..4].copy_from_slice(&total.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = protocol;
    bytes[12..16].copy_from_slice(&source.octets());
    bytes[16..20].copy_from_slice(&destination.octets());
    bytes.extend_from_slice(payload);
    IpPacket::parse(Bytes::from(bytes)).unwrap()
}

/// A TCP segment between two address and port pairs. One that `opens` a
/// connection has only its SYN flag set; any other is an acknowledgement, as
/// every segment of an open connection is. `marker` tells it from others.
fn tcp(from: (Ip, u16), to: (Ip, u16), opens: bool, marker: &[u8]) -> IpPacket {
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&from.1.to_be_bytes());
    segment[2..4].copy_from_slice(&to.1.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = if opens { SYN } else { ACK };
    segment.extend_from_slice(marker);
    ip_packet(6, from.0, to.0, &segment)
}

/// A UDP datagram between two address and port pairs, carrying `marker`.
fn udp(from: (Ip, u16), to: (Ip, u16), marker: &[u8]) -> IpPacket {
    let mut datagram = vec![0u8; 8];
    datagram[0..2].copy_from_slice(&from.1.to_be_bytes());
    datagram[2..4].copy_from_slice(&to.1.to_be_bytes());
    datagram.extend_from_slice(marker);
    ip_packet(17, from.0, to.0, &datagram)
}

async fn next_packet(tunnel: &mut ConnectIpTunnel) -> IpPacket {
    timeout(TEST_TIMEOUT, tunnel.recv_packet())
        .await
        .expect("a packet should have arrived")
        .unwrap()
}

async fn close(tunnel: ConnectIpTunnel) {
    timeout(TEST_TIMEOUT, tunnel.close())
        .await
        .unwrap()
        .unwrap();
}

/// Sends a ping to the relay's own address and returns once it is answered.
/// Everything this machine sent before the ping has been dealt with by then,
/// and anything delivered to it before the answer would have been heard
/// first: so if this returns, nothing was.
async fn hears_only_the_relay(tunnel: &mut ConnectIpTunnel, own: Ip, identifier: u16) {
    tunnel
        .send_packet(&icmp::echo_request(own, GATEWAY, identifier, 1, b"anyone?"))
        .await
        .unwrap();
    let heard = next_packet(tunnel).await;
    assert_eq!(
        heard.source(),
        GATEWAY,
        "the first thing heard must be the relay's own answer, not {heard:?}"
    );
    assert_eq!(icmp::echo_identity(&heard), Some((identifier, 1)));
}

/// Waits for the relay's word that `refused`, a packet this machine sent,
/// was stopped on purpose. It must be the next thing the machine hears, so
/// by the time this returns the relay has dealt with that packet.
async fn is_told_of_the_refusal_of(tunnel: &mut ConnectIpTunnel, refused: &IpPacket) {
    let heard = next_packet(tunnel).await;
    assert_eq!(
        Some(heard),
        icmp::administratively_prohibited(refused, GATEWAY),
        "the sender of a refused packet is told so by the relay, with the packet quoted"
    );
}

/// What a binding of A to TCP port 5432 on B lets through and what it does
/// not, over whichever relays the two tunnels are to.
async fn a_reaches_postgres_on_b_and_nothing_else(
    node_a: &mut ConnectIpTunnel,
    node_b: &mut ConnectIpTunnel,
) {
    let web = (NODE_A, 40_000);
    let postgres = (NODE_B, 5432);

    // The port beside the one named, then another protocol on the right
    // port, then the one thing the binding names. A is told of each refusal
    // at once, where it used to be left waiting.
    let next_port = tcp(web, (NODE_B, 5433), true, b"the next port");
    node_a.send_packet(&next_port).await.unwrap();
    is_told_of_the_refusal_of(node_a, &next_port).await;
    let other_protocol = udp(web, postgres, b"another protocol");
    node_a.send_packet(&other_protocol).await.unwrap();
    is_told_of_the_refusal_of(node_a, &other_protocol).await;
    let opening = tcp(web, postgres, true, b"open");
    node_a.send_packet(&opening).await.unwrap();
    assert_eq!(
        next_packet(node_b).await.as_bytes(),
        opening.as_bytes(),
        "only what the binding names may reach B"
    );

    // B may answer from the port that was reached. It may not open a
    // connection of its own, nor answer from any other port.
    let connecting_back = tcp(postgres, web, true, b"db-1 connects to web-1");
    node_b.send_packet(&connecting_back).await.unwrap();
    is_told_of_the_refusal_of(node_b, &connecting_back).await;
    let from_another_port = tcp((NODE_B, 5433), web, false, b"from another port");
    node_b.send_packet(&from_another_port).await.unwrap();
    is_told_of_the_refusal_of(node_b, &from_another_port).await;
    let answer = tcp(postgres, web, false, b"answer");
    node_b.send_packet(&answer).await.unwrap();
    assert_eq!(
        next_packet(node_a).await.as_bytes(),
        answer.as_bytes(),
        "B may answer A, and nothing more"
    );
}

/// The milestone: a binding lets through exactly what it names. The right
/// port passes and the next is refused; the right protocol passes and
/// another is refused; the answer gets back and nothing else does. Whoever
/// sent a refused packet is told so by the relay.
#[tokio::test(flavor = "multi_thread")]
async fn a_binding_permits_exactly_what_it_names() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay_serving(&pki, postgres_binding()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();

    a_reaches_postgres_on_b_and_nothing_else(&mut node_a, &mut node_b).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

/// A packet is judged on the relay its sender is connected to, before it
/// leaves. With the two machines on different relays the same binding must
/// mean the same thing, in both directions.
#[tokio::test(flavor = "multi_thread")]
async fn a_binding_means_the_same_with_its_two_machines_on_different_relays() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) =
        start_two_relays_serving(&pki, &postgres_binding()).await;
    let mut node_a = establish_tunnel(first, &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(second, &pki.b).await.unwrap();

    a_reaches_postgres_on_b_and_nothing_else(&mut node_a, &mut node_b).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

/// UDP marks neither the start of a conversation nor an answer to one, so
/// the relay B is on has to remember that A called. A is on the other relay
/// here: what B's relay remembers, it learned from a packet that arrived
/// over the link between relays.
#[tokio::test(flavor = "multi_thread")]
async fn a_udp_answer_gets_back_and_an_unprompted_packet_does_not() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) =
        start_two_relays_serving(&pki, &dns_binding()).await;
    let mut node_a = establish_tunnel(first, &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(second, &pki.b).await.unwrap();
    let web = (NODE_A, 40_000);
    let dns = (NODE_B, 53);

    // B speaks first, from the very port A is allowed to reach. Nothing
    // asked for it.
    let unprompted = udp(dns, web, b"unprompted");
    node_b.send_packet(&unprompted).await.unwrap();
    // A's call reaches B's relay by another path than B's own packets, so
    // the test waits here until that relay has dealt with the one above. A
    // packet sent a moment before the call but handled a moment after it
    // would be an answer, as far as anyone could tell.
    is_told_of_the_refusal_of(&mut node_b, &unprompted).await;

    let query = udp(web, dns, b"query");
    node_a.send_packet(&query).await.unwrap();
    assert_eq!(next_packet(&mut node_b).await.as_bytes(), query.as_bytes());

    // Now there is something to answer. An answer to a port A never called
    // from is still not one.
    let to_another_port = udp(dns, (NODE_A, 40_001), b"to another port");
    node_b.send_packet(&to_another_port).await.unwrap();
    is_told_of_the_refusal_of(&mut node_b, &to_another_port).await;
    let answer = udp(dns, web, b"answer");
    node_b.send_packet(&answer).await.unwrap();
    assert_eq!(
        next_packet(&mut node_a).await.as_bytes(),
        answer.as_bytes(),
        "the answer must be the first thing A hears: not the packet nothing asked for"
    );

    close(node_a).await;
    close(node_b).await;
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

/// Deny by default. Being in a customer's network is not permission to reach
/// anything in it: with no bindings, a machine reaches only the relay's own
/// address, which it needs to check its tunnel. It is still offered a route
/// to its whole network, so what it sends anywhere in it reaches the relay
/// and is refused to its face, instead of leaving by its default route.
#[tokio::test(flavor = "multi_thread")]
async fn a_connector_with_no_bindings_reaches_nothing_but_the_relay() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay_serving(&pki, no_bindings()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();

    assert_eq!(
        advertised_routes(&mut node_a).await,
        [Route::covering(acme())]
    );

    let ping = icmp::echo_request(NODE_A, NODE_B, 40, 1, b"a machine in my own network");
    node_a.send_packet(&ping).await.unwrap();
    is_told_of_the_refusal_of(&mut node_a, &ping).await;
    let ssh = tcp((NODE_A, 40_000), (NODE_B, 22), true, b"ssh");
    node_a.send_packet(&ssh).await.unwrap();
    is_told_of_the_refusal_of(&mut node_a, &ssh).await;

    hears_only_the_relay(&mut node_a, NODE_A, 41).await;
    hears_only_the_relay(&mut node_b, NODE_B, 42).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone 14: the relay acts on what it is told
// ---------------------------------------------------------------------------

/// A connected machine follows its newest document. A binding added lets
/// the very next packet through, and taken away refuses the one after, with
/// neither machine reconnecting.
#[tokio::test(flavor = "multi_thread")]
async fn a_binding_added_or_removed_applies_to_machines_already_connected() {
    let pki = TestPki::new();
    let opening = tcp((NODE_A, 40_000), (NODE_B, 5432), true, b"open");
    let (relay, stop_relay, documents) = start_relay_holding(&pki, &no_bindings()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();

    node_a.send_packet(&opening).await.unwrap();
    is_told_of_the_refusal_of(&mut node_a, &opening).await;

    tell(&documents, &pki, &postgres_binding());
    node_a.send_packet(&opening).await.unwrap();
    assert_eq!(
        next_packet(&mut node_b).await.as_bytes(),
        opening.as_bytes(),
        "the binding applies to the next packet"
    );

    tell(&documents, &pki, &no_bindings());
    node_a.send_packet(&opening).await.unwrap();
    is_told_of_the_refusal_of(&mut node_a, &opening).await;
    hears_only_the_relay(&mut node_b, NODE_B, 44).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

/// A machine the control plane withdraws is cut off at once, and not let
/// back in. The other machine on the relay notices nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_withdrawn_machine_is_cut_off_within_a_second() {
    let pki = TestPki::new();
    let (relay, stop_relay, documents) =
        start_relay_holding(&pki, &a_and_b_bound_both_ways()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();

    documents.forget(connector(CONNECTOR_A));
    let closed = timeout(Duration::from_secs(1), async {
        while node_a.recv_packet().await.is_ok() {}
    })
    .await;
    assert!(
        closed.is_ok(),
        "the withdrawn machine's tunnel should close within a second"
    );
    let error = establish_tunnel(relay, &pki.a).await.unwrap_err();
    assert!(
        error.contains("403"),
        "a withdrawn machine is unknown to the relay: {error}"
    );

    hears_only_the_relay(&mut node_b, NODE_B, 45).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

/// A resize grows a network where it is. The relay closes each session in
/// it, and the machine reconnects to be told the wider range, with no relay
/// restarted.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_in_a_resized_network_reconnects_to_its_wider_range() {
    let pki = TestPki::new();
    let (relay, stop_relay, documents) =
        start_relay_holding(&pki, &a_and_b_bound_both_ways()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    assert_eq!(
        advertised_routes(&mut node_a).await,
        [Route::covering(acme())]
    );

    let grown =
        OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/15").unwrap();
    let mut resized = a_and_b_bound_both_ways();
    for (_, network, _, _) in &mut resized.0 {
        *network = grown;
    }
    tell(&documents, &pki, &resized);
    let closed = timeout(Duration::from_secs(1), async {
        while node_a.recv_packet().await.is_ok() {}
    })
    .await;
    assert!(
        closed.is_ok(),
        "the session should close within a second of the resize"
    );

    let mut again = establish_tunnel_with_retry(relay, &pki.a).await;
    assert_eq!(again.assigned_address(), OverlayAddress::new(NODE_A));
    assert_eq!(
        advertised_routes(&mut again).await,
        [Route::covering(grown)]
    );

    close(again).await;
    let _ = stop_relay.send(());
}

/// A relay that has not been told anything yet turns machines away as not
/// ready, which an agent waits out. Once told, a machine it has no document
/// for is turned away as unknown, which waiting will not change.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_with_no_document_is_refused_for_the_right_reason() {
    let pki = TestPki::new();
    let relay = RelayServer::bind(relay_config(&pki)).await.unwrap();
    let documents = relay.held_documents();
    let (relay, stop_relay) = serve(relay);

    let error = establish_tunnel(relay.clone(), &pki.a).await.unwrap_err();
    assert!(error.contains("503"), "before the relay is told: {error}");

    tell(&documents, &pki, &a_and_b_bound_both_ways());
    let node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let unknown = pki.identity(CONNECTOR_C, &IdentityShape::Valid);
    let candidates = Candidates {
        relays: vec![HttpsUrl::parse(&relay.to_string()).unwrap()],
        expected_address: None,
    };
    let opened = timeout(TEST_TIMEOUT, open_tunnel(candidates, unknown, false))
        .await
        .unwrap();
    assert!(
        matches!(opened, Err(OpenError::UnknownConnector)),
        "once it has been told: {opened:?}"
    );

    close(node_a).await;
    let _ = stop_relay.send(());
}

/// Without the control plane, a relay goes on as it was: machines already
/// connected keep talking, and for an hour a machine connecting is let in on
/// what the relay holds. That nobody new is let in after the hour is shown
/// in the relay's own tests, on a clock that need not wait for it.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_control_plane_machines_carry_on_and_are_let_in_for_an_hour() {
    let pki = TestPki::new();
    let (relay, stop_relay, documents) =
        start_relay_holding(&pki, &a_and_b_bound_both_ways()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();

    documents.mark_control_lost(tokio::time::Instant::now());
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();
    let ping = icmp::echo_request(NODE_A, NODE_B, 46, 1, b"still here");
    node_a.send_packet(&ping).await.unwrap();
    assert_eq!(next_packet(&mut node_b).await.as_bytes(), ping.as_bytes());

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone 13.5: reaching what is behind a connector
// ---------------------------------------------------------------------------

/// A database behind connector B, which runs no agent, and its neighbour.
const BEHIND_B: Ip = Ip::new(10, 0, 5, 20);
const BESIDE_IT: Ip = Ip::new(10, 0, 5, 21);

fn behind_b() -> ipnet::Ipv4Net {
    "10.0.5.0/24".parse().unwrap()
}

/// A binding of A to everything in 10.0.5.0/24 behind B, as the documents
/// at its two ends hold it.
fn a_reaching_behind_b() -> Told {
    let grant = |address: Ip| {
        Grant::behind(
            OverlayAddress::new(address),
            behind_b(),
            GrantProtocol::Any,
            vec![],
        )
        .unwrap()
    };
    a_and_b(
        ConnectorPolicy::new(vec![grant(NODE_B)], vec![]),
        ConnectorPolicy::new(vec![], vec![grant(NODE_A)]),
    )
}

/// Sends `packet` until the other machine hears it. B's offer travels to its
/// relay by another path than A's packets, so the first may arrive before
/// the relay has acted on the offer, and be dropped for want of a route.
async fn reaches_once_routed(
    from: &mut ConnectIpTunnel,
    to: &mut ConnectIpTunnel,
    packet: &IpPacket,
) {
    for _ in 0..20 {
        from.send_packet(packet).await.unwrap();
        if let Ok(heard) = timeout(Duration::from_millis(500), to.recv_packet()).await {
            assert_eq!(heard.unwrap().as_bytes(), packet.as_bytes());
            return;
        }
    }
    panic!("{packet:?} never arrived");
}

/// A reaches a machine behind B through B, and the machine's answer comes
/// back. Before B says it can deliver there, nothing is sent to it; and B
/// may send only from what its document says it fronts, and only answers.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_behind_a_connector_is_reached_through_it_and_answers() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay_serving(&pki, a_reaching_behind_b()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();
    let web = (NODE_A, 40_000);
    let database = (BEHIND_B, 53);

    // Nothing is routed behind B until B offers: this is dropped, not sent
    // to a machine that may not be able to deliver it.
    node_a
        .send_packet(&udp(web, database, b"too soon"))
        .await
        .unwrap();
    hears_only_the_relay(&mut node_a, NODE_A, 50).await;
    hears_only_the_relay(&mut node_b, NODE_B, 51).await;

    node_b
        .offer_routes(&[Route::covering_range(behind_b())])
        .await
        .unwrap();
    let query = udp(web, database, b"query");
    reaches_once_routed(&mut node_a, &mut node_b, &query).await;

    // Its neighbour was not asked, and B was not asked at all.
    let unasked = udp((BESIDE_IT, 53), web, b"unasked");
    node_b.send_packet(&unasked).await.unwrap();
    is_told_of_the_refusal_of(&mut node_b, &unasked).await;
    let answer = udp(database, web, b"answer");
    node_b.send_packet(&answer).await.unwrap();
    assert_eq!(next_packet(&mut node_a).await.as_bytes(), answer.as_bytes());

    // An address B does not front is not B's to send from, and one behind
    // B is not A's.
    let elsewhere = (Ip::new(10, 0, 6, 1), 53);
    node_b
        .send_packet(&udp(elsewhere, web, b"spoofed"))
        .await
        .unwrap();
    hears_only_the_relay(&mut node_b, NODE_B, 52).await;
    node_a
        .send_packet(&udp(database, (NODE_B, 53), b"spoofed"))
        .await
        .unwrap();
    hears_only_the_relay(&mut node_a, NODE_A, 53).await;
    hears_only_the_relay(&mut node_b, NODE_B, 54).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

/// The same across two relays: A's relay finds B by B's own address, and
/// B's relay delivers the packet because B said it can.
#[tokio::test(flavor = "multi_thread")]
async fn a_machine_behind_a_connector_on_another_relay_is_reached_and_answers() {
    let pki = TestPki::new();
    let ((first, stop_first), (second, stop_second)) =
        start_two_relays_serving(&pki, &a_reaching_behind_b()).await;
    let mut node_a = establish_tunnel(first, &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(second, &pki.b).await.unwrap();
    let web = (NODE_A, 40_000);
    let database = (BEHIND_B, 53);

    node_b
        .offer_routes(&[Route::covering_range(behind_b())])
        .await
        .unwrap();
    reaches_once_routed(&mut node_a, &mut node_b, &udp(web, database, b"query")).await;
    let answer = udp(database, web, b"answer");
    node_b.send_packet(&answer).await.unwrap();
    assert_eq!(next_packet(&mut node_a).await.as_bytes(), answer.as_bytes());

    close(node_a).await;
    close(node_b).await;
    let _ = stop_first.send(());
    let _ = stop_second.send(());
}

/// Offering a range is not being given it. Of what B offers, the relay
/// routes only what B's document says B fronts, so a machine cannot attract
/// traffic for a range by claiming it.
#[tokio::test(flavor = "multi_thread")]
async fn a_range_offered_that_the_document_does_not_front_is_not_routed() {
    let pki = TestPki::new();
    let other_range: ipnet::Ipv4Net = "10.0.6.0/24".parse().unwrap();
    let reaching = |range| {
        Grant::behind(
            OverlayAddress::new(NODE_B),
            range,
            GrantProtocol::Any,
            vec![],
        )
        .unwrap()
    };
    let fronting = Grant::behind(
        OverlayAddress::new(NODE_A),
        behind_b(),
        GrantProtocol::Any,
        vec![],
    )
    .unwrap();
    // A's document says both ranges are behind B; B's says only the first.
    let told = a_and_b(
        ConnectorPolicy::new(vec![reaching(behind_b()), reaching(other_range)], vec![]),
        ConnectorPolicy::new(vec![], vec![fronting]),
    );
    let (relay, stop_relay) = start_relay_serving(&pki, told).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();
    let web = (NODE_A, 40_000);

    node_b
        .offer_routes(&[
            Route::covering_range(behind_b()),
            Route::covering_range(other_range),
        ])
        .await
        .unwrap();
    reaches_once_routed(
        &mut node_a,
        &mut node_b,
        &udp(web, (BEHIND_B, 53), b"fronted"),
    )
    .await;

    node_a
        .send_packet(&udp(web, (Ip::new(10, 0, 6, 1), 53), b"claimed only"))
        .await
        .unwrap();
    hears_only_the_relay(&mut node_a, NODE_A, 55).await;
    hears_only_the_relay(&mut node_b, NODE_B, 56).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

/// Routes follow the documents on open tunnels. A binding to a range gives
/// A a route to it without reconnecting, and B's earlier offer is routed as
/// soon as B's document says B fronts it. Removed, A loses the route and the
/// next packet is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_binding_to_a_range_is_routed_on_open_tunnels_and_removed_from_them() {
    let pki = TestPki::new();
    let (relay, stop_relay, documents) = start_relay_holding(&pki, &no_bindings()).await;
    let mut node_a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let mut node_b = establish_tunnel(relay, &pki.b).await.unwrap();
    let query = udp((NODE_A, 40_000), (BEHIND_B, 53), b"query");
    assert_eq!(
        advertised_routes(&mut node_a).await,
        [Route::covering(acme())]
    );

    // Offered before any binding names the range: not routed yet, but kept.
    node_b
        .offer_routes(&[Route::covering_range(behind_b())])
        .await
        .unwrap();

    tell(&documents, &pki, &a_reaching_behind_b());
    assert_eq!(
        advertised_routes(&mut node_a).await,
        [Route::covering(acme()), Route::covering_range(behind_b())]
    );
    reaches_once_routed(&mut node_a, &mut node_b, &query).await;

    tell(&documents, &pki, &no_bindings());
    assert_eq!(
        advertised_routes(&mut node_a).await,
        [Route::covering(acme())]
    );
    node_a.send_packet(&query).await.unwrap();
    is_told_of_the_refusal_of(&mut node_a, &query).await;
    hears_only_the_relay(&mut node_b, NODE_B, 57).await;

    close(node_a).await;
    close(node_b).await;
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone 9: a connector is who its certificate says, and nobody else
// ---------------------------------------------------------------------------

/// Tries to open a tunnel and reports only whether, and why, it failed.
///
/// TLS 1.3 finishes the client's half of the handshake before the server has
/// judged the client's certificate, so a refusal can surface either while
/// connecting or on the first request. Either way the connector gets no
/// tunnel, which is all these tests need to know.
async fn refused(relay: HttpsEndpoint, tls: &ClientTls) -> String {
    match establish_tunnel(relay, tls).await {
        Ok(_) => panic!("{:?} must not be admitted", tls.identity),
        Err(error) => error,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connector_is_admitted_as_the_identity_in_its_certificate() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    // Same machine, same trust; only the certificate differs, and so does
    // the address the relay assigns.
    let a = establish_tunnel(relay.clone(), &pki.a).await.unwrap();
    let b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();
    assert_eq!(a.assigned_address(), OverlayAddress::new(NODE_A));
    assert_eq!(b.assigned_address(), OverlayAddress::new(NODE_B));

    timeout(TEST_TIMEOUT, a.close()).await.unwrap().unwrap();
    timeout(TEST_TIMEOUT, b.close()).await.unwrap().unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_without_a_client_certificate_is_refused() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let outcome = timeout(
        TEST_TIMEOUT,
        Box::pin(connect_without_a_certificate(
            &relay,
            &pki.path(pki_files::ROOT_CERT),
        )),
    )
    .await
    .unwrap();
    assert!(
        outcome.is_err(),
        "a client that presents no certificate must not get a working connection"
    );
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_from_an_unrelated_ca_is_refused() {
    let pki = TestPki::new();
    let stranger = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    // The stranger's connector names a connector the relay knows, and trusts
    // the right root for the relay. Only its issuer is wrong.
    let impostor = ClientTls {
        trust: pki.a.trust.clone(),
        identity: stranger.a.identity.clone(),
    };
    let error = refused(relay, &impostor).await;
    assert!(
        !error.contains("403"),
        "refused at the handshake, not by admission: {error}"
    );
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_certificate_is_refused() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let expired = pki.identity(CONNECTOR_A, &IdentityShape::Expired);
    let error = refused(relay, &expired).await;
    assert!(
        !error.contains("403"),
        "refused at the handshake, not by admission: {error}"
    );
    let _ = stop_relay.send(());
}

/// Chord's root signs server certificates as well as the connector CA. A
/// certificate it signed directly is therefore not a connector, however it
/// is named.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_signed_by_the_root_rather_than_the_connector_ca_is_refused() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let root_signed = pki.identity(CONNECTOR_A, &IdentityShape::SignedByRoot);
    refused(relay, &root_signed).await;
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_from_another_trust_domain_is_refused() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let production = TrustDomain::parse(TrustDomain::PRODUCTION).unwrap();
    let elsewhere = pki.identity(CONNECTOR_A, &IdentityShape::InTrustDomain(production));
    refused(relay, &elsewhere).await;
    let _ = stop_relay.send(());
}

/// Opens a QUIC connection that trusts the relay but presents no client
/// certificate, and sends one request on it. Returns whether that worked.
///
/// `RelayClient` always presents an identity, which is right for the agent
/// and wrong for this test, so it talks to tokio-quiche directly.
async fn connect_without_a_certificate(relay: &HttpsEndpoint, root: &Path) -> Result<(), String> {
    use std::sync::{Arc, Mutex};

    use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
    use tokio_quiche::http3::settings::Http3Settings;
    use tokio_quiche::quic::ConnectionHook;
    use tokio_quiche::settings::{CertificateKind, Hooks, QuicSettings, TlsCertificatePaths};
    use tokio_quiche::{ClientH3Driver, ConnectionParams};

    struct TrustOnly(Mutex<Option<SslContextBuilder>>);
    impl ConnectionHook for TrustOnly {
        fn create_custom_ssl_context_builder(
            &self,
            _paths: TlsCertificatePaths<'_>,
        ) -> Option<SslContextBuilder> {
            self.0.lock().unwrap().take()
        }
    }

    let mut context = SslContextBuilder::new(SslMethod::tls()).unwrap();
    context.set_ca_file(root).unwrap();
    context.set_verify(SslVerifyMode::PEER);
    let root = root.to_str().unwrap();

    let mut settings = QuicSettings::default();
    settings.verify_peer = true;
    settings.max_idle_timeout = Some(Duration::from_secs(2));
    let hooks = Hooks {
        connection_hook: Some(Arc::new(TrustOnly(Mutex::new(Some(context))))),
    };
    let params = ConnectionParams::new_client(
        settings,
        Some(TlsCertificatePaths {
            cert: root,
            private_key: root,
            kind: CertificateKind::X509,
        }),
        hooks,
    );

    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(relay.address()).await.unwrap();
    let socket = tokio_quiche::socket::Socket::try_from(socket).unwrap();
    let (driver, mut controller) = ClientH3Driver::new(Http3Settings::default());
    Box::pin(tokio_quiche::quic::connect_with_config(
        socket, None, &params, driver,
    ))
    .await
    .map_err(|error| error.to_string())?;

    // The client may believe the handshake finished. Whether the relay agreed
    // shows in whether the connection is still there to carry an event.
    match timeout(
        Duration::from_secs(5),
        controller.event_receiver_mut().recv(),
    )
    .await
    {
        Ok(Some(tokio_quiche::http3::driver::ClientH3Event::Core(
            tokio_quiche::http3::driver::H3Event::ConnectionError(error),
        ))) => Err(error.to_string()),
        Ok(None) => Err("connection closed".to_owned()),
        Ok(Some(_)) | Err(_) => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Milestone 9: a connector enrolls with a one-time token, then connects
// ---------------------------------------------------------------------------

use chord_ca::enrollment::Enrollment;
use chord_ca::server::{CaServer, CaServerConfig};
use chord_ca::store::InMemoryEnrollmentStore;
use chord_connector::enroll::{EnrollError, EnrollmentRequest, enroll};
use chord_connector::identity::IdentityStore;
use chord_identity::ConnectorAuthority;

const A_WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const AN_HOUR: Duration = Duration::from_secs(60 * 60);

/// A running certificate authority for `pki`, with an empty token store.
struct TestEnrollment {
    endpoint: HttpsEndpoint,
    store: Arc<InMemoryEnrollmentStore>,
    _stop: oneshot::Sender<()>,
}

async fn start_enrollment(pki: &TestPki) -> TestEnrollment {
    let authority =
        Arc::new(ConnectorAuthority::load(pki.pki.dir(), development(), A_WEEK).unwrap());
    let store = Arc::new(InMemoryEnrollmentStore::new());
    let server = CaServer::bind(
        CaServerConfig {
            enroll_listen: (Ipv4Addr::LOCALHOST, 0).into(),
            cert: &pki.path(pki_files::CA_SERVER_CERT),
            key: &pki.path(pki_files::CA_SERVER_KEY),
        },
        Enrollment::new(Arc::clone(&store) as _, authority),
    )
    .await
    .unwrap();
    let enroll_port = server.enrollment_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(server.run_until(async {
        let _ = stopped.await;
    }));
    TestEnrollment {
        endpoint: HttpsEndpoint::parse(&format!("https://127.0.0.1:{enroll_port}")).unwrap(),
        store,
        _stop: stop,
    }
}

fn fresh_identity_dir(pki: &TestPki, name: &str) -> PathBuf {
    let dir = pki.pki.dir().join(format!("enrolled-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn enrollment_request(
    pki: &TestPki,
    endpoint: &HttpsEndpoint,
    connector_id: &str,
    token: chord_common::enrollment::EnrollmentToken,
) -> EnrollmentRequest {
    EnrollmentRequest {
        endpoint: endpoint.clone(),
        connector: connector(connector_id),
        token,
        trust: TlsTrust::CaFile(pki.path(pki_files::ROOT_CERT)),
    }
}

/// The whole first-run path: token in, key generated here, certificate back,
/// and the relay admits the connector as the one the token was created for.
#[tokio::test(flavor = "multi_thread")]
async fn a_connector_enrolls_with_a_token_and_is_admitted() {
    let pki = TestPki::new();
    let ca = start_enrollment(&pki).await;
    let (relay, stop_relay) = start_relay(&pki).await;

    let token = ca.store.issue(connector(CONNECTOR_A), AN_HOUR).unwrap();
    let dir = fresh_identity_dir(&pki, "a");
    let identity = IdentityStore::new(&dir);
    assert!(!identity.is_enrolled());

    timeout(
        TEST_TIMEOUT,
        enroll(
            &enrollment_request(&pki, &ca.endpoint, CONNECTOR_A, token),
            &identity,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(identity.is_enrolled());

    let tunnel = establish_tunnel(relay, &pki.tls_for(&dir)).await.unwrap();
    assert_eq!(tunnel.assigned_address(), OverlayAddress::new(NODE_A));

    timeout(TEST_TIMEOUT, tunnel.close())
        .await
        .unwrap()
        .unwrap();
    let _ = stop_relay.send(());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enrollment_token_works_exactly_once() {
    let pki = TestPki::new();
    let ca = start_enrollment(&pki).await;
    let token = ca.store.issue(connector(CONNECTOR_A), AN_HOUR).unwrap();
    let request = enrollment_request(&pki, &ca.endpoint, CONNECTOR_A, token);

    enroll(
        &request,
        &IdentityStore::new(fresh_identity_dir(&pki, "first")),
    )
    .await
    .unwrap();
    let second = enroll(
        &request,
        &IdentityStore::new(fresh_identity_dir(&pki, "second")),
    )
    .await;
    assert!(
        matches!(second, Err(EnrollError::Refused { status: 403, .. })),
        "a used token must be refused, got {second:?}"
    );
}

/// A token is bound to the connector it was created for. Presenting it as
/// another connector is refused, and refused exactly as an unknown token is,
/// so the caller cannot tell which tokens exist.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_cannot_enroll_another_connector() {
    let pki = TestPki::new();
    let ca = start_enrollment(&pki).await;
    let token = ca.store.issue(connector(CONNECTOR_A), AN_HOUR).unwrap();

    let as_b = enrollment_request(&pki, &ca.endpoint, CONNECTOR_B, token);
    let dir = fresh_identity_dir(&pki, "as-b");
    let refused = enroll(&as_b, &IdentityStore::new(&dir)).await;
    assert!(
        matches!(refused, Err(EnrollError::Refused { status: 403, .. })),
        "got {refused:?}"
    );
    assert!(
        !IdentityStore::new(&dir).is_enrolled(),
        "nothing may be saved"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_enrollment_token_is_refused() {
    let pki = TestPki::new();
    let ca = start_enrollment(&pki).await;
    let token = ca
        .store
        .issue(connector(CONNECTOR_A), Duration::ZERO)
        .unwrap();

    let result = enroll(
        &enrollment_request(&pki, &ca.endpoint, CONNECTOR_A, token),
        &IdentityStore::new(fresh_identity_dir(&pki, "late")),
    )
    .await;
    assert!(
        matches!(result, Err(EnrollError::Refused { status: 403, .. })),
        "got {result:?}"
    );
}

/// An agent must not hand a token to a server it cannot verify: that server
/// could be anyone, and the token would be theirs.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_will_not_enroll_with_an_unverified_server() {
    let pki = TestPki::new();
    let stranger = TestPki::new();
    let ca = start_enrollment(&pki).await;
    let token = ca.store.issue(connector(CONNECTOR_A), AN_HOUR).unwrap();

    let mut request = enrollment_request(&pki, &ca.endpoint, CONNECTOR_A, token);
    request.trust = TlsTrust::CaFile(stranger.path(pki_files::ROOT_CERT));
    let result = enroll(
        &request,
        &IdentityStore::new(fresh_identity_dir(&pki, "mitm")),
    )
    .await;
    assert!(
        matches!(result, Err(EnrollError::Unreachable(_))),
        "got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Milestone A35: a connector in proxy mode needs no device and no privileges
// ---------------------------------------------------------------------------

use chord_ca::permissions::{Compiled, CompiledConnector};
use chord_connector::config::{ConfigurationSource, ConnectorMode, ResolvedAgentConfig};
use chord_connector::node::OverlayNode;

/// The signed file `chord ca sign` would write for A alone: A in Acme at
/// its address, using `relay`, with `policy` and `ports`.
fn signed_file_for_a(
    pki: &TestPki,
    relay: &HttpsEndpoint,
    policy: ConnectorPolicy,
    ports: Vec<Port>,
) -> Vec<u8> {
    let compiled = Compiled {
        network: acme(),
        connectors: vec![CompiledConnector {
            name: "a".to_owned(),
            id: connector(CONNECTOR_A),
            address: OverlayAddress::new(NODE_A),
            relays: vec![HttpsUrl::parse(&relay.to_string()).unwrap()],
            policy,
            ports,
            ssh: None,
        }],
    };
    chord_ca::sign::sign(pki.pki.dir(), development(), &compiled, AN_HOUR).unwrap()
}

/// A in proxy mode, connected to `relay` from a signed file as `join`
/// leaves it, with `policy` and `ports`. Not yet running.
async fn proxy_mode_a(
    pki: &TestPki,
    relay: &HttpsEndpoint,
    policy: ConnectorPolicy,
    ports: Vec<Port>,
) -> OverlayNode {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = format!("proxy-a-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let dir = fresh_identity_dir(pki, &name);
    pki.pki
        .issue_identity(&dir, connector(CONNECTOR_A), &IdentityShape::Valid)
        .unwrap();
    let signed = pki.pki.dir().join(format!("{name}.signed"));
    std::fs::write(&signed, signed_file_for_a(pki, relay, policy, ports)).unwrap();

    timeout(
        TEST_TIMEOUT,
        OverlayNode::connect(ResolvedAgentConfig {
            source: ConfigurationSource::SignedFile(signed),
            relay_override: None,
            interface_name: "chord0".to_owned(),
            mode: ConnectorMode::Proxy,
            tls: pki.tls_for(&dir),
            identity_dir: dir,
            identity_secret: None,
            enrollment: None,
        }),
    )
    .await
    .unwrap()
    .unwrap()
}

/// A whole node in proxy mode, run from a signed file as `join` leaves it:
/// it connects with no TUN device, and the stack inside it answers B's ping
/// through the relay from A's address. Needs no root, so it runs anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_mode_node_is_pinged_through_the_relay() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;

    let node = proxy_mode_a(&pki, &relay, bound_both_ways_with(NODE_B), Vec::new()).await;
    assert_eq!(node.address(), OverlayAddress::new(NODE_A));
    let running = tokio::spawn(node.run());

    let mut b = establish_tunnel(relay, &pki.b).await.unwrap();
    let ping = icmp::echo_request(NODE_B, NODE_A, 0x0a35, 1, b"proxy mode");
    b.send_packet(&ping).await.unwrap();
    let reply = next_packet(&mut b).await;

    assert_eq!(reply.source(), NODE_A);
    assert_eq!(reply.destination(), NODE_B);
    assert_eq!(icmp::echo_identity(&reply), Some((0x0a35, 1)));

    running.abort();
    close(b).await;
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone A36: a port on a connector is a host in the customer's network
// ---------------------------------------------------------------------------

use std::collections::VecDeque;

use chord_common::Port;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The port on B that echoes, standing in for a database or web server.
const ECHO_PORT: u16 = 7;

/// A local port nothing listens on now. Another program could take it
/// before the node does, but tests here run alone on their ports.
fn free_local_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `local` on A, standing for the echo port on B.
fn port_to_b_echo(local: u16) -> Port {
    Port::new(PortRange::new(local, local).unwrap(), NODE_B, ECHO_PORT).unwrap()
}

/// Packets between B's stack and B's tunnel.
#[derive(Default)]
struct Queues {
    received: VecDeque<Vec<u8>>,
    to_send: VecDeque<Vec<u8>>,
}

struct Received(Vec<u8>);
struct Sending<'a>(&'a mut VecDeque<Vec<u8>>);

impl RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl TxToken for Sending<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

impl Device for Queues {
    type RxToken<'a> = Received;
    type TxToken<'a> = Sending<'a>;

    fn receive(
        &mut self,
        _: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.received.pop_front()?;
        Some((Received(packet), Sending(&mut self.to_send)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(Sending(&mut self.to_send))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = 1280;
        capabilities
    }
}

/// B as a machine with a TCP server on `ECHO_PORT` that sends back whatever
/// it is sent, on a stack of its own carried by B's tunnel. Runs until the
/// task is ended.
async fn echo_as_b(mut tunnel: ConnectIpTunnel) {
    let mut queues = Queues::default();
    let now = smoltcp::time::Instant::now;
    let mut stack = Interface::new(Config::new(HardwareAddress::Ip), &mut queues, now());
    stack.update_ip_addrs(|addresses| {
        addresses
            .push(IpCidr::new(IpAddress::Ipv4(NODE_B), 16))
            .unwrap();
    });
    let mut sockets = SocketSet::new(Vec::new());
    let server = sockets.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 4096]),
        tcp::SocketBuffer::new(vec![0; 4096]),
    ));
    loop {
        stack.poll(now(), &mut queues, &mut sockets);
        let socket = sockets.get_mut::<tcp::Socket>(server);
        if !socket.is_open() {
            socket.listen(ECHO_PORT).unwrap();
        }
        if socket.can_recv() && socket.can_send() {
            let received = socket.recv(|bytes| (bytes.len(), bytes.to_vec())).unwrap();
            socket.send_slice(&received).unwrap();
        }
        stack.poll(now(), &mut queues, &mut sockets);
        while let Some(packet) = queues.to_send.pop_front() {
            let packet = IpPacket::parse(Bytes::from(packet)).unwrap();
            tunnel.send_packet(&packet).await.unwrap();
        }

        let wait = stack
            .poll_delay(now(), &sockets)
            .map_or(Duration::from_millis(50), Duration::from)
            .min(Duration::from_millis(50));
        if let Ok(packet) = timeout(wait, tunnel.recv_packet()).await {
            queues
                .received
                .push_back(packet.unwrap().as_bytes().to_vec());
        }
    }
}

/// Connects to `local` on this machine, waiting while A starts listening.
async fn connect_to_local(local: u16) -> TcpStream {
    timeout(TEST_TIMEOUT, async {
        loop {
            match TcpStream::connect((Ipv4Addr::LOCALHOST, local)).await {
                Ok(stream) => return stream,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("A should listen on its port")
}

/// An application on A's machine connects to A's port as if it were the
/// host, and what it sends reaches the echo on B through the relay and
/// comes back. No device and no privileges, so it runs on a laptop.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_on_a_proxy_mode_node_reaches_b() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay(&pki).await;
    let b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();
    let echo = tokio::spawn(echo_as_b(b));

    let local = free_local_port();
    let node = proxy_mode_a(
        &pki,
        &relay,
        bound_both_ways_with(NODE_B),
        vec![port_to_b_echo(local)],
    )
    .await;
    let running = tokio::spawn(node.run());

    let mut application = connect_to_local(local).await;
    application.write_all(b"a port is a host").await.unwrap();
    let mut echoed = [0; 16];
    timeout(TEST_TIMEOUT, application.read_exact(&mut echoed))
        .await
        .expect("the echo should come back")
        .unwrap();
    assert_eq!(&echoed, b"a port is a host");

    running.abort();
    echo.abort();
    let _ = stop_relay.send(());
}

/// A port permits nothing: with no permission to reach B, the connection
/// the port accepts is ended at once, and nothing hangs.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_without_a_permission_is_closed_at_once() {
    let pki = TestPki::new();
    let (relay, stop_relay) = start_relay_serving(&pki, no_bindings()).await;
    let b = establish_tunnel(relay.clone(), &pki.b).await.unwrap();
    let echo = tokio::spawn(echo_as_b(b));

    let local = free_local_port();
    let node = proxy_mode_a(
        &pki,
        &relay,
        ConnectorPolicy::none(),
        vec![port_to_b_echo(local)],
    )
    .await;
    let running = tokio::spawn(node.run());

    let mut application = connect_to_local(local).await;
    let _ = application.write_all(b"anyone there?").await;
    let mut buffer = [0; 16];
    let ended = timeout(Duration::from_secs(1), application.read(&mut buffer))
        .await
        .expect("the connection should end within a second");
    assert!(
        matches!(ended, Ok(0) | Err(_)),
        "nothing should come back: {ended:?}"
    );

    running.abort();
    echo.abort();
    let _ = stop_relay.send(());
}

// ---------------------------------------------------------------------------
// Milestone A45: nothing readable in the middle
// ---------------------------------------------------------------------------

use std::sync::Mutex;

use chord_connector::encryption::{EncryptedWith, Encryption};
use chord_relay::print_traffic::TrafficPrinter;

/// Everything a relay printed, for the test that started it to search.
#[derive(Clone, Default)]
struct Printed(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Printed {
    fn contains(&self, phrase: &str) -> bool {
        String::from_utf8_lossy(&self.0.lock().unwrap()).contains(phrase)
    }
}

/// One end: a tunnel, and what encrypts before it.
struct EncryptingNode {
    tunnel: ConnectIpTunnel,
    encryption: Encryption,
}

impl EncryptingNode {
    /// The connector `id` at `address`, which may exchange anything with
    /// `other`, the connector at the other address.
    async fn start(
        relay: HttpsEndpoint,
        pki: &TestPki,
        (id, address): (&str, Ip),
        other: (&str, Ip),
    ) -> Self {
        let dir = pki.pki.dir().join(format!("encrypting-{id}"));
        pki.pki
            .issue_identity(&dir, connector(id), &IdentityShape::Valid)
            .unwrap();
        let mut encryption = Encryption::new(
            connector(id),
            development(),
            OverlayAddress::new(address),
            IdentityStore::new(&dir).proof().unwrap(),
            EncryptedWith::new(),
        )
        .unwrap();
        let grant = Grant::new(OverlayAddress::new(other.1), GrantProtocol::Any, vec![])
            .unwrap()
            .with_connector(connector(other.0));
        let anchors =
            TrustAnchors::from_pem(&std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap())
                .unwrap();
        let configuration = ConnectorConfiguration::new(
            vec![HttpsUrl::parse("https://127.0.0.1:4433").unwrap()],
            acme(),
            OverlayAddress::new(address),
            ConnectorPolicy::new(vec![grant.clone()], vec![grant]),
            anchors,
            RenewalOverrides::none(),
            Vec::new(),
        )
        .unwrap();
        encryption.follow(&configuration, std::time::Instant::now());
        Self {
            tunnel: establish_tunnel(relay, &pki.tls_for(&dir)).await.unwrap(),
            encryption,
        }
    }

    /// Does what a running node does until a packet for this machine arrives.
    async fn next_delivered(&mut self) -> IpPacket {
        let mut due = tokio::time::interval(Duration::from_millis(50));
        loop {
            let delivered = tokio::select! {
                packet = self.tunnel.recv_packet() => {
                    self.encryption.open(packet.unwrap(), std::time::Instant::now())
                }
                _ = due.tick() => {
                    self.encryption.tick(std::time::Instant::now());
                    None
                }
            };
            while let Some(packet) = self.encryption.next_to_send() {
                self.tunnel.send_packet(&packet).await.unwrap();
            }
            if let Some(packet) = delivered {
                return packet;
            }
        }
    }
}

/// The promise of A45, against a real relay that prints all it handles: what
/// one connector sends another arrives, and is nowhere in what the relay had.
/// The same phrase sent as it is does turn up, so the search is known to work.
#[tokio::test(flavor = "multi_thread")]
async fn a_phrase_sent_between_two_connectors_is_nowhere_in_what_the_relay_handled() {
    const PHRASE: &str = "the phrase only two machines may read";
    let pki = TestPki::new();
    let printed = Printed::default();
    let config = LoadedRelayConfig {
        print_traffic: Some(TrafficPrinter::new(printed.clone())),
        ..relay_config(&pki)
    };
    let server = RelayServer::bind(config).await.unwrap();
    tell(&server.held_documents(), &pki, &a_and_b_bound_both_ways());
    let (relay, stop_relay) = serve(server);

    let (a, b) = ((CONNECTOR_A, NODE_A), (CONNECTOR_B, NODE_B));
    let mut node_a = EncryptingNode::start(relay.clone(), &pki, a, b).await;
    let mut node_b = EncryptingNode::start(relay, &pki, b, a).await;

    let ping = icmp::echo_request(NODE_A, NODE_B, 7, 1, PHRASE.as_bytes());
    let waiting = node_a
        .encryption
        .seal(ping.clone(), std::time::Instant::now());
    assert_eq!(waiting, None, "it waits for a key");
    let arrived = timeout(TEST_TIMEOUT, async {
        tokio::select! {
            packet = node_b.next_delivered() => packet,
            _ = node_a.next_delivered() => panic!("nothing is sent to A"),
        }
    })
    .await
    .unwrap();
    assert_eq!(arrived, ping);
    assert!(printed.contains("encrypted by the connectors"));
    assert!(!printed.contains(PHRASE));

    node_a.tunnel.send_packet(&ping).await.unwrap();
    // The last message about keys can arrive after the packet it was for.
    let readable = timeout(TEST_TIMEOUT, async {
        loop {
            let packet = node_b.tunnel.recv_packet().await.unwrap();
            if !KeyAgreement::is_in(&packet) {
                return packet;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(readable, ping);
    assert!(printed.contains(PHRASE));
    let _ = stop_relay.send(());
}
