//! Proxy mode's side of the interface seam: a [`NetworkInterface`] whose
//! other side is a TCP/IP stack running inside this process, not the
//! kernel.
//!
//! In TUN mode the kernel owns the overlay address on `chord0`, and making
//! that device needs root or `CAP_NET_ADMIN`. Here the stack (`smoltcp`)
//! owns the address instead and builds its own packets, so nothing is asked
//! of the operating system and the connector runs as an ordinary user.
//! Packets from the tunnel are fed into the stack; packets the stack wants
//! to send come back out of [`NetworkInterface::read_packet`], exactly as
//! the kernel's would from `chord0`.
//!
//! The stack also opens TCP connections of its own, from the overlay address
//! ([`UserSpaceInterface::connect`]), so a port on a proxy-mode connector can
//! be carried to a host. Their packets leave through `read_packet` like any
//! other, so they pass the same policy check and the same tunnel. The node
//! and those connections each hold a [`SharedStack`], the one stack behind a
//! lock, so neither waits on the other while it waits for packets.

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use chord_common::error::TransportError;
use chord_common::interface::NetworkInterface;
use chord_common::ip::OverlayAddress;
use chord_common::packet::{INTERFACE_MTU, IpPacket};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{AnySocket, tcp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpEndpoint, IpProtocol,
};
use tokio::sync::Notify;
use tokio::sync::futures::Notified;

/// The overlay address, held by a user-space stack that answers for it.
pub struct UserSpaceInterface {
    stack: Interface,
    address: Ipv4Addr,
    sockets: SocketSet<'static>,
    /// The connections the other side accepted, to tell one it later closed
    /// from one it refused: smoltcp leaves both simply closed.
    accepted: HashSet<SocketHandle>,
    /// Connections removed while still closing, forgotten once they have.
    finishing: HashSet<SocketHandle>,
    /// The local port the next connection tries first.
    next_port: u16,
    queues: PacketQueues,
    /// Signalled whenever a packet is written in, so a waiting read polls
    /// the stack again for whatever it now wants to send.
    written: Notify,
}

impl std::fmt::Debug for UserSpaceInterface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserSpaceInterface")
            .field("addresses", &self.stack.ip_addrs())
            .finish_non_exhaustive()
    }
}

impl UserSpaceInterface {
    /// A stack holding `address` and nothing else, answering ICMP echo for
    /// it. Needs no privileges.
    pub fn new(address: OverlayAddress) -> Result<Self, TransportError> {
        let refused = |reason: &str| TransportError::Configure {
            action: format!("give proxy mode's stack the address {address}"),
            reason: reason.to_owned(),
        };
        let ipv4 = address.as_ipv4();
        let address = IpAddress::Ipv4(ipv4);
        // smoltcp panics on an address that is not unicast; the relay chose
        // this one, so it is checked here rather than trusted.
        if !address.is_unicast() {
            return Err(refused("it is not a unicast address"));
        }

        let mut queues = PacketQueues::default();
        let mut stack = Interface::new(Config::new(HardwareAddress::Ip), &mut queues, now());
        let mut pushed = Ok(());
        stack.update_ip_addrs(|addresses| {
            pushed = addresses.push(IpCidr::new(address, 32));
        });
        pushed.map_err(|_| refused("the stack holds no more addresses"))?;

        Ok(Self {
            stack,
            address: ipv4,
            sockets: SocketSet::new(Vec::new()),
            accepted: HashSet::new(),
            finishing: HashSet::new(),
            next_port: FIRST_LOCAL_PORT,
            queues,
            written: Notify::new(),
        })
    }

    /// Opens a TCP connection from the overlay address to `to`. It is under
    /// way once this returns; [`Self::pump`] says when it is refused.
    pub fn connect(&mut self, to: SocketAddrV4) -> Result<SocketHandle, TransportError> {
        let refused = |reason: String| TransportError::Configure {
            action: format!("open a connection to {to} in proxy mode's stack"),
            reason,
        };
        let local_port = self
            .free_port()
            .ok_or_else(|| refused("every local port is in use".to_owned()))?;
        let mut socket = tcp::Socket::new(socket_buffer(), socket_buffer());
        socket
            .connect(
                self.stack.context(),
                (IpAddress::Ipv4(*to.ip()), to.port()),
                (IpAddress::Ipv4(self.address), local_port),
            )
            .map_err(|error| refused(error.to_string()))?;
        let handle = self.sockets.add(socket);
        self.poll_and_wake();
        Ok(handle)
    }

    /// Moves what the connection received onto the end of `inbound`, and as
    /// much of `outbound` as it will take into the connection, removing that
    /// from `outbound`. Says whether the connection is still open.
    pub fn pump(
        &mut self,
        handle: SocketHandle,
        inbound: &mut Vec<u8>,
        outbound: &mut Vec<u8>,
    ) -> SocketState {
        let Some(socket) = self.tcp(handle) else {
            return SocketState::ClosedByPeer;
        };
        // The receive buffer is a ring, so what it holds may come in two
        // pieces.
        while socket.can_recv() {
            let taken = socket.recv(|received| {
                inbound.extend_from_slice(received);
                (received.len(), ())
            });
            if taken.is_err() {
                break;
            }
        }
        if !outbound.is_empty() && socket.can_send() {
            let sent = socket.send_slice(outbound).unwrap_or(0);
            outbound.drain(..sent);
        }
        let state = socket.state();
        let open = socket.may_recv() || socket.can_recv();
        if !matches!(
            state,
            tcp::State::Closed | tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
        ) {
            self.accepted.insert(handle);
        }
        let reported = match state {
            tcp::State::SynSent | tcp::State::SynReceived => SocketState::Open,
            _ if open => SocketState::Open,
            _ if self.accepted.contains(&handle) => SocketState::ClosedByPeer,
            _ => SocketState::Refused,
        };
        self.poll_and_wake();
        reported
    }

    /// Ends the connection in order: what was sent still arrives, then the
    /// other side is told nothing more is coming. Closing a connection that
    /// is already closing changes nothing.
    pub fn close(&mut self, handle: SocketHandle) {
        if let Some(socket) = self.tcp(handle) {
            socket.close();
        }
        self.poll_and_wake();
    }

    /// Forgets the connection once it has finished closing. One still open
    /// is closed first, so what was sent still arrives.
    pub fn remove(&mut self, handle: SocketHandle) {
        if let Some(socket) = self.tcp(handle) {
            socket.close();
            self.finishing.insert(handle);
        }
        self.poll_and_wake();
    }

    /// The next packet the stack wants to send, if it has one now.
    fn next_packet(&mut self) -> Option<IpPacket> {
        self.poll();
        while let Some(bytes) = self.queues.to_send.pop_front() {
            match IpPacket::parse(Bytes::from(bytes)) {
                Ok(packet) => return Some(packet),
                Err(error) => tracing::debug!(%error, "dropped packet from proxy mode's stack"),
            }
        }
        None
    }

    /// How long until the stack next needs polling for a timer of its own (a
    /// TCP retransmission, say); `None` when it has none.
    fn poll_delay(&mut self) -> Option<Duration> {
        self.stack
            .poll_delay(now(), &self.sockets)
            .map(Duration::from)
    }

    /// Hands the stack a packet from the tunnel.
    fn take_in(&mut self, packet: &IpPacket) {
        self.end_refused_opening(packet);
        self.queues.received.push_back(packet.as_bytes().to_vec());
        self.poll();
    }

    /// smoltcp's TCP ignores every ICMP error, so a connection refused by
    /// the connector's own policy or by the relay would send its first
    /// packet again and again instead of failing. A notice that quotes the
    /// first packet of a connection still opening ends it here, as an
    /// operating system's stack would; an open connection is left alone,
    /// since a notice is easier to forge than to need.
    fn end_refused_opening(&mut self, packet: &IpPacket) {
        let Some((local_port, remote)) = refused_tcp(packet) else {
            return;
        };
        for (_, socket) in self.sockets.iter_mut() {
            let Some(socket) = tcp::Socket::downcast_mut(socket) else {
                continue;
            };
            if socket.state() == tcp::State::SynSent
                && socket.local_endpoint().map(|endpoint| endpoint.port) == Some(local_port)
                && socket.remote_endpoint() == Some(remote)
            {
                socket.abort();
            }
        }
    }

    /// Forgets the removed connections that have finished closing.
    fn forget_finished(&mut self) {
        let finished: Vec<SocketHandle> = self
            .finishing
            .iter()
            .copied()
            .filter(|handle| {
                self.sockets
                    .iter()
                    .find(|(held, _)| held == handle)
                    .and_then(|(_, socket)| tcp::Socket::downcast(socket))
                    .is_none_or(|socket| {
                        matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait)
                    })
            })
            .collect();
        for handle in finished {
            if self.tcp(handle).is_some() {
                self.sockets.remove(handle);
            }
            self.finishing.remove(&handle);
            self.accepted.remove(&handle);
        }
    }

    /// The connection's socket, if `handle` is one. Looked for rather than
    /// fetched, because smoltcp panics on a handle it no longer holds.
    fn tcp(&mut self, handle: SocketHandle) -> Option<&mut tcp::Socket<'static>> {
        self.sockets
            .iter_mut()
            .find(|(held, _)| *held == handle)
            .and_then(|(_, socket)| tcp::Socket::downcast_mut(socket))
    }

    /// A local port no connection holds, taken in turn from the ephemeral
    /// range. Taking the next one rather than the lowest free one keeps a
    /// port that just closed from being reused at once, while the host at
    /// the other end may still remember the old connection.
    fn free_port(&mut self) -> Option<u16> {
        let in_use: Vec<u16> = self
            .sockets
            .iter()
            .filter_map(|(_, socket)| tcp::Socket::downcast(socket))
            .filter_map(tcp::Socket::local_endpoint)
            .map(|endpoint| endpoint.port)
            .collect();
        for _ in FIRST_LOCAL_PORT..=u16::MAX {
            let candidate = self.next_port;
            self.next_port = if candidate == u16::MAX {
                FIRST_LOCAL_PORT
            } else {
                candidate + 1
            };
            if !in_use.contains(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    /// Lets the stack act on what a connection was just given, and wakes a
    /// read waiting for packets, which may now be due.
    fn poll_and_wake(&mut self) {
        self.poll();
        self.written.notify_one();
    }

    /// Lets the stack take in every packet written so far and queue what it
    /// wants to send in answer.
    fn poll(&mut self) {
        self.stack.poll(now(), &mut self.queues, &mut self.sockets);
        self.forget_finished();
    }
}

impl NetworkInterface for UserSpaceInterface {
    async fn read_packet(&mut self) -> Result<IpPacket, TransportError> {
        loop {
            if let Some(packet) = self.next_packet() {
                return Ok(packet);
            }
            match self.poll_delay() {
                Some(delay) => {
                    tokio::select! {
                        () = self.written.notified() => {}
                        () = tokio::time::sleep(delay) => {}
                    }
                }
                None => self.written.notified().await,
            }
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the stack takes a packet at once; the trait is async for the kernel's sake"
    )]
    async fn write_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        self.take_in(packet);
        self.written.notify_one();
        Ok(())
    }
}

/// One proxy-mode stack, held by the node, which carries its packets to and
/// from the tunnel, and by every connection a port opens through it.
#[derive(Debug, Clone)]
pub struct SharedStack {
    stack: Arc<Mutex<UserSpaceInterface>>,
    /// Signalled when the stack may have packets to send. Only the node
    /// waits for it.
    to_send: Arc<Notify>,
    /// Signalled to every connection when the stack took packets in or ran
    /// its timers, either of which may have moved a connection on. Never
    /// signalled by a connection, so connections cannot wake each other in
    /// turn for ever.
    moved: Arc<Notify>,
}

impl SharedStack {
    pub fn new(interface: UserSpaceInterface) -> Self {
        Self {
            stack: Arc::new(Mutex::new(interface)),
            to_send: Arc::new(Notify::new()),
            moved: Arc::new(Notify::new()),
        }
    }

    pub fn connect(&self, to: SocketAddrV4) -> Result<SocketHandle, TransportError> {
        let opened = self.lock().connect(to);
        self.to_send.notify_one();
        opened
    }

    pub fn pump(
        &self,
        handle: SocketHandle,
        inbound: &mut Vec<u8>,
        outbound: &mut Vec<u8>,
    ) -> SocketState {
        let state = self.lock().pump(handle, inbound, outbound);
        self.to_send.notify_one();
        state
    }

    /// As [`UserSpaceInterface::close`]: closing again changes nothing.
    pub fn close(&self, handle: SocketHandle) {
        self.lock().close(handle);
        self.to_send.notify_one();
    }

    pub fn remove(&self, handle: SocketHandle) {
        self.lock().remove(handle);
        self.to_send.notify_one();
    }

    /// Resolves the next time the stack may have moved a connection on. A
    /// connection enables it before pumping, so a change in between is not
    /// missed.
    pub fn moved(&self) -> Notified<'_> {
        self.moved.notified()
    }

    /// A panic while the lock was held leaves the stack as that call left
    /// it, possibly part way through. Carrying on with it keeps the other
    /// connections and the tunnel going, which stopping would not; the
    /// recovery is logged, once.
    fn lock(&self) -> MutexGuard<'_, UserSpaceInterface> {
        self.stack.lock().unwrap_or_else(|poisoned| {
            tracing::warn!(
                "proxy mode's stack was in use when something panicked; carrying on with it"
            );
            self.stack.clear_poison();
            poisoned.into_inner()
        })
    }
}

impl NetworkInterface for SharedStack {
    async fn read_packet(&mut self) -> Result<IpPacket, TransportError> {
        loop {
            let (packet, delay) = {
                let mut stack = self.lock();
                let packet = stack.next_packet();
                let delay = stack.poll_delay();
                (packet, delay)
            };
            if let Some(packet) = packet {
                return Ok(packet);
            }
            match delay {
                Some(delay) => {
                    tokio::select! {
                        () = self.to_send.notified() => {}
                        () = tokio::time::sleep(delay) => self.moved.notify_waiters(),
                    }
                }
                None => self.to_send.notified().await,
            }
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the stack takes a packet at once; the trait is async for the kernel's sake"
    )]
    async fn write_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        self.lock().take_in(packet);
        // Every connection is woken for every packet, deliberately for now:
        // each then looks only at its own socket, which is cheap.
        self.moved.notify_waiters();
        self.to_send.notify_one();
        Ok(())
    }
}

/// The local port and the far end of the TCP connection whose first packet
/// `packet` reports as refused, if it is such a report.
fn refused_tcp(packet: &IpPacket) -> Option<(u16, IpEndpoint)> {
    if packet.protocol() != chord_common::packet::IpProtocol::Icmp {
        return None;
    }
    let icmp = Icmpv4Packet::new_checked(packet.payload()).ok()?;
    let Icmpv4Repr::DstUnreachable { header, data, .. } =
        Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).ok()?
    else {
        return None;
    };
    if header.next_header != IpProtocol::Tcp {
        return None;
    }
    // The quote holds at least the TCP header's first eight bytes, which
    // begin with the two ports.
    let ports = data.get(..4)?;
    let local_port = u16::from_be_bytes([ports[0], ports[1]]);
    let remote_port = u16::from_be_bytes([ports[2], ports[3]]);
    Some((
        local_port,
        IpEndpoint::new(IpAddress::Ipv4(header.dst_addr), remote_port),
    ))
}

/// The first of the ports kept for short-lived connections (RFC 6335).
const FIRST_LOCAL_PORT: u16 = 49152;

/// What each connection buffers in each direction.
const SOCKET_BUFFER_BYTES: usize = 64 * 1024;

/// Where a connection the stack opened has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketState {
    /// Opening, or open.
    Open,
    /// The other side has finished sending, and all it sent has been taken,
    /// or the connection is gone.
    ClosedByPeer,
    /// The other side never accepted it.
    Refused,
}

fn socket_buffer() -> tcp::SocketBuffer<'static> {
    tcp::SocketBuffer::new(vec![0; SOCKET_BUFFER_BYTES])
}

fn now() -> Instant {
    Instant::now()
}

/// The stack's view of the wire: packets written in wait in `received` for
/// the stack to take, and what the stack sends waits in `to_send` for
/// `read_packet`.
#[derive(Debug, Default)]
struct PacketQueues {
    received: VecDeque<Vec<u8>>,
    to_send: VecDeque<Vec<u8>>,
}

impl phy::Device for PacketQueues {
    type RxToken<'a> = Received;
    type TxToken<'a> = Sending<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Received, Sending<'_>)> {
        let packet = self.received.pop_front()?;
        Some((Received(packet), Sending(&mut self.to_send)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Sending<'_>> {
        Some(Sending(&mut self.to_send))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = INTERFACE_MTU;
        capabilities
    }
}

struct Received(Vec<u8>);

impl phy::RxToken for Received {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct Sending<'a>(&'a mut VecDeque<Vec<u8>>);

impl phy::TxToken for Sending<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use chord_common::icmp;

    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 7);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);

    fn interface() -> UserSpaceInterface {
        UserSpaceInterface::new(OverlayAddress::new(ADDRESS)).unwrap()
    }

    #[tokio::test]
    async fn an_echo_request_for_its_address_is_answered_from_it() {
        let mut interface = interface();
        let request = icmp::echo_request(PEER, ADDRESS, 0x4321, 3, b"chord");

        interface.write_packet(&request).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(1), interface.read_packet())
            .await
            .unwrap()
            .unwrap();

        assert_eq!(reply.source(), ADDRESS);
        assert_eq!(reply.destination(), PEER);
        assert_eq!(icmp::echo_identity(&reply), Some((0x4321, 3)));
    }

    /// Hands each packet one interface sends to the other, until neither has
    /// anything more to send.
    async fn exchange(a: &mut UserSpaceInterface, b: &mut UserSpaceInterface) {
        loop {
            let a_sent = carry(a, b).await;
            let b_sent = carry(b, a).await;
            if !a_sent && !b_sent {
                return;
            }
        }
    }

    async fn carry(from: &mut UserSpaceInterface, to: &mut UserSpaceInterface) -> bool {
        match tokio::time::timeout(Duration::from_millis(20), from.read_packet()).await {
            Ok(packet) => {
                to.write_packet(&packet.unwrap()).await.unwrap();
                true
            }
            Err(_) => false,
        }
    }

    /// The peer, listening on `port` with a socket of its own.
    fn listening_peer(port: u16) -> (UserSpaceInterface, SocketHandle) {
        let mut peer = UserSpaceInterface::new(OverlayAddress::new(PEER)).unwrap();
        let mut socket = tcp::Socket::new(socket_buffer(), socket_buffer());
        socket.listen(port).unwrap();
        let handle = peer.sockets.add(socket);
        (peer, handle)
    }

    #[tokio::test]
    async fn a_connection_carries_bytes_both_ways_and_sees_the_close() {
        let mut interface = interface();
        let (mut peer, listening) = listening_peer(5432);
        let (mut inbound, mut outbound) = (Vec::new(), b"hello".to_vec());

        let handle = interface.connect(SocketAddrV4::new(PEER, 5432)).unwrap();
        exchange(&mut interface, &mut peer).await;
        let state = interface.pump(handle, &mut inbound, &mut outbound);
        assert_eq!(state, SocketState::Open);
        assert_eq!(outbound, b"");
        exchange(&mut interface, &mut peer).await;

        let at_peer = peer.tcp(listening).unwrap();
        let mut received = [0; 16];
        let read = at_peer.recv_slice(&mut received).unwrap();
        assert_eq!(&received[..read], b"hello");
        let local_port = at_peer.remote_endpoint().unwrap().port;
        assert!(local_port >= FIRST_LOCAL_PORT);
        at_peer.send_slice(b"world").unwrap();
        at_peer.close();
        exchange(&mut interface, &mut peer).await;

        let state = interface.pump(handle, &mut inbound, &mut outbound);
        assert_eq!(inbound, b"world");
        assert_eq!(state, SocketState::ClosedByPeer);

        interface.close(handle);
        exchange(&mut interface, &mut peer).await;
        assert!(!peer.tcp(listening).unwrap().is_open());
        interface.remove(handle);
        assert_eq!(
            interface.pump(handle, &mut inbound, &mut outbound),
            SocketState::ClosedByPeer
        );
    }

    #[tokio::test]
    async fn a_connection_nobody_listens_for_is_refused() {
        let mut interface = interface();
        let (mut peer, _) = listening_peer(5432);

        let handle = interface.connect(SocketAddrV4::new(PEER, 5433)).unwrap();
        exchange(&mut interface, &mut peer).await;

        let state = interface.pump(handle, &mut Vec::new(), &mut Vec::new());
        assert_eq!(state, SocketState::Refused);
    }

    /// What the connector's own policy, or the relay, sends back for a
    /// connection no permission covers.
    #[tokio::test]
    async fn a_refusal_notice_ends_a_connection_still_opening() {
        let mut interface = interface();
        let handle = interface.connect(SocketAddrV4::new(PEER, 5432)).unwrap();
        let opening = tokio::time::timeout(Duration::from_secs(1), interface.read_packet())
            .await
            .unwrap()
            .unwrap();

        let relay = Ipv4Addr::new(100, 64, 0, 1);
        let notice = icmp::administratively_prohibited(&opening, relay).unwrap();
        interface.write_packet(&notice).await.unwrap();

        let state = interface.pump(handle, &mut Vec::new(), &mut Vec::new());
        assert_eq!(state, SocketState::Refused);
    }

    #[test]
    fn each_connection_takes_its_own_local_port() {
        let mut interface = interface();
        let first = interface.connect(SocketAddrV4::new(PEER, 5432)).unwrap();
        let second = interface.connect(SocketAddrV4::new(PEER, 5432)).unwrap();
        let mut port = |handle| {
            interface
                .tcp(handle)
                .and_then(|socket| socket.local_endpoint())
                .map(|endpoint| endpoint.port)
        };
        assert_eq!(port(first), Some(FIRST_LOCAL_PORT));
        assert_eq!(port(second), Some(FIRST_LOCAL_PORT + 1));
    }

    #[tokio::test]
    async fn a_packet_for_another_address_is_dropped() {
        let mut interface = interface();
        let request = icmp::echo_request(PEER, Ipv4Addr::new(100, 64, 0, 8), 1, 1, b"chord");

        interface.write_packet(&request).await.unwrap();
        let read = tokio::time::timeout(Duration::from_millis(200), interface.read_packet()).await;

        assert!(read.is_err(), "nothing should come out, got {read:?}");
    }
}
