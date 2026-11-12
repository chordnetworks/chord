//! Live CONNECT-IP sessions.
//!
//! A `SessionHandle` is the relay's view of one connected node: who it is,
//! which customer's network it is in and the address it owns there, a queue
//! for packets heading to it, and a way to end it. A [`SessionOutbox`] is the
//! other end of both, and also follows the node's document: the forwarding
//! task drains it, writes the packets it finds down the node's tunnel and
//! acts on the rest. The transport task behind the queue is the only code
//! that knows about HTTP/3 datagrams.

use std::collections::HashMap;

use chord_common::{IpPacket, OverlayAddress, OverlayNetwork, ScopedAddress, SessionId};
use tokio::sync::mpsc;

use crate::auth::AuthenticatedNode;
use crate::documents::{DocumentChange, FollowedDocument};
use crate::metrics::{self, EvictionReason};

/// Packets queued for a session are dropped once this many are waiting, so a
/// slow or dead client cannot make the relay buffer without bound.
pub const SESSION_QUEUE_CAPACITY: usize = 256;

/// Sending half of a session: its packet queue and its off switch. Cheap to
/// clone; the router keeps one per route.
#[derive(Debug, Clone)]
pub struct SessionHandle {
    id: SessionId,
    node: AuthenticatedNode,
    outbound: mpsc::Sender<IpPacket>,
    /// Asks the session's forwarding task to stop, and says why. One slot is
    /// enough: the first reason given is the one the session ends for.
    disconnect: mpsc::Sender<EvictionReason>,
}

impl SessionHandle {
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// The customer's network this session belongs to. Everything the relay
    /// does with the session's packets happens inside it.
    pub fn network(&self) -> OverlayNetwork {
        self.node.network
    }

    pub fn address(&self) -> OverlayAddress {
        self.node.address
    }

    pub fn scoped_address(&self) -> ScopedAddress {
        self.node.scoped_address()
    }

    pub fn node(&self) -> &AuthenticatedNode {
        &self.node
    }

    /// Queues a packet for delivery. Returns `false` if the session is gone
    /// or its queue is full; the caller treats both as a dropped packet.
    pub fn try_send(&self, packet: IpPacket) -> bool {
        self.outbound.try_send(packet).is_ok()
    }

    /// Ends the session: its forwarding task stops, which evicts the node and
    /// closes its tunnel through the ordinary path.
    ///
    /// A session normally ends because its tunnel did. This is for the other
    /// direction — the relay deciding a session must stop, which today
    /// happens only when another relay has legitimately taken over the node's
    /// address. The node's agent then reconnects and is told where it now
    /// lives. `reason` is what the session's eviction is recorded as.
    pub fn disconnect(&self, reason: EvictionReason) {
        // Both failures mean the session is already ending: nobody is left to
        // read the request, or one is already waiting to be read.
        let _ = self.disconnect.try_send(reason);
    }
}

/// What a session's forwarding task should do next.
#[derive(Debug)]
pub enum Outgoing {
    /// Write this packet down the node's tunnel.
    Packet(IpPacket),
    /// The node's document changed: act on what it says now.
    Document(DocumentChange),
    /// Stop: the session is over, for this reason.
    End(EvictionReason),
}

/// Everything heading towards one node, in the order its forwarding task
/// should act on it.
///
/// Holding it all here is what lets the forwarding task stay a plain loop: it
/// asks what to do next and is told what to send, that the node's document
/// changed, or that the session is over and why, and never has to know how
/// any of them is signalled.
#[derive(Debug)]
pub struct SessionOutbox {
    packets: mpsc::Receiver<IpPacket>,
    disconnect: mpsc::Receiver<EvictionReason>,
    document: FollowedDocument,
}

impl SessionOutbox {
    /// The next packet to write down the node's tunnel, a change to the
    /// node's document, or the end of the session — because the relay asked
    /// it to stop, or because every handle to the queue has gone, which only
    /// happens once the node was evicted.
    ///
    /// Safe to use in a `select!`: every part is cancel-safe, so a packet
    /// cannot be taken out of the queue, or a change marked as seen, and then
    /// lost because another branch completed first.
    pub async fn next(&mut self) -> Outgoing {
        tokio::select! {
            packet = self.packets.recv() => match packet {
                Some(packet) => Outgoing::Packet(packet),
                None => Outgoing::End(EvictionReason::Closed),
            },
            reason = self.disconnect.recv() => {
                Outgoing::End(reason.unwrap_or(EvictionReason::Closed))
            }
            change = self.document.next_change() => Outgoing::Document(change),
        }
    }

    /// A change to the node's document since it was last looked at, without
    /// waiting for one.
    pub fn document_change(&mut self) -> Option<DocumentChange> {
        self.document.changed()
    }
}

/// Owns the session ids and outbound queues for every connected node.
#[derive(Debug, Default)]
pub struct SessionRegistry {
    next_id: u64,
    sessions: HashMap<SessionId, SessionHandle>,
}

impl SessionRegistry {
    pub fn new() -> Self {
        let registry = Self::default();
        registry.publish_count();
        registry
    }

    /// Creates a session for an authenticated node, following the document it
    /// was admitted on. Returns the handle other components use to reach it
    /// and the outbox its transport task drains.
    pub fn register(
        &mut self,
        node: AuthenticatedNode,
        document: FollowedDocument,
    ) -> (SessionHandle, SessionOutbox) {
        let id = SessionId(self.next_id);
        self.next_id += 1;

        let (outbound, packets) = mpsc::channel(SESSION_QUEUE_CAPACITY);
        let (disconnect, disconnect_requests) = mpsc::channel(1);
        let handle = SessionHandle {
            id,
            node,
            outbound,
            disconnect,
        };
        self.sessions.insert(id, handle.clone());
        self.publish_count();
        (
            handle,
            SessionOutbox {
                packets,
                disconnect: disconnect_requests,
                document,
            },
        )
    }

    pub fn remove(&mut self, id: SessionId) -> Option<SessionHandle> {
        let removed = self.sessions.remove(&id);
        self.publish_count();
        removed
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Reports the number of live sessions, read from the map itself after
    /// every change to it. The gauge is therefore whatever the registry
    /// holds, and a new admission or eviction path cannot leave it wrong.
    fn publish_count(&self) {
        metrics::sessions_active(self.sessions.len());
    }
}
