//! One control session, as each end sees it.
//!
//! On the wire a session is a bidirectional gRPC stream of envelopes, each
//! holding a `oneof`. Neither end deals with that: the gateway holds a
//! [`GatewaySession`] and the agent an [`AgentSession`], and each reads the
//! other side's messages as a plain Rust enum —
//!
//! ```text
//! gateway:  while let Some(message) = session.next().await { match message { FromAgent::Ack(..) => .. } }
//!           session.send_snapshot(document).await
//! agent:    while let Some(message) = session.next().await { match message { FromGateway::Snapshot(..) => .. } }
//!           session.acknowledge(ack).await
//! ```
//!
//! A relay's session is the same, with its own messages: the gateway holds a
//! [`RelayGatewaySession`] and reads [`FromRelay`], the relay holds a
//! [`RelayControlSession`] and reads [`ToRelay`].
//!
//! **Unknown kinds.** A message added in a later protocol version arrives as
//! an envelope this program cannot decode into anything. It becomes
//! `FromAgent::Unknown` or `FromGateway::Unknown`, which a receiver logs and
//! ignores. That rule lives here, once, which is what lets a new kind of
//! message be added without every older program refusing it.
//!
//! **Reading and writing are independent.** Messages to send go through a
//! queue that tonic drains on its own, so sending never waits for the reader,
//! and the reader never waits for a send. HTTP/2 flow control is the
//! backpressure when either side falls behind.

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

use crate::transport::ControlChannel;
use crate::v1::{
    AgentHello, AgentMessage, ConnectorAck, ConnectorDocument, ConnectorRemoved,
    ConnectorWithdrawn, DesiredStateAck, DesiredStateSnapshot, Heartbeat, ObservedState, Reached,
    RelayHello, RelayMessage, RelayServerMessage, ServerHello, ServerMessage, Synced,
    WithdrawalReason, agent_message, relay_message, relay_server_message, server_message,
};

/// How many messages may wait to be sent before a sender waits. Sessions
/// carry a handful of messages a minute; this only absorbs bursts.
const OUTBOUND_QUEUE: usize = 32;

/// A message from an agent.
#[derive(Debug, Clone, PartialEq)]
pub enum FromAgent {
    Hello(AgentHello),
    Ack(DesiredStateAck),
    Observed(ObservedState),
    Heartbeat,
    /// A kind this program does not know. Log it and carry on.
    Unknown,
}

/// A message from the gateway.
#[derive(Debug, Clone, PartialEq)]
pub enum FromGateway {
    Hello(ServerHello),
    /// A signed desired-state document, to verify with a `DocumentVerifier`.
    Snapshot(Vec<u8>),
    /// This connector has been deleted in Chord.
    Removed,
    /// A kind this program does not know. Log it and carry on.
    Unknown,
}

impl From<AgentMessage> for FromAgent {
    fn from(message: AgentMessage) -> Self {
        match message.kind {
            Some(agent_message::Kind::Hello(hello)) => Self::Hello(hello),
            Some(agent_message::Kind::Ack(ack)) => Self::Ack(ack),
            Some(agent_message::Kind::Observed(observed)) => Self::Observed(observed),
            Some(agent_message::Kind::Heartbeat(_)) => Self::Heartbeat,
            None => Self::Unknown,
        }
    }
}

impl From<ServerMessage> for FromGateway {
    fn from(message: ServerMessage) -> Self {
        match message.kind {
            Some(server_message::Kind::Hello(hello)) => Self::Hello(hello),
            Some(server_message::Kind::Snapshot(snapshot)) => {
                Self::Snapshot(snapshot.signed_document)
            }
            Some(server_message::Kind::Removed(_)) => Self::Removed,
            None => Self::Unknown,
        }
    }
}

/// The session ended while a message was being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the control session has ended")]
pub struct SessionClosed;

/// The stream of messages a gateway returns as its response to `Session`.
pub type GatewayOutbound = ReceiverStream<Result<ServerMessage, Status>>;

/// The gateway's end of one agent's session.
#[derive(Debug)]
pub struct GatewaySession {
    inbound: Streaming<AgentMessage>,
    sender: GatewaySender,
}

/// A handle for sending to one agent, cheap to clone, so something other than
/// the session's reader — a newly compiled revision, say — can push to it.
#[derive(Debug, Clone)]
pub struct GatewaySender {
    outbound: mpsc::Sender<Result<ServerMessage, Status>>,
}

impl GatewaySession {
    /// Wraps the agent's request stream. Returns the session, and the stream
    /// to hand back to tonic as the response.
    pub fn new(inbound: Streaming<AgentMessage>) -> (Self, GatewayOutbound) {
        let (outbound, queued) = mpsc::channel(OUTBOUND_QUEUE);
        (
            Self {
                inbound,
                sender: GatewaySender { outbound },
            },
            ReceiverStream::new(queued),
        )
    }

    /// The agent's next message, or `None` once it has gone. A transport
    /// error ends the session the same way: there is nothing to do about one
    /// but let the agent reconnect.
    pub async fn next(&mut self) -> Option<FromAgent> {
        match self.inbound.message().await {
            Ok(Some(message)) => Some(message.into()),
            Ok(None) | Err(_) => None,
        }
    }

    pub fn sender(&self) -> GatewaySender {
        self.sender.clone()
    }
}

impl GatewaySender {
    pub async fn send_hello(&self, hello: ServerHello) -> Result<(), SessionClosed> {
        self.send(server_message::Kind::Hello(hello)).await
    }

    pub async fn send_snapshot(&self, signed_document: Vec<u8>) -> Result<(), SessionClosed> {
        self.send(server_message::Kind::Snapshot(DesiredStateSnapshot {
            signed_document,
        }))
        .await
    }

    /// Tells the agent its connector has been deleted, so it removes what it
    /// set up on the machine.
    pub async fn send_removed(&self) -> Result<(), SessionClosed> {
        self.send(server_message::Kind::Removed(ConnectorRemoved {}))
            .await
    }

    /// Ends the session with `status`, which the agent receives as the
    /// reason. Used to refuse a session the handshake did not allow.
    pub async fn refuse(&self, status: Status) {
        // If the agent is already gone there is nobody to tell.
        let _ = self.outbound.send(Err(status)).await;
    }

    async fn send(&self, kind: server_message::Kind) -> Result<(), SessionClosed> {
        self.outbound
            .send(Ok(ServerMessage { kind: Some(kind) }))
            .await
            .map_err(|_| SessionClosed)
    }
}

/// The agent's end of its session with the gateway.
#[derive(Debug)]
pub struct AgentSession {
    inbound: Streaming<ServerMessage>,
    outbound: mpsc::Sender<AgentMessage>,
}

impl AgentSession {
    /// Opens a session on `channel`, sending `hello` as its first message.
    pub async fn open(channel: &mut ControlChannel, hello: AgentHello) -> Result<Self, Status> {
        let (outbound, queued) = mpsc::channel(OUTBOUND_QUEUE);
        outbound
            .send(AgentMessage {
                kind: Some(agent_message::Kind::Hello(hello)),
            })
            .await
            .map_err(|_| Status::internal("session queue closed before it opened"))?;
        let inbound = channel
            .session(ReceiverStream::new(queued))
            .await?
            .into_inner();
        Ok(Self { inbound, outbound })
    }

    /// The gateway's next message; `Ok(None)` once the session ends normally,
    /// or the status it was ended with.
    pub async fn next(&mut self) -> Result<Option<FromGateway>, Status> {
        Ok(self.inbound.message().await?.map(FromGateway::from))
    }

    pub async fn acknowledge(&self, ack: DesiredStateAck) -> Result<(), SessionClosed> {
        self.send(agent_message::Kind::Ack(ack)).await
    }

    pub async fn report(&self, observed: ObservedState) -> Result<(), SessionClosed> {
        self.send(agent_message::Kind::Observed(observed)).await
    }

    pub async fn heartbeat(&self) -> Result<(), SessionClosed> {
        self.send(agent_message::Kind::Heartbeat(Heartbeat {}))
            .await
    }

    async fn send(&self, kind: agent_message::Kind) -> Result<(), SessionClosed> {
        self.outbound
            .send(AgentMessage { kind: Some(kind) })
            .await
            .map_err(|_| SessionClosed)
    }
}

/// A message from a relay.
#[derive(Debug, Clone, PartialEq)]
pub enum FromRelay {
    Hello(RelayHello),
    Ack(ConnectorAck),
    Heartbeat,
    /// What its connectors reached in customers' networks since the last one.
    Reached(Reached),
    /// A kind this program does not know. Log it and carry on.
    Unknown,
}

/// A message to a relay.
#[derive(Debug, Clone, PartialEq)]
pub enum ToRelay {
    /// A connector's signed document, to verify with a `DocumentVerifier`.
    Document(ConnectorDocument),
    Withdrawn(ConnectorWithdrawn),
    /// Everything owed since the hello has been sent.
    Synced,
    /// A kind this program does not know. Log it and carry on.
    Unknown,
}

impl From<RelayMessage> for FromRelay {
    fn from(message: RelayMessage) -> Self {
        match message.kind {
            Some(relay_message::Kind::Hello(hello)) => Self::Hello(hello),
            Some(relay_message::Kind::Ack(ack)) => Self::Ack(ack),
            Some(relay_message::Kind::Heartbeat(_)) => Self::Heartbeat,
            Some(relay_message::Kind::Reached(reached)) => Self::Reached(reached),
            None => Self::Unknown,
        }
    }
}

impl From<RelayServerMessage> for ToRelay {
    fn from(message: RelayServerMessage) -> Self {
        match message.kind {
            Some(relay_server_message::Kind::Document(document)) => Self::Document(document),
            Some(relay_server_message::Kind::Withdrawn(withdrawn)) => Self::Withdrawn(withdrawn),
            Some(relay_server_message::Kind::Synced(_)) => Self::Synced,
            None => Self::Unknown,
        }
    }
}

/// The stream of messages a gateway returns as its response to `RelaySession`.
pub type RelayGatewayOutbound = ReceiverStream<Result<RelayServerMessage, Status>>;

/// The gateway's end of one relay's session.
#[derive(Debug)]
pub struct RelayGatewaySession {
    inbound: Streaming<RelayMessage>,
    sender: RelayGatewaySender,
}

/// A handle for sending to one relay, cheap to clone, so the sweep can push
/// to it as well as the session's own task.
#[derive(Debug, Clone)]
pub struct RelayGatewaySender {
    outbound: mpsc::Sender<Result<RelayServerMessage, Status>>,
}

impl RelayGatewaySession {
    /// Wraps the relay's request stream. Returns the session, and the stream
    /// to hand back to tonic as the response.
    pub fn new(inbound: Streaming<RelayMessage>) -> (Self, RelayGatewayOutbound) {
        let (outbound, queued) = mpsc::channel(OUTBOUND_QUEUE);
        (
            Self {
                inbound,
                sender: RelayGatewaySender { outbound },
            },
            ReceiverStream::new(queued),
        )
    }

    /// The relay's next message, or `None` once it has gone.
    pub async fn next(&mut self) -> Option<FromRelay> {
        match self.inbound.message().await {
            Ok(Some(message)) => Some(message.into()),
            Ok(None) | Err(_) => None,
        }
    }

    pub fn sender(&self) -> RelayGatewaySender {
        self.sender.clone()
    }
}

impl RelayGatewaySender {
    pub async fn send_document(
        &self,
        connector_id: String,
        signed_document: Vec<u8>,
    ) -> Result<(), SessionClosed> {
        self.send(relay_server_message::Kind::Document(ConnectorDocument {
            connector_id,
            signed_document,
        }))
        .await
    }

    pub async fn send_withdrawal(
        &self,
        connector_id: String,
        reason: WithdrawalReason,
    ) -> Result<(), SessionClosed> {
        self.send(relay_server_message::Kind::Withdrawn(ConnectorWithdrawn {
            connector_id,
            reason: reason.into(),
        }))
        .await
    }

    pub async fn send_synced(&self) -> Result<(), SessionClosed> {
        self.send(relay_server_message::Kind::Synced(Synced {}))
            .await
    }

    /// Ends the session with `status`, which the relay receives as the reason.
    pub async fn refuse(&self, status: Status) {
        let _ = self.outbound.send(Err(status)).await;
    }

    async fn send(&self, kind: relay_server_message::Kind) -> Result<(), SessionClosed> {
        self.outbound
            .send(Ok(RelayServerMessage { kind: Some(kind) }))
            .await
            .map_err(|_| SessionClosed)
    }
}

/// The relay's end of its session with the gateway.
#[derive(Debug)]
pub struct RelayControlSession {
    inbound: Streaming<RelayServerMessage>,
    outbound: mpsc::Sender<RelayMessage>,
}

impl RelayControlSession {
    /// Opens a session on `channel`, sending `hello` as its first message.
    pub async fn open(channel: &mut ControlChannel, hello: RelayHello) -> Result<Self, Status> {
        let (outbound, queued) = mpsc::channel(OUTBOUND_QUEUE);
        outbound
            .send(RelayMessage {
                kind: Some(relay_message::Kind::Hello(hello)),
            })
            .await
            .map_err(|_| Status::internal("session queue closed before it opened"))?;
        let inbound = channel
            .relay_session(ReceiverStream::new(queued))
            .await?
            .into_inner();
        Ok(Self { inbound, outbound })
    }

    /// The gateway's next message; `Ok(None)` once the session ends normally,
    /// or the status it was ended with.
    pub async fn next(&mut self) -> Result<Option<ToRelay>, Status> {
        Ok(self.inbound.message().await?.map(ToRelay::from))
    }

    pub async fn acknowledge(&self, ack: ConnectorAck) -> Result<(), SessionClosed> {
        self.send(relay_message::Kind::Ack(ack)).await
    }

    pub async fn heartbeat(&self) -> Result<(), SessionClosed> {
        self.send(relay_message::Kind::Heartbeat(Heartbeat {}))
            .await
    }

    pub async fn report_reached(&self, reached: Reached) -> Result<(), SessionClosed> {
        self.send(relay_message::Kind::Reached(reached)).await
    }

    async fn send(&self, kind: relay_message::Kind) -> Result<(), SessionClosed> {
        self.outbound
            .send(RelayMessage { kind: Some(kind) })
            .await
            .map_err(|_| SessionClosed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::ReachedCount;

    #[test]
    fn a_report_of_what_was_reached_is_read_as_one() {
        let reached = Reached {
            counts: vec![ReachedCount {
                connector_id: "00000000-0000-4000-8000-00000000000a".to_owned(),
                bytes_sent: 120,
                ..ReachedCount::default()
            }],
        };
        let message = RelayMessage {
            kind: Some(relay_message::Kind::Reached(reached.clone())),
        };
        assert_eq!(FromRelay::from(message), FromRelay::Reached(reached));
    }
}
