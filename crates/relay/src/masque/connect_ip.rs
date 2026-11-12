//! One CONNECT-IP request on the relay, from validation to a working
//! `IpTunnel`.
//!
//! Accepting a request means checking it is well-formed per RFC 9484 §4.1
//! (done by `protocol::validate_connect_ip_request`), authenticating the
//! node (done by `Overlay::admit`), replying with `200` and
//! `capsule-protocol: ?1`, and then treating every HTTP Datagram with
//! context id 0 on the request's flow as an IP packet from that node.

use bytes::Bytes;
use chord_common::protocol::{self, Capsule, CapsuleDecoder, ConnectIpRequest};
use chord_common::{IpPacket, IpTunnel, OverlayAddress, ProtocolError, Route, TransportError};
use futures::SinkExt;
use tokio::sync::mpsc;
use tokio_quiche::datagram_socket::DgramBuffer;
use tokio_quiche::http3::driver::{
    InboundFrame, IncomingH3Headers, OutboundFrame, OutboundFrameSender,
};
use tokio_quiche::quiche::h3::{Header, NameValue};
use tracing::{debug, info};

use crate::masque::capsules::{self, FromNode};
use crate::metrics::{self, DropReason};

/// The datagram channel tokio-quiche creates for a CONNECT request, handed
/// to us in a `NewFlow` event before the request's headers arrive.
#[derive(Debug)]
pub struct DatagramFlow {
    pub flow_id: u64,
    pub send: OutboundFrameSender,
    pub recv: mpsc::Receiver<InboundFrame>,
}

/// Why a CONNECT-IP request was turned down, with the status to answer.
#[derive(Debug)]
pub struct RejectedRequest {
    pub status: u16,
    pub reason: String,
}

impl From<ProtocolError> for RejectedRequest {
    fn from(error: ProtocolError) -> Self {
        Self {
            status: 400,
            reason: error.to_string(),
        }
    }
}

/// Something a node sent that its session must act on.
#[derive(Debug)]
pub enum SessionEvent {
    Packet(IpPacket),
    /// The ranges behind the node it says it can deliver to, all of them:
    /// each offer replaces the one before.
    RoutesOffered(Vec<Route>),
}

/// The relay's `IpTunnel` towards one connected node.
pub struct ConnectIpSession {
    stream_id: u64,
    /// The address this node owns, as told to it by `ADDRESS_ASSIGN`.
    assigned: OverlayAddress,
    flow: DatagramFlow,
    capsules_out: OutboundFrameSender,
    capsules_in: mpsc::Receiver<InboundFrame>,
    capsule_decoder: CapsuleDecoder,
    /// The node's latest offer, decoded but not yet handed on. Only the latest
    /// matters, since each replaces the one before.
    offered: Option<Vec<Route>>,
}

impl std::fmt::Debug for ConnectIpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectIpSession")
            .field("stream_id", &self.stream_id)
            .field("assigned", &self.assigned)
            .field("flow_id", &self.flow.flow_id)
            .finish_non_exhaustive()
    }
}

impl ConnectIpSession {
    /// Validates the request headers. Returns what the relay needs to admit
    /// the node, or the rejection to send back.
    pub fn validate(request: &IncomingH3Headers) -> Result<ConnectIpRequest, RejectedRequest> {
        Ok(protocol::validate_connect_ip_request(
            request
                .headers
                .iter()
                .map(|header| (header.name(), header.value())),
        )?)
    }

    /// Answers the request with 200, tells the node its overlay address and
    /// the ranges this relay will carry for it, and binds the stream and flow
    /// into a tunnel. The caller has already admitted the node, which is
    /// where `assigned` and `carried` come from.
    pub async fn accept(
        request: IncomingH3Headers,
        flow: DatagramFlow,
        assigned: OverlayAddress,
        carried: &[Route],
    ) -> Result<Self, TransportError> {
        let headers = protocol::connect_ip_accepted_headers()
            .into_iter()
            .map(|(name, value)| Header::new(name.as_bytes(), value.as_bytes()))
            .collect();

        let mut capsules_out = request.send;
        capsules_out
            .send(OutboundFrame::Headers(headers, None))
            .await
            .map_err(|_| TransportError::ConnectionClosed)?;

        // RFC 9484 §4.7.1 allows an unprompted assignment, so the node knows
        // its address without a round trip. Sent before any packet can flow,
        // because the agent cannot do anything useful until it has one.
        send_capsule(&mut capsules_out, &capsules::address_assign(assigned, &[])).await?;

        // Sent straight after the assignment, and before any packet, because
        // the node cannot route anything into the tunnel until it knows what
        // the tunnel carries.
        send_capsule(&mut capsules_out, &capsules::route_advertisement(carried)).await?;

        info!(
            stream_id = request.stream_id,
            flow_id = flow.flow_id,
            %assigned,
            ?carried,
            "CONNECT-IP session established"
        );
        Ok(Self {
            stream_id: request.stream_id,
            assigned,
            flow,
            capsules_out,
            capsules_in: request.recv,
            capsule_decoder: CapsuleDecoder::new(),
            offered: None,
        })
    }

    /// Tells the node, mid-session, the ranges this relay now carries for it.
    /// The node replaces what it was told before with this.
    pub async fn advertise_routes(&mut self, carried: &[Route]) -> Result<(), TransportError> {
        send_capsule(
            &mut self.capsules_out,
            &capsules::route_advertisement(carried),
        )
        .await?;
        info!(
            stream_id = self.stream_id,
            ?carried,
            "advertised routes again"
        );
        Ok(())
    }

    /// Waits for the next thing the node sends that its session acts on: a
    /// packet, or an offer of the ranges behind it. Address requests are
    /// answered here, and never seen above.
    pub async fn next_event(&mut self) -> Result<SessionEvent, TransportError> {
        loop {
            if let Some(routes) = self.offered.take() {
                return Ok(SessionEvent::RoutesOffered(routes));
            }
            tokio::select! {
                datagram = self.flow.recv.recv() => match datagram {
                    Some(InboundFrame::Datagram(buffer)) => match parse_datagram(buffer.as_slice()) {
                        Ok(packet) => return Ok(SessionEvent::Packet(packet)),
                        Err(reason) => {
                            debug!(stream_id = self.stream_id, %reason, "dropped malformed datagram");
                            metrics::packet_dropped(DropReason::Malformed);
                        }
                    },
                    Some(InboundFrame::Body(..)) => debug!("ignoring body frame on datagram flow"),
                    None => return Err(TransportError::ConnectionClosed),
                },
                capsule = self.capsules_in.recv() => match capsule {
                    Some(InboundFrame::Body(chunk, fin)) => {
                        self.handle_capsule_bytes(&chunk).await?;
                        if fin {
                            return Err(TransportError::ConnectionClosed);
                        }
                    }
                    Some(InboundFrame::Datagram(_)) => debug!("ignoring datagram frame on capsule stream"),
                    None => return Err(TransportError::ConnectionClosed),
                },
            }
        }
    }

    /// Answers the request with an error status and ends the stream.
    pub async fn reject(request: IncomingH3Headers, rejection: &RejectedRequest) {
        let mut send = request.send;
        let headers = vec![
            Header::new(b":status", rejection.status.to_string().as_bytes()),
            Header::new(b"content-type", b"text/plain"),
        ];
        if send
            .send(OutboundFrame::Headers(headers, None))
            .await
            .is_ok()
        {
            let body = Bytes::from(format!("{}\n", rejection.reason));
            let _ = send.send(OutboundFrame::Body(body, true)).await;
        }
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    /// Ends the CONNECT-IP stream, which tells the node the tunnel is over.
    pub async fn close(mut self) {
        let _ = self
            .capsules_out
            .send(OutboundFrame::Body(Bytes::new(), true))
            .await;
    }

    async fn handle_capsule_bytes(&mut self, chunk: &[u8]) -> Result<(), TransportError> {
        let decoded = self
            .capsule_decoder
            .push(chunk)
            .map_err(|error| TransportError::Http(format!("capsule stream error: {error}")))?;
        for capsule in decoded {
            match capsules::handle(capsule, self.assigned) {
                FromNode::Answer(answer) => send_capsule(&mut self.capsules_out, &answer).await?,
                FromNode::RoutesOffered(routes) => self.offered = Some(routes),
                FromNode::Nothing => {}
            }
        }
        Ok(())
    }
}

/// Writes one capsule to the CONNECT-IP request stream, leaving it open.
async fn send_capsule(
    stream: &mut OutboundFrameSender,
    capsule: &Capsule,
) -> Result<(), TransportError> {
    stream
        .send(OutboundFrame::Body(capsule.encode(), false))
        .await
        .map_err(|_| TransportError::ConnectionClosed)
}

impl IpTunnel for ConnectIpSession {
    async fn send_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        let payload = protocol::encode_ip_datagram(packet.as_bytes());
        self.flow
            .send
            .send(OutboundFrame::Datagram(
                DgramBuffer::from_slice(&payload),
                self.flow.flow_id,
            ))
            .await
            .map_err(|_| TransportError::ConnectionClosed)
    }

    /// Filters [`ConnectIpSession::next_event`] down to packets. The session
    /// itself uses `next_event`, because an offer must reach it.
    async fn recv_packet(&mut self) -> Result<IpPacket, TransportError> {
        loop {
            match self.next_event().await? {
                SessionEvent::Packet(packet) => return Ok(packet),
                SessionEvent::RoutesOffered(routes) => {
                    debug!(
                        ?routes,
                        "ignoring an offer of routes: nothing here acts on it"
                    );
                }
            }
        }
    }
}

/// Turns a datagram payload from a node into a validated packet.
fn parse_datagram(payload: &[u8]) -> Result<IpPacket, String> {
    let packet = protocol::decode_ip_datagram(payload).map_err(|error| error.to_string())?;
    IpPacket::parse(Bytes::copy_from_slice(packet)).map_err(|error| error.to_string())
}
