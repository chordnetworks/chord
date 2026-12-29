//! `ConnectIpTunnel`: the agent's `IpTunnel` implementation.
//!
//! Establishing the tunnel means sending one Extended CONNECT request (see
//! `protocol::connect_ip_request_headers`), waiting for a 2xx response, and
//! learning our overlay address from the relay's `ADDRESS_ASSIGN` capsule.
//! tokio-quiche associates a datagram *flow* with that request stream; from
//! then on each IP packet travels as an HTTP Datagram on the flow, prefixed
//! with context id 0. Capsules travel on the request stream body.
//!
//! The tunnel owns the whole connection: it consumes the `RelayClient` so
//! that connection-level events (shutdown, errors) are observed by the same
//! loop that delivers packets.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use chord_common::error::ProtocolError;
use chord_common::protocol::{self, AdvertisedRoute, AssignedAddress, Capsule, CapsuleDecoder};
use chord_common::{IpPacket, IpTunnel, OverlayAddress, Route, TransportError};
use futures::SinkExt;
use tokio::sync::{mpsc, oneshot};
use tokio_quiche::datagram_socket::DgramBuffer;
use tokio_quiche::http3::driver::{
    ClientH3Event, H3Event, InboundFrame, OutboundFrame, OutboundFrameSender,
};
use tokio_quiche::quiche::h3::{Header, NameValue};
use tracing::{debug, info, warn};

use crate::client::RelayClient;
use crate::masque::capsules;

/// Interval between keepalive pings. Several fit inside
/// `client::IDLE_TIMEOUT`, so one lost ping does not drop the tunnel.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);

/// How long the relay has to tell us our address. The agent cannot bring up
/// an interface without one, so failing here fails the whole attempt and the
/// node retries with backoff.
const ADDRESS_TIMEOUT: Duration = Duration::from_secs(5);

/// What the relay sent us: a packet, or a control message from a capsule.
///
/// Capsules stop here. Everything above the tunnel sees overlay concepts —
/// packets, addresses and routes — and never a wire format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelEvent {
    Packet(IpPacket),
    /// The relay assigned this node an overlay address.
    AddressAssigned(OverlayAddress),
    /// The relay advertised the address ranges it will carry. RFC 9484
    /// §4.7.3 makes each advertisement the complete list, so this replaces
    /// whatever the previous one said rather than adding to it.
    RoutesAdvertised(Vec<Route>),
}

pub struct ConnectIpTunnel {
    client: RelayClient,
    keepalive: tokio::time::Interval,
    stream_id: u64,
    flow_id: u64,
    /// The address the relay gave us during `establish`.
    assigned: OverlayAddress,
    datagrams_out: OutboundFrameSender,
    datagrams_in: mpsc::Receiver<InboundFrame>,
    capsules_out: OutboundFrameSender,
    capsules_in: mpsc::Receiver<InboundFrame>,
    capsule_decoder: CapsuleDecoder,
    /// Events decoded from one capsule chunk but not yet returned, since a
    /// single chunk can carry several capsules.
    pending_events: VecDeque<TunnelEvent>,
}

impl std::fmt::Debug for ConnectIpTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectIpTunnel")
            .field("relay", self.client.endpoint())
            .field("stream_id", &self.stream_id)
            .field("flow_id", &self.flow_id)
            .field("assigned", &self.assigned)
            .finish_non_exhaustive()
    }
}

/// Everything the driver hands us for a CONNECT-IP request, gathered from
/// three separate events that may arrive in any order.
#[derive(Default)]
struct PendingTunnel {
    stream_id: Option<u64>,
    flow: Option<(u64, OutboundFrameSender, mpsc::Receiver<InboundFrame>)>,
    response: Option<(Vec<Header>, mpsc::Receiver<InboundFrame>)>,
}

impl ConnectIpTunnel {
    /// Sends the CONNECT-IP request, waits for the relay to accept it, and
    /// learns this node's overlay address before returning.
    pub async fn establish(mut client: RelayClient) -> Result<Self, TransportError> {
        let headers = protocol::connect_ip_request_headers(client.endpoint().host())
            .into_iter()
            .map(|(name, value)| Header::new(name.as_bytes(), value.as_bytes()))
            .collect();

        let (body_writer, capsules_out) = oneshot::channel();
        let request_id = client.send_request(headers, Some(body_writer))?;

        let mut pending = PendingTunnel::default();
        loop {
            match client.next_event().await? {
                ClientH3Event::NewOutboundRequest {
                    stream_id,
                    request_id: id,
                } if id == request_id => {
                    pending.stream_id = Some(stream_id);
                }
                ClientH3Event::Core(H3Event::NewFlow {
                    flow_id,
                    send,
                    recv,
                }) => {
                    pending.flow = Some((flow_id, send, recv));
                }
                ClientH3Event::Core(H3Event::IncomingHeaders(incoming))
                    if Some(incoming.stream_id) == pending.stream_id =>
                {
                    pending.response = Some((incoming.headers, incoming.recv));
                }
                other => debug!(?other, "ignoring event while establishing tunnel"),
            }

            if let (Some(stream_id), Some(flow), Some(response)) = (
                pending.stream_id,
                pending.flow.as_ref(),
                pending.response.as_ref(),
            ) {
                // RFC 9297: the flow id is the quarter stream id of the
                // request. Anything else means the driver paired us with
                // the wrong flow.
                if flow.0 != stream_id / 4 {
                    return Err(TransportError::Http(format!(
                        "datagram flow {} does not belong to stream {stream_id}",
                        flow.0
                    )));
                }
                protocol::validate_connect_ip_response(
                    response
                        .0
                        .iter()
                        .map(|header| (header.name(), header.value())),
                )
                .map_err(|error| match error {
                    ProtocolError::UnknownConnector => TransportError::UnknownConnector,
                    other => TransportError::Http(other.to_string()),
                })?;
                break;
            }
        }

        let mut capsules_out = capsules_out
            .await
            .map_err(|_| TransportError::ConnectionClosed)?;
        let Some(stream_id) = pending.stream_id else {
            return Err(TransportError::ConnectionClosed);
        };
        let Some((flow_id, datagrams_out, datagrams_in)) = pending.flow else {
            return Err(TransportError::ConnectionClosed);
        };
        let Some((_, mut capsules_in)) = pending.response else {
            return Err(TransportError::ConnectionClosed);
        };

        let mut capsule_decoder = CapsuleDecoder::new();
        // The relay sends its route advertisement immediately behind the
        // address, so the assignment usually arrives with other events in the
        // same chunk. They are kept and delivered by `next_event` rather than
        // discarded, or the node would never hear about those routes.
        let (assigned, alongside) = negotiate_address(
            &mut client,
            &mut capsules_out,
            &mut capsules_in,
            &mut capsule_decoder,
        )
        .await?;

        info!(relay = %client.endpoint(), stream_id, flow_id, %assigned, "CONNECT-IP session established");
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        Ok(Self {
            client,
            keepalive,
            stream_id,
            flow_id,
            assigned,
            datagrams_out,
            datagrams_in,
            capsules_out,
            capsules_in,
            capsule_decoder,
            pending_events: alongside,
        })
    }

    /// The overlay address the relay assigned this node.
    pub fn assigned_address(&self) -> OverlayAddress {
        self.assigned
    }

    /// Tells the relay the ranges behind this machine it can deliver to, all
    /// of them: each offer replaces the one before. The relay routes only
    /// those this connector's document says it fronts.
    pub async fn offer_routes(&mut self, ranges: &[Route]) -> Result<(), TransportError> {
        let offer = Capsule::RouteAdvertisement(
            ranges.iter().copied().map(AdvertisedRoute::from).collect(),
        );
        self.capsules_out
            .send(OutboundFrame::Body(offer.encode(), false))
            .await
            .map_err(|_| TransportError::ConnectionClosed)
    }

    /// Closes the tunnel and the underlying connection.
    pub async fn close(mut self) -> Result<(), TransportError> {
        let _ = self
            .capsules_out
            .send(OutboundFrame::Body(Bytes::new(), true))
            .await;
        self.client.close().await
    }

    /// Waits for the next thing the relay sends, packet or control message.
    ///
    /// Also drives keepalives: the node polls this continuously, so the
    /// interval below fires as long as the tunnel is in use.
    pub async fn next_event(&mut self) -> Result<TunnelEvent, TransportError> {
        loop {
            if let Some(event) = self.pending_events.pop_front() {
                return Ok(event);
            }

            tokio::select! {
                _ = self.keepalive.tick() => self.client.send_keepalive(),
                datagram = self.datagrams_in.recv() => match datagram {
                    Some(InboundFrame::Datagram(buffer)) => {
                        match parse_datagram(buffer.as_slice()) {
                            Ok(packet) => return Ok(TunnelEvent::Packet(packet)),
                            Err(reason) => debug!(%reason, "dropped malformed datagram from relay"),
                        }
                    }
                    Some(InboundFrame::Body(..)) => debug!("ignoring body frame on datagram flow"),
                    None => return Err(TransportError::ConnectionClosed),
                },
                capsule = self.capsules_in.recv() => match capsule {
                    Some(InboundFrame::Body(chunk, fin)) => {
                        let events = decode_capsules(&mut self.capsule_decoder, &chunk)?;
                        self.pending_events.extend(events);
                        if fin {
                            info!("relay closed the CONNECT-IP stream");
                            return Err(TransportError::ConnectionClosed);
                        }
                    }
                    Some(InboundFrame::Datagram(_)) => debug!("ignoring datagram frame on capsule stream"),
                    None => return Err(TransportError::ConnectionClosed),
                },
                event = self.client.next_event() => match event? {
                    ClientH3Event::Core(
                        H3Event::ResetStream { stream_id } | H3Event::StreamClosed { stream_id },
                    ) if stream_id == self.stream_id =>
                    {
                        warn!(stream_id, "relay closed the CONNECT-IP stream");
                        return Err(TransportError::ConnectionClosed);
                    }
                    // A relay that stops on purpose says so before it closes,
                    // so the reason recorded is "shutting down", not a failure.
                    ClientH3Event::Core(H3Event::GoAway { .. }) => {
                        info!("the relay is shutting down");
                        return Err(TransportError::RelayShuttingDown);
                    }
                    other => debug!(?other, "ignoring connection event"),
                },
            }
        }
    }
}

impl IpTunnel for ConnectIpTunnel {
    async fn send_packet(&mut self, packet: &IpPacket) -> Result<(), TransportError> {
        let payload = protocol::encode_ip_datagram(packet.as_bytes());
        self.datagrams_out
            .send(OutboundFrame::Datagram(
                DgramBuffer::from_slice(&payload),
                self.flow_id,
            ))
            .await
            .map_err(|_| TransportError::ConnectionClosed)
    }

    /// Filters [`ConnectIpTunnel::next_event`] down to packets, for callers
    /// that have no use for control messages. A caller that must react to
    /// them — such as `OverlayNode` — uses `next_event` instead.
    async fn recv_packet(&mut self) -> Result<IpPacket, TransportError> {
        let mut deferred = VecDeque::new();
        loop {
            match self.next_event().await? {
                TunnelEvent::Packet(packet) => {
                    // Control events seen on the way to a packet are put back
                    // rather than dropped: a caller filtering for packets is
                    // not the one that decides what an address assignment or
                    // a route advertisement means.
                    deferred.append(&mut self.pending_events);
                    self.pending_events = deferred;
                    return Ok(packet);
                }
                other => deferred.push_back(other),
            }
        }
    }
}

/// Asks the relay for an address and waits for the assignment.
///
/// The relay sends `ADDRESS_ASSIGN` unprompted right after the 200, so the
/// answer is usually already in flight; the request exists so the agent also
/// works with a relay that only assigns on demand (RFC 9484 §4.7.2).
async fn negotiate_address(
    client: &mut RelayClient,
    capsules_out: &mut OutboundFrameSender,
    capsules_in: &mut mpsc::Receiver<InboundFrame>,
    decoder: &mut CapsuleDecoder,
) -> Result<(OverlayAddress, VecDeque<TunnelEvent>), TransportError> {
    request_any_address(capsules_out).await?;

    let assignment = await_assignment(client, capsules_in, decoder);
    match tokio::time::timeout(ADDRESS_TIMEOUT, assignment).await {
        Ok(assigned) => assigned,
        Err(_) => Err(TransportError::Http(format!(
            "relay did not assign an address within {ADDRESS_TIMEOUT:?}"
        ))),
    }
}

/// Asks for any IPv4 address the relay cares to give us.
async fn request_any_address(capsules_out: &mut OutboundFrameSender) -> Result<(), TransportError> {
    let request =
        Capsule::AddressRequest(vec![AssignedAddress::any_ipv4(protocol::FIRST_REQUEST_ID)]);
    capsules_out
        .send(OutboundFrame::Body(request.encode(), false))
        .await
        .map_err(|_| TransportError::ConnectionClosed)
}

/// Reads the capsule stream until the relay assigns an address. Returns the
/// address and any other events that arrived before or with it, in order.
///
/// Datagrams are deliberately not read here. They stay queued in their own
/// channel, so a packet that arrives before this node has an interface is
/// delivered later rather than dropped.
async fn await_assignment(
    client: &mut RelayClient,
    capsules_in: &mut mpsc::Receiver<InboundFrame>,
    decoder: &mut CapsuleDecoder,
) -> Result<(OverlayAddress, VecDeque<TunnelEvent>), TransportError> {
    let mut alongside = VecDeque::new();
    loop {
        tokio::select! {
            capsule = capsules_in.recv() => match capsule {
                Some(InboundFrame::Body(chunk, fin)) => {
                    // The whole batch is decoded before returning, even once
                    // the address is in hand: the relay's advertisement
                    // usually sits in the same chunk just behind it, and
                    // stopping early would throw it away.
                    let mut assigned = None;
                    for event in decode_capsules(decoder, &chunk)? {
                        match event {
                            TunnelEvent::AddressAssigned(address) if assigned.is_none() => {
                                assigned = Some(address);
                            }
                            other => alongside.push_back(other),
                        }
                    }
                    if let Some(address) = assigned {
                        return Ok((address, alongside));
                    }
                    if fin {
                        return Err(TransportError::ConnectionClosed);
                    }
                }
                Some(InboundFrame::Datagram(_)) => {
                    debug!("ignoring datagram frame on capsule stream");
                }
                None => return Err(TransportError::ConnectionClosed),
            },
            event = client.next_event() => {
                let event = event?;
                debug!(?event, "ignoring connection event while waiting for an address");
            }
        }
    }
}

/// Feeds one chunk of the capsule stream to the decoder and turns whatever
/// completes into events. A malformed capsule ends the session.
fn decode_capsules(
    decoder: &mut CapsuleDecoder,
    chunk: &[u8],
) -> Result<Vec<TunnelEvent>, TransportError> {
    let complete = decoder
        .push(chunk)
        .map_err(|error| TransportError::Http(format!("capsule stream error: {error}")))?;
    Ok(complete.into_iter().filter_map(capsules::handle).collect())
}

/// Turns a datagram payload from the relay into a validated packet.
fn parse_datagram(payload: &[u8]) -> Result<IpPacket, String> {
    let packet = protocol::decode_ip_datagram(payload).map_err(|error| error.to_string())?;
    IpPacket::parse(Bytes::copy_from_slice(packet)).map_err(|error| error.to_string())
}
