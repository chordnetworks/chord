//! One accepted QUIC connection on the relay.
//!
//! The handler receives HTTP/3 events for the connection and answers each
//! request. Control requests (health checks) are answered inline; a
//! CONNECT-IP request admits the node to the overlay and spawns a
//! `SessionForwarder` for the life of the session.
//!
//! A handler only exists for a connection whose client certificate the TLS
//! handshake verified, and it is created knowing which connector that was.
//! Nothing in a request can change the answer: the certificate decides who a
//! caller is, and no header or message field is ever consulted.
//!
//! When the relay stops on purpose, the handler says so before the
//! connection goes: an HTTP/3 GOAWAY first, which the connector reads as
//! "this relay is shutting down" and reconnects at once, then, for a
//! connection still open a moment later, a QUIC close that carries no error.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chord_common::ConnectorId;
use chord_common::protocol::{self, CONNECT_IP_PROTOCOL};
use futures::SinkExt;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_quiche::ServerH3Controller;
use tokio_quiche::http3::driver::{H3Event, IncomingH3Headers, OutboundFrame, ServerH3Event};
use tokio_quiche::quic::{ConnectionShutdownBehaviour, QuicCommand};
use tokio_quiche::quiche::h3::{Header, NameValue};
use tracing::{debug, info, warn};

use crate::forwarding::SessionForwarder;
use crate::masque::{ConnectIpSession, DatagramFlow, RejectedRequest};
use crate::metrics::EvictionReason;
use crate::overlay::{Overlay, carried_routes};
use crate::print_traffic::TrafficPrinter;
use crate::reached::ReachedLedger;

/// How long a connector has, after the GOAWAY, to close the connection
/// itself before the relay closes it. A connector closes at once; this only
/// catches one that did not hear the GOAWAY.
const CLOSE_AFTER_GOAWAY: Duration = Duration::from_secs(1);

pub struct ConnectionHandler {
    peer: SocketAddr,
    /// Who is on the other end, as proven by the handshake.
    connector: ConnectorId,
    controller: ServerH3Controller,
    overlay: Arc<Overlay>,
    reached: Arc<ReachedLedger>,
    printer: Option<TrafficPrinter>,
    /// Flows announced by the driver whose request headers have not arrived
    /// yet, keyed by flow id (the request's quarter stream id).
    pending_flows: HashMap<u64, DatagramFlow>,
}

impl std::fmt::Debug for ConnectionHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionHandler")
            .field("peer", &self.peer)
            .field("connector", &self.connector)
            .finish_non_exhaustive()
    }
}

/// What a request is asking for, decided from its pseudo-headers alone.
#[derive(Debug, PartialEq, Eq)]
enum RequestKind {
    Health,
    ConnectIp,
    Unknown { method: String, path: String },
}

impl ConnectionHandler {
    pub fn new(
        peer: SocketAddr,
        connector: ConnectorId,
        controller: ServerH3Controller,
        overlay: Arc<Overlay>,
        reached: Arc<ReachedLedger>,
        printer: Option<TrafficPrinter>,
    ) -> Self {
        Self {
            peer,
            connector,
            controller,
            overlay,
            reached,
            printer,
            pending_flows: HashMap::new(),
        }
    }

    /// Runs until the connection is closed. `stopping` turns true when the
    /// relay is stopping; the handler then tells the connector and keeps
    /// reading events until the connection is gone.
    pub async fn serve(mut self, mut stopping: watch::Receiver<bool>) {
        let mut told_stopping = false;
        let mut close_at: Option<Instant> = None;
        loop {
            tokio::select! {
                event = self.controller.event_receiver_mut().recv() => match event {
                    Some(event) => {
                        if self.handle(event).await.is_break() {
                            return;
                        }
                    }
                    None => break,
                },
                Ok(()) = stopping.changed(), if !told_stopping => {
                    told_stopping = true;
                    info!(peer = %self.peer, connector = %self.connector, "telling the connector this relay is shutting down");
                    self.controller.send_goaway();
                    close_at = Some(Instant::now() + CLOSE_AFTER_GOAWAY);
                }
                () = tokio::time::sleep_until(close_at.unwrap_or_else(Instant::now)), if close_at.is_some() => {
                    close_at = None;
                    self.close_without_error();
                }
            }
        }
        info!(peer = %self.peer, "client disconnected");
    }

    async fn handle(&mut self, event: ServerH3Event) -> ControlFlow<()> {
        match event {
            ServerH3Event::Headers {
                incoming_headers, ..
            } => {
                self.answer(incoming_headers).await;
            }
            ServerH3Event::Core(H3Event::NewFlow {
                flow_id,
                send,
                recv,
            }) => {
                self.pending_flows.insert(
                    flow_id,
                    DatagramFlow {
                        flow_id,
                        send,
                        recv,
                    },
                );
            }
            ServerH3Event::Core(H3Event::ConnectionShutdown(reason)) => {
                info!(peer = %self.peer, ?reason, "client disconnected");
                return ControlFlow::Break(());
            }
            ServerH3Event::Core(H3Event::ConnectionError(error)) => {
                warn!(peer = %self.peer, %error, "connection failed");
                return ControlFlow::Break(());
            }
            ServerH3Event::Core(other) => debug!(peer = %self.peer, ?other, "ignored event"),
        }
        ControlFlow::Continue(())
    }

    /// Closes the connection as a deliberate act rather than a failure: the
    /// no-error code, and a phrase saying why for whoever reads a capture.
    fn close_without_error(&self) {
        let behaviour = ConnectionShutdownBehaviour {
            send_application_close: true,
            error_code: protocol::H3_NO_ERROR,
            reason: protocol::RELAY_SHUTTING_DOWN.as_bytes().to_vec(),
        };
        let _ = self
            .controller
            .cmd_sender()
            .send(QuicCommand::ConnectionClose(behaviour));
    }

    async fn answer(&mut self, request: IncomingH3Headers) {
        let kind = classify(&request.headers);
        debug!(peer = %self.peer, stream = request.stream_id, ?kind, "request");

        match kind {
            RequestKind::Health => Self::respond(request, 200, "ok\n").await,
            RequestKind::ConnectIp => self.accept_connect_ip(request).await,
            RequestKind::Unknown { .. } => Self::respond(request, 404, "not found\n").await,
        }
    }

    async fn accept_connect_ip(&mut self, request: IncomingH3Headers) {
        let flow_id = request.stream_id / 4;
        let Some(flow) = self.pending_flows.remove(&flow_id) else {
            warn!(peer = %self.peer, stream = request.stream_id, "CONNECT-IP request without a datagram flow");
            let rejection = RejectedRequest {
                status: 500,
                reason: "no datagram flow for request".to_owned(),
            };
            ConnectIpSession::reject(request, &rejection).await;
            return;
        };

        if let Err(rejection) = ConnectIpSession::validate(&request) {
            warn!(peer = %self.peer, reason = %rejection.reason, "rejected CONNECT-IP request");
            ConnectIpSession::reject(request, &rejection).await;
            return;
        }

        let (handle, outbound) = match self.overlay.admit(&self.connector).await {
            Ok(admitted) => admitted,
            Err(error) => {
                warn!(peer = %self.peer, connector = %self.connector, %error, "connector not admitted");
                let rejection = RejectedRequest {
                    status: error.http_status(),
                    reason: error.to_string(),
                };
                ConnectIpSession::reject(request, &rejection).await;
                return;
            }
        };

        let carried = carried_routes(handle.network(), &handle.node().policy);
        match ConnectIpSession::accept(request, flow, handle.address(), &carried).await {
            Ok(tunnel) => {
                tokio::spawn(
                    SessionForwarder::new(
                        Arc::clone(&self.overlay),
                        Arc::clone(&self.reached),
                        self.printer.clone(),
                        tunnel,
                        handle,
                        outbound,
                    )
                    .run(),
                );
            }
            Err(error) => {
                warn!(peer = %self.peer, %error, "could not answer CONNECT-IP request");
                self.overlay.evict(&handle, EvictionReason::Error).await;
            }
        }
    }

    async fn respond(request: IncomingH3Headers, status: u16, body: &'static str) {
        let mut send = request.send;
        let headers = vec![
            Header::new(b":status", status.to_string().as_bytes()),
            Header::new(b"content-type", b"text/plain"),
        ];
        let mut outcome = send.send(OutboundFrame::Headers(headers, None)).await;
        if outcome.is_ok() {
            outcome = send
                .send(OutboundFrame::Body(
                    Bytes::from_static(body.as_bytes()),
                    true,
                ))
                .await;
        }
        if let Err(error) = outcome {
            warn!(stream = request.stream_id, %error, "could not send response");
        }
    }
}

fn classify(headers: &[Header]) -> RequestKind {
    let header = |name: &[u8]| {
        headers
            .iter()
            .find(|header| header.name() == name)
            .map(|header| String::from_utf8_lossy(header.value()).into_owned())
    };
    let method = header(b":method").unwrap_or_default();
    let path = header(b":path").unwrap_or_default();
    let protocol = header(b":protocol");

    match (method.as_str(), path.as_str(), protocol.as_deref()) {
        ("CONNECT", _, Some(CONNECT_IP_PROTOCOL)) => RequestKind::ConnectIp,
        ("GET", "/health", None) => RequestKind::Health,
        _ => RequestKind::Unknown { method, path },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<Header> {
        pairs
            .iter()
            .map(|(name, value)| Header::new(name.as_bytes(), value.as_bytes()))
            .collect()
    }

    #[test]
    fn classifies_health_check() {
        let kind = classify(&headers(&[(":method", "GET"), (":path", "/health")]));
        assert_eq!(kind, RequestKind::Health);
    }

    #[test]
    fn classifies_connect_ip_by_protocol_header() {
        let kind = classify(&headers(&[
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":path", "/"),
        ]));
        assert_eq!(kind, RequestKind::ConnectIp);
    }

    #[test]
    fn everything_else_is_unknown() {
        let kind = classify(&headers(&[(":method", "POST"), (":path", "/health")]));
        assert_eq!(
            kind,
            RequestKind::Unknown {
                method: "POST".into(),
                path: "/health".into()
            }
        );

        let kind = classify(&headers(&[
            (":method", "CONNECT"),
            (":protocol", "connect-udp"),
        ]));
        assert!(matches!(kind, RequestKind::Unknown { .. }));
    }
}
