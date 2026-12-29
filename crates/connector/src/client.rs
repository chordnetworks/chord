//! QUIC + HTTP/3 connection to the relay.
//!
//! This is the only agent module that talks to tokio-quiche directly. It
//! offers a small request/response API for control traffic (such as the
//! health check) and, from Milestone 2, the long-lived CONNECT-IP request.
//!
//! tokio-quiche runs the connection in its own task. We hold a controller
//! that sends it commands (requests, close) and receives events (responses,
//! shutdown) over channels.

use std::net::{Shutdown, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use chord_common::{HttpsEndpoint, TransportError};
use socket2::SockRef;
use tokio::net::UdpSocket;
use tokio_quiche::http3::driver::{
    ClientH3Event, H3Event, InboundFrame, NewClientRequest, OutboundFrameSender,
};
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::quic::{ConnectionShutdownBehaviour, QuicCommand};
use tokio_quiche::quiche::h3::{Header, NameValue};
use tokio_quiche::settings::{Hooks, QuicSettings};
use tokio_quiche::socket::Socket;
use tokio_quiche::{ClientH3Controller, ClientH3Driver, ConnectionParams, QuicConnection};
use tracing::{debug, info};

use crate::tls::ClientTls;

/// Upper bound on a control response body. Control responses are tiny; a
/// relay sending more than this is misbehaving.
const MAX_CONTROL_BODY_SIZE: usize = 64 * 1024;

/// How long the connection may go without hearing from the relay before
/// it is declared dead. A relay that vanishes without a close frame (crash,
/// power loss, network partition) is detected after this long. Kept short
/// because the agent sends keepalives well inside it.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(20);

/// An established HTTP/3 connection to one relay.
pub struct RelayClient {
    endpoint: HttpsEndpoint,
    connection: QuicConnection,
    controller: ClientH3Controller,
    next_request_id: u64,
}

impl std::fmt::Debug for RelayClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayClient")
            .field("endpoint", &self.endpoint)
            .field("local_addr", &self.connection.local_addr())
            .finish_non_exhaustive()
    }
}

/// A complete HTTP/3 response to a control request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResponse {
    pub status: u16,
    pub body: Bytes,
}

impl RelayClient {
    /// Performs the QUIC handshake and HTTP/3 settings exchange.
    pub async fn connect(endpoint: HttpsEndpoint, tls: &ClientTls) -> Result<Self, TransportError> {
        let context = tls.context().map_err(|error| TransportError::Configure {
            action: "configure TLS".to_owned(),
            reason: error.to_string(),
        })?;
        let socket = bind_socket_towards(endpoint.address()).await?;
        let dialled_from = Arc::clone(&socket.send);

        let mut settings = QuicSettings::default();
        settings.max_idle_timeout = Some(IDLE_TIMEOUT);
        let mut hooks = Hooks::default();
        let tls_paths = crate::tls::apply_to_quic(tls, context, &mut settings, &mut hooks);
        let params = ConnectionParams::new_client(settings, tls_paths, hooks);

        let h3_settings = Http3Settings {
            enable_extended_connect: true,
            ..Http3Settings::default()
        };
        let (driver, controller) = ClientH3Driver::new(h3_settings);

        // tokio-quiche's connect future is large; boxing keeps it off the
        // caller's stack.
        let connection = Box::pin(tokio_quiche::quic::connect_with_config(
            socket,
            endpoint.server_name(),
            &params,
            driver,
        ))
        .await
        .map_err(|error| {
            end_failed_attempt(&dialled_from);
            TransportError::Handshake {
                peer: endpoint.to_string(),
                reason: error.to_string(),
            }
        })?;

        info!(relay = %endpoint, local = %connection.local_addr(), "connected to relay");
        Ok(Self {
            endpoint,
            connection,
            controller,
            next_request_id: 0,
        })
    }

    pub fn endpoint(&self) -> &HttpsEndpoint {
        &self.endpoint
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.connection.local_addr()
    }

    /// Asks the relay whether it is alive. Proves the HTTP/3 layer works in
    /// both directions before anything more complicated is attempted.
    pub async fn health_check(&mut self) -> Result<ControlResponse, TransportError> {
        let response = self.control_request("GET", "/health").await?;
        if response.status != 200 {
            return Err(TransportError::UnexpectedStatus {
                request: "GET /health".to_owned(),
                status: response.status,
            });
        }
        Ok(response)
    }

    /// Blocks until the relay closes the connection or it fails.
    pub async fn wait_for_close(&mut self) -> TransportError {
        loop {
            match self.next_event().await {
                Ok(_) => {}
                Err(error) => return error,
            }
        }
    }

    /// Sends a QUIC PING so the relay hears from us even when no packets
    /// are flowing, and so that a silently dead relay fails to answer and
    /// trips [`IDLE_TIMEOUT`] on our side.
    pub(crate) fn send_keepalive(&self) {
        let ping = QuicCommand::Custom(Box::new(|connection| {
            let _ = connection.send_ack_eliciting();
        }));
        let _ = self.controller.cmd_sender().send(ping);
    }

    /// Asks the transport to close the connection without waiting.
    pub(crate) fn request_close(&self) {
        let behaviour = ConnectionShutdownBehaviour {
            send_application_close: true,
            error_code: 0,
            reason: b"agent shutting down".to_vec(),
        };
        let _ = self
            .controller
            .cmd_sender()
            .send(QuicCommand::ConnectionClose(behaviour));
    }

    /// Closes the connection gracefully and waits for the transport to
    /// confirm it is gone.
    pub async fn close(mut self) -> Result<(), TransportError> {
        self.request_close();
        match self.wait_for_close().await {
            TransportError::ConnectionClosed => {
                info!(relay = %self.endpoint, "connection closed");
                Ok(())
            }
            other => Err(other),
        }
    }

    /// Sends a bodiless request and collects the whole response.
    async fn control_request(
        &mut self,
        method: &str,
        path: &str,
    ) -> Result<ControlResponse, TransportError> {
        let headers = vec![
            Header::new(b":method", method.as_bytes()),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", self.endpoint.host().as_bytes()),
            Header::new(b":path", path.as_bytes()),
        ];

        let request_id = self.send_request(headers, None)?;
        let stream_id = self.await_stream_id(request_id).await?;
        self.await_response(stream_id).await
    }

    /// Submits a request to the connection. `body_writer`, if given, later
    /// receives the sender for the request body, which long-lived requests
    /// such as CONNECT-IP use for capsules. Returns the request id the
    /// driver will echo in `NewOutboundRequest`.
    pub(crate) fn send_request(
        &mut self,
        headers: Vec<Header>,
        body_writer: Option<tokio::sync::oneshot::Sender<OutboundFrameSender>>,
    ) -> Result<u64, TransportError> {
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        self.controller
            .request_sender()
            .send(NewClientRequest {
                request_id,
                headers,
                body_writer,
            })
            .map_err(|_| TransportError::ConnectionClosed)?;
        Ok(request_id)
    }

    /// The driver allocates the QUIC stream asynchronously and reports it
    /// back; we need the stream id to match the response to our request.
    pub(crate) async fn await_stream_id(
        &mut self,
        wanted_request_id: u64,
    ) -> Result<u64, TransportError> {
        loop {
            match self.next_event().await? {
                ClientH3Event::NewOutboundRequest {
                    stream_id,
                    request_id,
                } if request_id == wanted_request_id => {
                    return Ok(stream_id);
                }
                other => debug!(?other, "ignoring event while waiting for stream id"),
            }
        }
    }

    async fn await_response(
        &mut self,
        wanted_stream_id: u64,
    ) -> Result<ControlResponse, TransportError> {
        loop {
            match self.next_event().await? {
                ClientH3Event::Core(H3Event::IncomingHeaders(incoming))
                    if incoming.stream_id == wanted_stream_id =>
                {
                    let status = status_from_headers(&incoming.headers)?;
                    let body = if incoming.read_fin {
                        Bytes::new()
                    } else {
                        collect_body(incoming.recv).await?
                    };
                    return Ok(ControlResponse { status, body });
                }
                other => debug!(?other, "ignoring event while waiting for response"),
            }
        }
    }

    /// Next event from the connection, translating terminal events into
    /// errors so callers have one place to handle "the connection is gone".
    pub(crate) async fn next_event(&mut self) -> Result<ClientH3Event, TransportError> {
        let event = self.controller.event_receiver_mut().recv().await;
        match event {
            None | Some(ClientH3Event::Core(H3Event::ConnectionShutdown(None))) => {
                Err(TransportError::ConnectionClosed)
            }
            Some(ClientH3Event::Core(H3Event::ConnectionShutdown(Some(error)))) => {
                Err(TransportError::Http(error.to_string()))
            }
            Some(ClientH3Event::Core(H3Event::ConnectionError(error))) => {
                Err(TransportError::Http(error.to_string()))
            }
            Some(event) => Ok(event),
        }
    }
}

/// Opens an unbound UDP socket of the right address family and connects it
/// to the relay, which is what tokio-quiche's client side expects.
async fn bind_socket_towards(
    relay: SocketAddr,
) -> Result<Socket<Arc<UdpSocket>, Arc<UdpSocket>>, TransportError> {
    let local: SocketAddr = if relay.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .map_err(|_| TransportError::Bind {
        address: "wildcard".to_owned(),
        source: std::io::Error::other("invalid wildcard address"),
    })?;
    let bind_error = |source| TransportError::Bind {
        address: local.to_string(),
        source,
    };

    let socket = UdpSocket::bind(local).await.map_err(bind_error)?;
    socket.connect(relay).await.map_err(bind_error)?;
    Socket::try_from(socket).map_err(bind_error)
}

/// Shuts down the socket of an attempt that failed, so that it is closed.
///
/// tokio-quiche hands the socket to a task of its own, which ends when it
/// sees that nobody wants the connection any more. It looks only when
/// something wakes it, and after a failed handshake nothing would: no timer
/// is left and the relay sends nothing. Each failed attempt would then hold a
/// socket for as long as the process runs. Shutting the socket down wakes the
/// task. tokio-quiche 0.23.0 still needs this.
fn end_failed_attempt(socket: &UdpSocket) {
    if let Err(error) = SockRef::from(socket).shutdown(Shutdown::Both) {
        debug!(%error, "cannot shut down a failed attempt's socket");
    }
}

fn status_from_headers(headers: &[Header]) -> Result<u16, TransportError> {
    headers
        .iter()
        .find(|header| header.name() == b":status")
        .and_then(|header| std::str::from_utf8(header.value()).ok())
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| TransportError::Http("response has no valid :status header".to_owned()))
}

async fn collect_body(
    mut body: tokio::sync::mpsc::Receiver<InboundFrame>,
) -> Result<Bytes, TransportError> {
    let mut collected = BytesMut::new();
    loop {
        match body.recv().await {
            Some(InboundFrame::Body(chunk, fin)) => {
                collected.extend_from_slice(&chunk);
                if collected.len() > MAX_CONTROL_BODY_SIZE {
                    return Err(TransportError::Http(
                        "control response body too large".to_owned(),
                    ));
                }
                if fin {
                    return Ok(collected.freeze());
                }
            }
            Some(InboundFrame::Datagram(_)) => {
                return Err(TransportError::Http(
                    "unexpected datagram on control stream".to_owned(),
                ));
            }
            None => return Err(TransportError::ConnectionClosed),
        }
    }
}
