//! Serving the control service: TCP, then TLS that demands a connector's or a
//! relay's certificate, then HTTP/2, then the service.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use boring::ssl::{AlpnError, SslAcceptor, SslFiletype, SslMethod, select_next_proto};
use chord_common::{ConnectorId, RelayName};
use chord_identity::verification::{Caller, CallerTrust, CertificateRefusal, TrustSetupError};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;
use tracing::{debug, warn};

use super::ALPN_H2;

#[derive(Debug, Error)]
pub enum ListenError {
    #[error("cannot listen on {address}: {source}")]
    Bind {
        address: SocketAddr,
        source: std::io::Error,
    },
    #[error("cannot configure TLS ({step}): {source}")]
    Tls {
        step: &'static str,
        source: boring::error::ErrorStack,
    },
    #[error(transparent)]
    Trust(#[from] TrustSetupError),
}

/// Who a request came from, as the TLS handshake proved it. Attached to every
/// request the service receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCaller(pub Caller);

/// The connector that sent `request`; refused if a relay sent it.
///
/// A caller is always present for requests that arrived through a
/// [`ControlListener`], whose handshake refuses anyone without a connector's
/// or a relay's certificate. A missing one therefore means the service is
/// running behind something else, and the request is refused rather than
/// served anonymously.
pub fn connector_caller<T>(request: &tonic::Request<T>) -> Result<ConnectorId, tonic::Status> {
    match verified(request)? {
        Caller::Connector(connector) => Ok(*connector),
        Caller::Relay(relay) => Err(tonic::Status::permission_denied(format!(
            "relay {relay} called a method only connectors may call"
        ))),
    }
}

/// The relay that sent `request`; refused if a connector sent it.
pub fn relay_caller<T>(request: &tonic::Request<T>) -> Result<RelayName, tonic::Status> {
    match verified(request)? {
        Caller::Relay(relay) => Ok(relay.clone()),
        Caller::Connector(connector) => Err(tonic::Status::permission_denied(format!(
            "connector {connector} called a method only relays may call"
        ))),
    }
}

fn verified<T>(request: &tonic::Request<T>) -> Result<&Caller, tonic::Status> {
    request
        .extensions()
        .get::<VerifiedCaller>()
        .map(|caller| &caller.0)
        .ok_or_else(|| tonic::Status::unauthenticated("no verified certificate"))
}

/// A bound listener for the control service.
pub struct ControlListener {
    listener: TcpListener,
    tls: Arc<SslAcceptor>,
    trust: CallerTrust,
}

impl std::fmt::Debug for ControlListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlListener")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl ControlListener {
    /// Binds `listen`, presenting `cert` and `key`, and accepting only
    /// clients whose certificate `trust` accepts. `on_refusal` hears about
    /// each refused client certificate, to log or count it.
    pub async fn bind(
        listen: SocketAddr,
        cert: &Path,
        key: &Path,
        trust: CallerTrust,
        on_refusal: impl Fn(&CertificateRefusal) + Send + Sync + 'static,
    ) -> Result<Self, ListenError> {
        let tls = |step| move |source| ListenError::Tls { step, source };
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
            .map_err(tls("create context"))?;
        acceptor
            .set_certificate_chain_file(cert)
            .map_err(tls("load the server certificate"))?;
        acceptor
            .set_private_key_file(key, SslFiletype::PEM)
            .map_err(tls("load the server key"))?;
        acceptor
            .check_private_key()
            .map_err(tls("match the key to the certificate"))?;
        acceptor.set_alpn_select_callback(|_, offered| {
            select_next_proto(ALPN_H2, offered).ok_or(AlpnError::NOACK)
        });
        trust.require_caller_certificates(&mut acceptor, on_refusal)?;

        let listener = TcpListener::bind(listen)
            .await
            .map_err(|source| ListenError::Bind {
                address: listen,
                source,
            })?;
        Ok(Self {
            listener,
            tls: Arc::new(acceptor.build()),
            trust,
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves `service` on every connection until `shutdown` resolves.
    ///
    /// `service` is a tonic server, such as `ControlServer::new(gateway)`.
    /// Each connection runs in its own task, so one slow client never holds
    /// up another.
    pub async fn serve<S>(self, service: S, shutdown: impl Future<Output = ()>)
    where
        S: tower_service::Service<
                http::Request<Incoming>,
                Response = http::Response<tonic::body::Body>,
                Error = Infallible,
            > + Clone
            + Send
            + 'static,
        S::Future: Send + 'static,
    {
        let mut shutdown = std::pin::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        tokio::spawn(serve_connection(
                            stream,
                            peer,
                            Arc::clone(&self.tls),
                            self.trust.clone(),
                            service.clone(),
                        ));
                    }
                    Err(error) => warn!(%error, "could not accept a control connection"),
                },
            }
        }
    }
}

async fn serve_connection<S>(
    stream: TcpStream,
    peer: SocketAddr,
    tls: Arc<SslAcceptor>,
    trust: CallerTrust,
    service: S,
) where
    S: tower_service::Service<
            http::Request<Incoming>,
            Response = http::Response<tonic::body::Body>,
            Error = Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let stream = match tokio_boring::accept(&tls, stream).await {
        Ok(stream) => stream,
        Err(error) => {
            // Refused certificates were already reported by the verify
            // callback; this is every other way a handshake can fail.
            debug!(%peer, %error, "control TLS handshake failed");
            return;
        }
    };
    let caller = match trust.verified_caller(stream.ssl()) {
        Ok(caller) => caller,
        Err(refusal) => {
            warn!(%peer, %refusal, "control connection without a verified caller; closing it");
            return;
        }
    };

    // Every request on this connection is told who sent it.
    let named = caller.clone();
    let service = hyper::service::service_fn(move |mut request: http::Request<Incoming>| {
        request
            .extensions_mut()
            .insert(VerifiedCaller(named.clone()));
        service.clone().oneshot(request)
    });
    if let Err(error) = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(stream), service)
        .await
    {
        debug!(%peer, %caller, %error, "control connection ended with an error");
    }
}
