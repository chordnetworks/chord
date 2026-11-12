//! The certificate authority on the network: the enrollment door.
//!
//! ```text
//! enrollment door  TLS authenticates the server only  ─► POST …/exchange ─► Enrollment
//! ```
//!
//! The enrollment door is the one place in Chord that opens for something
//! holding no credentials, so it is kept small: one route, a cap on request
//! size, and a cap on how often one address may try. Every refusal of a token
//! gets the same answer — 403, "enrollment refused" — whatever the reason, so a
//! caller probing with guessed or stolen tokens learns nothing. The reason goes
//! to the log.
//!
//! Renewal is not here. A connector that already has a certificate renews it
//! through the control gateway's `Renew` call, which trusts callers the way
//! every other gateway call does.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use boring::ssl::{SslAcceptor, SslFiletype, SslMethod};
use bytes::Bytes;
use chord_common::ConnectorId;
use chord_common::enrollment::{CertificateResponse, ExchangeRequest, connector_in_exchange_path};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::enrollment::{Enrollment, ExchangeError};

/// A signing request and a token fit in a few kilobytes. Anything larger is
/// not an enrollment.
const MAX_BODY: usize = 64 * 1024;

/// How many requests one address may make per window. A connector enrolls
/// once, so a handful is generous, and it turns guessing tokens from slow
/// into pointless.
const ATTEMPTS_PER_WINDOW: u32 = 10;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Error)]
pub enum ServerError {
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
}

/// Where the enrollment door listens, and the certificate it presents.
#[derive(Debug)]
pub struct CaServerConfig<'a> {
    pub enroll_listen: SocketAddr,
    /// This server's own certificate and key, which agents verify against
    /// Chord's root.
    pub cert: &'a Path,
    pub key: &'a Path,
}

/// What the door answers with.
#[derive(Debug)]
struct Services {
    enrollment: Enrollment,
    limiter: AttemptLimiter,
}

/// The certificate authority's enrollment endpoint, bound and ready to serve.
pub struct CaServer {
    listener: TcpListener,
    tls: Arc<SslAcceptor>,
    services: Arc<Services>,
}

impl std::fmt::Debug for CaServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaServer")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl CaServer {
    pub async fn bind(
        config: CaServerConfig<'_>,
        enrollment: Enrollment,
    ) -> Result<Self, ServerError> {
        let listener = TcpListener::bind(config.enroll_listen)
            .await
            .map_err(|source| ServerError::Bind {
                address: config.enroll_listen,
                source,
            })?;
        Ok(Self {
            listener,
            tls: Arc::new(acceptor(config.cert, config.key)?),
            services: Arc::new(Services {
                enrollment,
                limiter: AttemptLimiter::default(),
            }),
        })
    }

    pub fn enrollment_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Serves the door until `shutdown` resolves.
    pub async fn run_until(self, shutdown: impl Future<Output = ()>) {
        info!(enroll = ?self.enrollment_addr().ok(), "certificate authority listening");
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
                            Arc::clone(&self.services),
                        ));
                    }
                    Err(error) => warn!(%error, "could not accept a connection"),
                },
            }
        }
    }
}

/// The TLS the door speaks: this server's certificate, and no demand for one
/// from the caller, who has none yet.
fn acceptor(cert: &Path, key: &Path) -> Result<SslAcceptor, ServerError> {
    let tls = |step| move |source| ServerError::Tls { step, source };
    let mut acceptor =
        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(tls("create context"))?;
    acceptor
        .set_certificate_chain_file(cert)
        .map_err(tls("load the server certificate"))?;
    acceptor
        .set_private_key_file(key, SslFiletype::PEM)
        .map_err(tls("load the server key"))?;
    acceptor
        .check_private_key()
        .map_err(tls("match the key to the certificate"))?;
    Ok(acceptor.build())
}

async fn serve_connection(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    tls: Arc<SslAcceptor>,
    services: Arc<Services>,
) {
    let stream = match tokio_boring::accept(&tls, stream).await {
        Ok(stream) => stream,
        Err(error) => {
            debug!(%peer, %error, "TLS handshake failed");
            return;
        }
    };

    let service = service_fn(move |request| {
        let services = Arc::clone(&services);
        async move { Ok::<_, Infallible>(answer(request, peer, &services).await) }
    });
    if let Err(error) = http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        .await
    {
        debug!(%peer, %error, "connection ended with an error");
    }
}

/// Answers one request. The exchange is the only route.
async fn answer(
    request: Request<Incoming>,
    peer: SocketAddr,
    services: &Services,
) -> Response<Full<Bytes>> {
    if request.method() != Method::POST {
        return plain(StatusCode::NOT_FOUND, "not found");
    }
    let Some(connector) = connector_in_exchange_path(request.uri().path()) else {
        return plain(StatusCode::NOT_FOUND, "not found");
    };

    if !services.limiter.allow(peer.ip()) {
        warn!(%peer, "rate limited");
        return plain(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; try later",
        );
    }
    let Ok(body) = Limited::new(request.into_body(), MAX_BODY).collect().await else {
        return plain(
            StatusCode::BAD_REQUEST,
            "request body unreadable or too large",
        );
    };
    enroll(&services.enrollment, connector, &body.to_bytes()).await
}

async fn enroll(
    enrollment: &Enrollment,
    connector: ConnectorId,
    body: &[u8],
) -> Response<Full<Bytes>> {
    let Ok(exchange) = ExchangeRequest::from_json(body) else {
        return plain(
            StatusCode::BAD_REQUEST,
            "request body is not an exchange request",
        );
    };
    match enrollment.exchange(connector, &exchange).await {
        Ok(issued) => json(&issued),
        Err(ExchangeError::Refused(_)) => plain(StatusCode::FORBIDDEN, "enrollment refused"),
        Err(ExchangeError::BadRequest(error)) => plain(
            StatusCode::BAD_REQUEST,
            &format!("bad signing request: {error}"),
        ),
        Err(ExchangeError::Unavailable(error)) => {
            warn!(%connector, %error, "enrollment failed on this side");
            plain(
                StatusCode::SERVICE_UNAVAILABLE,
                "enrollment unavailable; try later",
            )
        }
    }
}

fn json(issued: &CertificateResponse) -> Response<Full<Bytes>> {
    match issued.to_json() {
        Ok(json) => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(json)))
            .unwrap_or_else(|_| plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error")),
        Err(_) => plain(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

fn plain(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(format!("{message}\n"))));
    *response.status_mut() = status;
    response
}

/// Counts attempts per address in fixed windows.
#[derive(Debug, Default)]
struct AttemptLimiter {
    attempts: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl AttemptLimiter {
    fn allow(&self, address: IpAddr) -> bool {
        let Ok(mut attempts) = self.attempts.lock() else {
            return false;
        };
        let now = Instant::now();
        // Forget finished windows so the map cannot grow without bound
        // under a scan from many addresses.
        attempts.retain(|_, (started, _)| now.duration_since(*started) < ATTEMPT_WINDOW);

        let (_, count) = attempts.entry(address).or_insert((now, 0));
        *count += 1;
        *count <= ATTEMPTS_PER_WINDOW
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_limited_after_its_allowance() {
        let limiter = AttemptLimiter::default();
        let address = IpAddr::from([192, 0, 2, 1]);
        for _ in 0..ATTEMPTS_PER_WINDOW {
            assert!(limiter.allow(address));
        }
        assert!(!limiter.allow(address));
        // Another address has its own allowance.
        assert!(limiter.allow(IpAddr::from([192, 0, 2, 2])));
    }
}
