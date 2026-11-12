//! Dialling the control service: resolve, then TCP, then TLS presenting the
//! connector certificate, then HTTP/2, then a tonic client on top.

use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use boring::ssl::{SslConnector, SslMethod};
use chord_common::HttpsUrl;
use chord_identity::client::ClientTls;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use thiserror::Error;
use tokio::net::TcpStream;
use tracing::debug;

use super::ALPN_H2;
use crate::v1::control_client::ControlClient;

/// How long one address may take to answer before the next is tried.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A connected control client.
pub type ControlChannel = ControlClient<ControlConnection>;

#[derive(Debug, Error)]
pub enum DialError {
    #[error("cannot resolve {url}: {reason}")]
    Resolve { url: String, reason: String },

    #[error("{url} resolved to no addresses")]
    NoAddresses { url: String },

    #[error("cannot set up TLS: {0}")]
    Tls(String),

    #[error("could not connect to any address of {url}: {}", .attempts.join("; "))]
    AllAddressesFailed { url: String, attempts: Vec<String> },
}

/// Connects to the control service at `url`.
///
/// The name is resolved now, and every address it returns is tried in turn
/// rather than only the first. Both matter: resolving on every attempt is what
/// lets Chord move the gateway, add a region or fail over as a DNS change, and
/// trying every address is what keeps one dead address from looking like the
/// whole service being down.
pub async fn dial(url: &HttpsUrl, tls: &ClientTls) -> Result<ControlChannel, DialError> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((url.host(), url.port()))
        .await
        .map_err(|error| DialError::Resolve {
            url: url.to_string(),
            reason: error.to_string(),
        })?
        .collect();
    if addresses.is_empty() {
        return Err(DialError::NoAddresses {
            url: url.to_string(),
        });
    }

    let mut attempts = Vec::new();
    for address in addresses {
        match tokio::time::timeout(CONNECT_TIMEOUT, connect(address, url, tls)).await {
            Ok(Ok(connection)) => return Ok(connection),
            Ok(Err(reason)) => attempts.push(format!("{address}: {reason}")),
            Err(_) => attempts.push(format!("{address}: timed out")),
        }
    }
    Err(DialError::AllAddressesFailed {
        url: url.to_string(),
        attempts,
    })
}

async fn connect(
    address: SocketAddr,
    url: &HttpsUrl,
    tls: &ClientTls,
) -> Result<ControlChannel, String> {
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|error| error.to_string())?;
    tls.configure(&mut builder)
        .map_err(|error| error.to_string())?;
    builder
        .set_alpn_protos(ALPN_H2)
        .map_err(|error| error.to_string())?;
    let mut config = builder
        .build()
        .configure()
        .map_err(|error| error.to_string())?;

    // A DNS name is checked against the certificate's DNS SANs. An IP literal
    // is checked against its IP SANs instead, which `BoringSSL` only does when
    // asked to.
    if let Ok(ip) = url.host().parse::<std::net::IpAddr>() {
        config.set_verify_hostname(false);
        config
            .param_mut()
            .set_ip(ip)
            .map_err(|error| error.to_string())?;
    }

    let tcp = TcpStream::connect(address)
        .await
        .map_err(|error| error.to_string())?;
    let stream = tokio_boring::connect(config, url.host(), tcp)
        .await
        .map_err(|error| format!("TLS handshake failed: {error}"))?;
    let (sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .map_err(|error| format!("HTTP/2 handshake failed: {error}"))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            debug!(%error, "control connection ended");
        }
    });

    let origin: http::Uri = url
        .to_string()
        .parse()
        .map_err(|error: http::uri::InvalidUri| error.to_string())?;
    Ok(ControlClient::with_origin(
        ControlConnection { sender },
        origin,
    ))
}

/// A random point between half of `delay` and all of it, for waiting before
/// dialling again.
///
/// Half is kept fixed so a backoff still grows; the other half is spread at
/// random so that callers disconnected by the same event, such as a gateway
/// restart, come back at different moments rather than all in one second.
pub fn jittered(delay: Duration) -> Duration {
    let mut random = [0_u8; 2];
    if boring::rand::rand_bytes(&mut random).is_err() {
        return delay;
    }
    let fraction = f64::from(u16::from_le_bytes(random)) / f64::from(u16::MAX);
    delay / 2 + (delay / 2).mul_f64(fraction)
}

/// One HTTP/2 connection, as the request service tonic's client sends on.
#[derive(Debug, Clone)]
pub struct ControlConnection {
    sender: SendRequest<tonic::body::Body>,
}

impl tower_service::Service<http::Request<tonic::body::Body>> for ControlConnection {
    type Response = http::Response<Incoming>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.sender.poll_ready(context)
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        Box::pin(self.sender.send_request(request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_keeps_at_least_half_the_delay_and_never_adds_to_it() {
        let delay = Duration::from_secs(8);
        for _ in 0..100 {
            let jittered = jittered(delay);
            assert!(jittered >= delay / 2 && jittered <= delay, "{jittered:?}");
        }
    }
}
