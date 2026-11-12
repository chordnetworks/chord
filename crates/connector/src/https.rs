//! One JSON request over HTTPS: to the certificate authority's enrollment
//! door, and on Kubernetes to the cluster's own API, for the secret that
//! keeps this connector's identity (`identity_secret.rs`).
//!
//! The relay is reached over QUIC (`client.rs`) and the control gateway over
//! gRPC (`control.rs`); enrollment is ordinary HTTP/1.1 over TLS on TCP,
//! because it must work from networks that block UDP. The server is always
//! verified. The agent presents no certificate: for enrollment, having none
//! is why it is enrolling; the cluster's API is given a bearer token instead.

use bytes::Bytes;
use chord_common::HttpsEndpoint;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use thiserror::Error;
use tokio::net::TcpStream;
use tracing::debug;

use crate::tls::TlsTrust;

/// An answer larger than this is neither a certificate and a trust bundle
/// nor a secret holding them.
const MAX_RESPONSE: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum HttpsError {
    #[error("cannot reach {endpoint}: {reason}")]
    Unreachable { endpoint: String, reason: String },

    /// The endpoint answered with something other than 200.
    #[error("{endpoint} answered {status}: {message}")]
    Answered {
        endpoint: String,
        status: u16,
        message: String,
    },

    #[error("{endpoint} sent an unreadable answer: {reason}")]
    BadResponse { endpoint: String, reason: String },
}

/// POSTs `body` as JSON to `path` on `endpoint` and returns the body of a 200
/// answer.
pub async fn post_json(
    endpoint: &HttpsEndpoint,
    path: &str,
    body: Vec<u8>,
    trust: &TlsTrust,
) -> Result<Bytes, HttpsError> {
    send(
        endpoint,
        Method::POST,
        path,
        Some((body, "application/json")),
        None,
        trust,
    )
    .await
}

/// One request to `path` on `endpoint`, with `body` and its content type if
/// there is one, and a bearer token if given. Returns the body of a 200
/// answer.
pub async fn send(
    endpoint: &HttpsEndpoint,
    method: Method,
    path: &str,
    body: Option<(Vec<u8>, &str)>,
    bearer: Option<&str>,
    trust: &TlsTrust,
) -> Result<Bytes, HttpsError> {
    let unreachable = |reason: String| HttpsError::Unreachable {
        endpoint: endpoint.to_string(),
        reason,
    };

    let tls = tls_connection(endpoint, trust).await.map_err(unreachable)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|error| unreachable(error.to_string()))?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            debug!(%error, "HTTPS connection ended");
        }
    });

    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, endpoint.host());
    if let Some(token) = bearer {
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    let request = match body {
        Some((body, content_type)) => request
            .header(CONTENT_TYPE, content_type)
            .body(Full::new(Bytes::from(body))),
        None => request.body(Full::new(Bytes::new())),
    }
    .map_err(|error| unreachable(error.to_string()))?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|error| unreachable(error.to_string()))?;

    let status = response.status();
    let body = Limited::new(response.into_body(), MAX_RESPONSE)
        .collect()
        .await
        .map_err(|error| HttpsError::BadResponse {
            endpoint: endpoint.to_string(),
            reason: error.to_string(),
        })?
        .to_bytes();
    if status != StatusCode::OK {
        return Err(HttpsError::Answered {
            endpoint: endpoint.to_string(),
            status: status.as_u16(),
            message: String::from_utf8_lossy(&body).trim().to_owned(),
        });
    }
    Ok(body)
}

/// A TLS connection to `endpoint` that verifies its certificate.
async fn tls_connection(
    endpoint: &HttpsEndpoint,
    trust: &TlsTrust,
) -> Result<tokio_boring::SslStream<TcpStream>, String> {
    use boring::ssl::{SslConnector, SslMethod};

    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|error| error.to_string())?;
    match trust {
        TlsTrust::SystemRoots => builder.set_default_verify_paths(),
        TlsTrust::CaFile(path) => builder.set_ca_file(path),
    }
    .map_err(|error| format!("cannot load trust: {error}"))?;
    let mut config = builder
        .build()
        .configure()
        .map_err(|error| error.to_string())?;

    // A DNS name is checked against the certificate's DNS SANs. An IP literal
    // is checked against its IP SANs instead, which `BoringSSL` only does when
    // asked to.
    let name = if let Some(name) = endpoint.server_name() {
        name.to_owned()
    } else {
        config.set_verify_hostname(false);
        config
            .param_mut()
            .set_ip(endpoint.address().ip())
            .map_err(|error| error.to_string())?;
        endpoint.host().to_owned()
    };

    let tcp = TcpStream::connect(endpoint.address())
        .await
        .map_err(|error| error.to_string())?;
    tokio_boring::connect(config, &name, tcp)
        .await
        .map_err(|error| format!("TLS handshake failed: {error}"))
}
