//! The relay's TLS: its own certificate, and a demand that every client
//! prove which connector it is.
//!
//! The verification itself — what counts as a connector certificate, and how
//! one becomes a [`ConnectorId`](chord_common::ConnectorId) — is
//! `chord_identity::verification`, shared with every other server that admits
//! connectors so they all give the same answer. What is relay-specific lives here:
//! counting each refusal on the metrics page, and handing the finished
//! context to tokio-quiche.

use std::path::Path;
use std::sync::{Arc, Mutex};

use boring::ssl::{SslContextBuilder, SslFiletype, SslMethod};
use chord_identity::verification::{CertificateRefusal, ConnectorTrust, TrustSetupError};
use tokio_quiche::quic::ConnectionHook;
use tokio_quiche::settings::TlsCertificatePaths;
use tracing::{error, warn};

use crate::metrics::{self, AdmissionOutcome};

/// The relay's server TLS context: its own certificate, and a demand for a
/// client certificate that `trust` accepts. Every refused certificate is
/// logged and counted under its reason.
pub fn server_context(
    trust: &ConnectorTrust,
    server_cert: &Path,
    server_key: &Path,
) -> Result<SslContextBuilder, TrustSetupError> {
    let tls = |step| move |source| TrustSetupError::Tls { step, source };

    let mut context = SslContextBuilder::new(SslMethod::tls()).map_err(tls("create context"))?;
    context
        .set_certificate_chain_file(server_cert)
        .map_err(tls("load the relay certificate"))?;
    context
        .set_private_key_file(server_key, SslFiletype::PEM)
        .map_err(tls("load the relay key"))?;
    trust.require_connector_certificates(&mut context, |refusal| {
        warn!(%refusal, "refused a client certificate");
        metrics::admission(outcome(refusal));
    })?;
    Ok(context)
}

fn outcome(refusal: &CertificateRefusal) -> AdmissionOutcome {
    match refusal {
        CertificateRefusal::UntrustedIssuer(_) => AdmissionOutcome::UntrustedIssuer,
        CertificateRefusal::Expired(_) => AdmissionOutcome::ExpiredCertificate,
        CertificateRefusal::InvalidIdentity(_) => AdmissionOutcome::InvalidIdentity,
    }
}

/// Hands tokio-quiche the server context built at startup.
///
/// tokio-quiche asks for the context once, when the listener starts, and if
/// the hook returns nothing it quietly falls back to a context that does not
/// ask for client certificates at all. So the context is built — and any
/// mistake in it reported — before the listener exists, and this only passes
/// it on.
pub struct RequireConnectorCertificates {
    context: Mutex<Option<SslContextBuilder>>,
}

impl std::fmt::Debug for RequireConnectorCertificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequireConnectorCertificates")
            .finish_non_exhaustive()
    }
}

impl RequireConnectorCertificates {
    pub fn new(context: SslContextBuilder) -> Arc<Self> {
        Arc::new(Self {
            context: Mutex::new(Some(context)),
        })
    }
}

impl ConnectionHook for RequireConnectorCertificates {
    fn create_custom_ssl_context_builder(
        &self,
        _paths: TlsCertificatePaths<'_>,
    ) -> Option<SslContextBuilder> {
        let context = self.context.lock().ok().and_then(|mut slot| slot.take());
        if context.is_none() {
            // Every connection is still refused without a verified identity
            // (see `ConnectorTrust::verified_connector`), so this is loud
            // rather than unsafe.
            error!("TLS context requested twice; connections will not be authenticated");
        }
        context
    }
}
