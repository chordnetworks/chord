//! The agent's side of TLS: which servers it trusts, and how it proves which
//! connector it is.
//!
//! QUIC always uses TLS 1.3, so both directions are settled in the handshake.
//! The relay is authenticated exactly like an HTTPS server, against either the
//! operating system's roots or a CA file. The agent is authenticated by its
//! connector certificate: it presents the certificate and signs the handshake
//! with the matching private key, which never leaves this machine.
//!
//! Name checking: quiche verifies the certificate's subject against the
//! server name it is given, and that check only understands DNS names. The
//! client therefore passes no server name for IP-literal relays (see
//! `HttpsEndpoint::server_name`), which keeps chain verification but skips
//! the name check.

use std::sync::{Arc, Mutex};

use boring::ssl::SslContextBuilder;
use tokio_quiche::quic::ConnectionHook;
use tokio_quiche::settings::{CertificateKind, Hooks, QuicSettings, TlsCertificatePaths};
use tracing::error;

/// Which servers the agent trusts and which identity it presents are the same
/// for every connection it makes, so they are defined once in
/// `chord-identity` and re-exported here for the agent's own callers.
pub use chord_identity::client::{ClientIdentity, ClientTls, TlsSetupError, TlsTrust};

/// Configures tokio-quiche to use `context` for one connection.
///
/// tokio-quiche builds client TLS from settings plus a [`ConnectionHook`], and
/// only consults the hook when certificate paths are set, so the identity's
/// paths are passed even though the hook ignores them in favour of the
/// context it was given.
pub fn apply_to_quic<'a>(
    tls: &'a ClientTls,
    context: SslContextBuilder,
    settings: &mut QuicSettings,
    hooks: &mut Hooks,
) -> Option<TlsCertificatePaths<'a>> {
    settings.verify_peer = true;
    hooks.connection_hook = Some(Arc::new(PrebuiltContext {
        context: Mutex::new(Some(context)),
    }));
    Some(TlsCertificatePaths {
        cert: tls.identity.certificate().to_str()?,
        private_key: tls.identity.private_key().to_str()?,
        kind: CertificateKind::X509,
    })
}

/// Hands tokio-quiche a context built, and checked, before dialling.
///
/// If the hook returned nothing, tokio-quiche would fall back to a context
/// with no client certificate, and the relay would refuse the handshake with
/// an error that says nothing about why. Building first means a bad identity
/// is reported as exactly that.
struct PrebuiltContext {
    context: Mutex<Option<SslContextBuilder>>,
}

impl ConnectionHook for PrebuiltContext {
    fn create_custom_ssl_context_builder(
        &self,
        _paths: TlsCertificatePaths<'_>,
    ) -> Option<SslContextBuilder> {
        let context = self.context.lock().ok().and_then(|mut slot| slot.take());
        if context.is_none() {
            error!("TLS context requested twice for one connection");
        }
        context
    }
}
