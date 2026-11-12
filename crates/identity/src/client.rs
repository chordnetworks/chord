//! A caller's side of TLS: which servers it trusts, and how it proves who it
//! is.
//!
//! A connector talks to several Chord servers — its relay over QUIC, the
//! control gateway over TCP, the certificate authority — and a relay talks to
//! the control gateway. Every one of those connections is set up the same
//! way: verify the server against the trust it was configured with, present
//! the caller's certificate, and sign the handshake with the matching private
//! key, which never leaves the machine. [`ClientTls`] is that setup, defined
//! once and applied to whichever transport is dialling.

use std::path::{Path, PathBuf};

use boring::ssl::{SslContextBuilder, SslFiletype, SslMethod, SslVerifyMode};
use chord_common::identity::identity_files;
use thiserror::Error;

/// Which certificates a connector accepts from a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsTrust {
    /// Verify against the operating system's root certificates, as a browser
    /// would. Requires the server to have a publicly trusted certificate.
    SystemRoots,
    /// Verify against one PEM file holding the CA that issued the server's
    /// certificate — Chord's trust bundle, or a development root.
    CaFile(PathBuf),
}

/// The certificate and private key a caller proves its identity with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    certificate: PathBuf,
    private_key: PathBuf,
}

impl ClientIdentity {
    /// A certificate, followed by the CA that issued it, and its key, such as
    /// a relay's.
    pub fn from_files(certificate: &Path, private_key: &Path) -> Self {
        Self {
            certificate: certificate.to_owned(),
            private_key: private_key.to_owned(),
        }
    }

    /// The identity kept in an agent's identity directory.
    pub fn in_directory(dir: &Path) -> Self {
        Self {
            certificate: dir.join(identity_files::CERTIFICATE),
            private_key: dir.join(identity_files::PRIVATE_KEY),
        }
    }

    pub fn certificate(&self) -> &Path {
        &self.certificate
    }

    pub fn private_key(&self) -> &Path {
        &self.private_key
    }
}

/// Everything a caller's TLS needs: whom to trust, and who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientTls {
    pub trust: TlsTrust,
    pub identity: ClientIdentity,
}

/// Why a caller's TLS could not be set up — almost always a missing or
/// mismatched identity file.
#[derive(Debug, Error)]
#[error("cannot {step}: {source}")]
pub struct TlsSetupError {
    step: &'static str,
    source: boring::error::ErrorStack,
}

impl ClientTls {
    /// A fresh TLS context set up for one connection.
    pub fn context(&self) -> Result<SslContextBuilder, TlsSetupError> {
        let mut context =
            SslContextBuilder::new(SslMethod::tls()).map_err(|source| TlsSetupError {
                step: "create context",
                source,
            })?;
        self.configure(&mut context)?;
        Ok(context)
    }

    /// Applies this trust and identity to a context someone else created —
    /// such as the one inside a TCP connector — so each transport uses the
    /// same setup rather than its own copy of it.
    pub fn configure(&self, context: &mut SslContextBuilder) -> Result<(), TlsSetupError> {
        let step = |step| move |source| TlsSetupError { step, source };
        match &self.trust {
            TlsTrust::SystemRoots => context
                .set_default_verify_paths()
                .map_err(step("load the system roots"))?,
            TlsTrust::CaFile(path) => context
                .set_ca_file(path)
                .map_err(step("load the CA file"))?,
        }
        context.set_verify(SslVerifyMode::PEER);
        context
            .set_certificate_chain_file(&self.identity.certificate)
            .map_err(step("load the certificate"))?;
        context
            .set_private_key_file(&self.identity.private_key, SslFiletype::PEM)
            .map_err(step("load the key"))?;
        context
            .check_private_key()
            .map_err(step("match the key to its certificate"))?;
        Ok(())
    }
}
