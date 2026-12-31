//! The connector's identity on disk.
//!
//! An identity is three files in the directory the agent is configured with:
//! the private key, the certificate, and the trust bundle (see
//! `chord_common::identity::identity_files`). They are written when the agent
//! enrolls and read every time it connects.
//!
//! Three properties are requirements rather than details:
//!
//! - **No half-written files.** Each file is replaced atomically (see
//!   `files`). A crash mid-write leaves the old file or the new one, never a
//!   truncated key that fails mysteriously ever after.
//! - **No moment where the key is readable by others.** The key file is
//!   created owner-only, rather than created and then restricted.
//! - **A configured location.** On Kubernetes the directory has to be a
//!   volume that survives a restart; if it is not, the connector demands
//!   re-enrollment on every restart, which looks like a certificate problem
//!   but is a storage one.
//!
//! The private key never leaves this module except to the TLS library on this
//! machine.

use std::path::{Path, PathBuf};

use boring::asn1::Asn1Time;
use boring::x509::X509;
use chord_common::identity::identity_files;
use chord_common::{ConnectorId, TrustDomain};
use chord_identity::verification::identity_in_own_certificate;
use chord_identity::{OwnProof, TrustAnchors};

use crate::files::{Secrecy, WriteError, create_private_dir, write_atomically};

/// A failed write of the identity.
pub type IdentityWriteError = WriteError;

/// The directory holding this connector's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityStore {
    dir: PathBuf,
}

/// What this connector's own certificate says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnCertificate {
    pub connector: ConnectorId,
    pub trust_domain: TrustDomain,
    /// Hexadecimal, as the control gateway is told it.
    pub serial: String,
    pub expires_unix_seconds: i64,
}

impl IdentityStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether this connector has an identity to present. A key without a
    /// certificate is an enrollment that did not finish, and counts as none.
    pub fn is_enrolled(&self) -> bool {
        self.path(identity_files::PRIVATE_KEY).is_file()
            && self.path(identity_files::CERTIFICATE).is_file()
    }

    /// Reads the current certificate. Read afresh each time, because renewal
    /// replaces it while the agent runs.
    pub fn certificate(&self) -> Result<OwnCertificate, String> {
        let pem = std::fs::read(self.path(identity_files::CERTIFICATE))
            .map_err(|error| format!("cannot read the certificate: {error}"))?;
        let (trust_domain, connector) = identity_in_own_certificate(&pem)?;
        let certificate = X509::from_pem(&pem).map_err(|error| error.to_string())?;
        let serial =
            chord_identity::serial_in_hex(&certificate).map_err(|error| error.to_string())?;
        let epoch = Asn1Time::from_unix(0).map_err(|error| error.to_string())?;
        let lifetime = epoch
            .diff(certificate.not_after())
            .map_err(|error| error.to_string())?;
        Ok(OwnCertificate {
            connector,
            trust_domain,
            serial,
            expires_unix_seconds: i64::from(lifetime.days) * 24 * 60 * 60
                + i64::from(lifetime.secs),
        })
    }

    /// What proves to another connector which one this is: the private key
    /// and the certificates it is shown with. Read afresh after a renewal.
    pub fn proof(&self) -> Result<OwnProof, String> {
        let read = |file: &str| {
            std::fs::read(self.path(file)).map_err(|error| format!("cannot read {file}: {error}"))
        };
        OwnProof::from_pem(
            &read(identity_files::PRIVATE_KEY)?,
            &read(identity_files::CERTIFICATE)?,
        )
        .map_err(|error| format!("cannot use the private key and certificate: {error}"))
    }

    /// The roots this connector was given when it enrolled. They are the
    /// trust anchors until a verified document says otherwise.
    pub fn trust_bundle(&self) -> Result<TrustAnchors, String> {
        let pem = std::fs::read(self.path(identity_files::TRUST_BUNDLE))
            .map_err(|error| format!("cannot read the trust bundle: {error}"))?;
        TrustAnchors::from_pem(&pem).map_err(|error| error.to_string())
    }

    /// Stores a newly issued identity.
    ///
    /// The certificate is written last, so an interrupted write never leaves
    /// a certificate beside a key it does not match — and [`Self::is_enrolled`]
    /// stays false until everything is in place.
    pub fn save(
        &self,
        private_key_pem: &str,
        certificate_pem: &str,
        trust_bundle_pem: &str,
    ) -> Result<(), IdentityWriteError> {
        create_private_dir(&self.dir)?;
        write_atomically(
            &self.path(identity_files::PRIVATE_KEY),
            private_key_pem.as_bytes(),
            Secrecy::OwnerOnly,
        )?;
        write_atomically(
            &self.path(identity_files::TRUST_BUNDLE),
            trust_bundle_pem.as_bytes(),
            Secrecy::Public,
        )?;
        write_atomically(
            &self.path(identity_files::CERTIFICATE),
            certificate_pem.as_bytes(),
            Secrecy::Public,
        )
    }

    /// Deletes the identity, and the state kept beside it, for a connector
    /// that has been deleted in Chord: nothing it holds is any use again.
    pub fn remove(&self) -> std::io::Result<()> {
        match std::fs::remove_dir_all(&self.dir) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            removed => removed,
        }
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.join(file)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("chord-identity-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_saved_identity_is_enrolled_and_its_key_is_private() {
        let store = IdentityStore::new(scratch("saved"));
        assert!(!store.is_enrolled());

        store.save("KEY", "CERT", "BUNDLE").unwrap();
        assert!(store.is_enrolled());
        assert_eq!(
            fs::read_to_string(store.path(identity_files::CERTIFICATE)).unwrap(),
            "CERT"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path(identity_files::PRIVATE_KEY))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "the key must be readable by its owner only"
            );
        }
    }

    #[test]
    fn saving_again_replaces_every_file() {
        let store = IdentityStore::new(scratch("replaced"));
        store.save("OLD KEY", "OLD CERT", "OLD BUNDLE").unwrap();
        store.save("NEW KEY", "NEW CERT", "NEW BUNDLE").unwrap();

        assert_eq!(
            fs::read_to_string(store.path(identity_files::PRIVATE_KEY)).unwrap(),
            "NEW KEY"
        );
        assert_eq!(
            fs::read_to_string(store.path(identity_files::CERTIFICATE)).unwrap(),
            "NEW CERT"
        );
        let leftovers: Vec<_> = fs::read_dir(store.dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".new"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temporary files may be left behind"
        );
    }

    #[test]
    fn a_removed_identity_is_gone_with_its_state() {
        let store = IdentityStore::new(scratch("removed"));
        store.save("KEY", "CERT", "BUNDLE").unwrap();
        fs::create_dir_all(store.dir().join("state")).unwrap();

        store.remove().unwrap();
        assert!(!store.dir().exists());
        store.remove().unwrap();
    }

    #[test]
    fn a_key_without_a_certificate_is_not_an_identity() {
        let dir = scratch("half");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(identity_files::PRIVATE_KEY), "KEY").unwrap();
        assert!(!IdentityStore::new(dir).is_enrolled());
    }
}
