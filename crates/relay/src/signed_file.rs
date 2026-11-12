//! Running the relay from a file `chord ca sign` wrote, with no control
//! plane.
//!
//! At start the relay reads the file once and treats each document in it as
//! if the control plane had just sent it: verified under the same roots by
//! the same [`control::receive`], and held the same way. A refused document
//! stops the relay starting, since a relay quietly serving fewer connectors
//! than the file names would be hard to tell from one serving them all. Once
//! everything is held the relay counts as caught up, and as nothing ever says
//! the control plane went away, it never counts as stale. To change anything,
//! sign the file again and restart.

use std::path::PathBuf;

use chord_common::TrustDomain;
use chord_identity::{ConfigurationSignerTrust, TrustAnchors};
use chord_proto::v1::AckResult;
use chord_proto::{DocumentVerifier, signed_file};
use thiserror::Error;

use crate::control;
use crate::documents::HeldDocuments;

/// The file, and what its documents must be signed under.
#[derive(Debug, Clone)]
pub struct SignedFileSettings {
    pub path: PathBuf,
    pub anchors: TrustAnchors,
    pub trust_domain: TrustDomain,
}

#[derive(Debug, Error)]
pub enum SignedFileError {
    #[error("cannot read {path}: {source}")]
    Unreadable {
        path: String,
        source: std::io::Error,
    },

    #[error("{path}: {source}")]
    Undecodable {
        path: String,
        source: signed_file::SignedFileError,
    },

    #[error("{path} holds a document for connector {connector} that was refused: {detail}")]
    Refused {
        path: String,
        connector: String,
        detail: String,
    },
}

/// Holds every document in the file, and marks the relay caught up. Returns
/// how many connectors it now holds.
pub fn hold_all(
    settings: &SignedFileSettings,
    documents: &HeldDocuments,
) -> Result<usize, SignedFileError> {
    let path = settings.path.display().to_string();
    let bytes = std::fs::read(&settings.path).map_err(|source| SignedFileError::Unreadable {
        path: path.clone(),
        source,
    })?;
    let file = signed_file::decode(&bytes).map_err(|source| SignedFileError::Undecodable {
        path: path.clone(),
        source,
    })?;

    let mut verifier = DocumentVerifier::new(ConfigurationSignerTrust::new(
        settings.anchors.clone(),
        settings.trust_domain.clone(),
    ));
    for document in &file {
        // `None` is a document older than one already held for the same
        // connector, which a file signed in one go never has; it changes
        // nothing either way.
        if let Some(ack) = control::receive(&mut verifier, documents, document)
            && ack.result != i32::from(AckResult::Applied)
        {
            return Err(SignedFileError::Refused {
                path,
                connector: ack.connector_id,
                detail: ack.detail,
            });
        }
    }
    documents.mark_relay_synced();
    Ok(documents.len())
}
