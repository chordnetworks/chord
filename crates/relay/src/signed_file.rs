//! Running the relay from a file `chord ca sign` wrote, with no control
//! plane.
//!
//! At start the relay reads the file once and treats each document in it as
//! if the control plane had just sent it: verified under the same roots by
//! the same [`DocumentVerifier`], and held the same way. A refused document
//! stops the relay starting, since a relay quietly serving fewer connectors
//! than the file names would be hard to tell from one serving them all. Once
//! everything is held the relay counts as caught up, and as nothing ever says
//! the control plane went away, it never counts as stale.
//!
//! While it runs, [`follow`] looks at the file's modification time every
//! [`CHECK_EVERY`]. When it changes, the file is read and verified the same
//! way, and taken whole: each newer document is held, reaching the sessions
//! that follow it, and a connector the file no longer names is forgotten. A
//! file that does not verify then changes nothing: the relay is already
//! serving, and what it holds was signed too, so it keeps that and says why.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use chord_common::{ConnectorId, TrustDomain};
use chord_identity::{ConfigurationSignerTrust, TrustAnchors};
use chord_proto::{DocumentVerifier, VerifiedDocument, signed_file};
use thiserror::Error;
use tokio::time::MissedTickBehavior;
use tracing::{info, warn};

use crate::documents::HeldDocuments;

/// How often a running relay looks at whether the file has changed.
pub const CHECK_EVERY: Duration = Duration::from_secs(2);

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
    take(documents, &read(settings)?);
    documents.mark_relay_synced();
    Ok(documents.len())
}

/// When the file was last changed, or `None` when it cannot be told.
pub fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
}

/// Takes the file again each time it changes, until the task is ended.
/// `seen` is its modification time when the relay read it at start.
pub async fn follow(
    settings: SignedFileSettings,
    documents: Arc<HeldDocuments>,
    mut seen: Option<SystemTime>,
) {
    let mut checks = tokio::time::interval(CHECK_EVERY);
    checks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        checks.tick().await;
        let now = modified(&settings.path);
        if now == seen {
            continue;
        }
        // The time is taken before the file is read, so a write that lands
        // in between moves the time on again and is read at the next check.
        seen = now;
        match read(&settings) {
            Ok(file) => {
                take(&documents, &file);
                info!(file = %settings.path.display(), connectors = documents.len(), "took the signed file again");
            }
            Err(error) => {
                warn!(%error, "the signed file changed but was not taken; what was held stays");
            }
        }
    }
}

/// Every document in the file, each verified. One refused refuses the file,
/// so the relay never acts on part of it.
fn read(settings: &SignedFileSettings) -> Result<Vec<VerifiedDocument>, SignedFileError> {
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
    let mut checked = Vec::with_capacity(file.len());
    for document in &file {
        let refused = |detail: String| SignedFileError::Refused {
            path: path.clone(),
            connector: document.connector_id.clone(),
            detail,
        };
        let connector = ConnectorId::parse(&document.connector_id)
            .map_err(|_| refused("the document names no connector".to_owned()))?;
        let document = verifier
            .verify(&document.signed_document, connector)
            .map_err(|error| refused(error.to_string()))?;
        checked.push(document);
    }
    Ok(checked)
}

/// Makes what is held what `file` says: each document newer than the one
/// held for its connector is held, and every connector `file` does not name
/// is forgotten, which ends its sessions and refuses it when it next
/// connects.
fn take(documents: &HeldDocuments, file: &[VerifiedDocument]) {
    for document in file {
        let held = documents.get(document.target).map(|held| held.generation);
        // An equal generation is the document already held. An older one is
        // never in a file signed after the one held, and changes nothing.
        if held.is_none_or(|generation| generation < document.generation) {
            documents.hold(document);
            let policy = document.configuration.policy();
            info!(
                connector = %document.target,
                generation = document.generation,
                network = %document.configuration.overlay_network(),
                address = %document.configuration.overlay_address(),
                may_reach = policy.may_reach().len(),
                reachable_by = policy.reachable_by().len(),
                "holding a connector's document"
            );
        }
    }
    for (connector, _) in documents.generations() {
        if !file.iter().any(|document| document.target == connector) {
            documents.forget(connector);
            info!(%connector, "forgot a connector the signed file no longer names");
        }
    }
}
