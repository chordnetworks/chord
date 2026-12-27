//! The file `chord ca sign` writes and a relay or connector reads with
//! `--configuration`: every connector's signed document, from one
//! permissions file.
//!
//! It is a `SignedDocuments` message and nothing more. Each document in it
//! is exactly what the control plane would send on a session, so whoever
//! reads the file verifies each one exactly as it would verify one sent:
//! nothing here is trusted because it came from a file.

use chord_identity::Expiry;
use prost::Message;
use thiserror::Error;

use crate::document::{DocumentError, signer_expiry};
use crate::v1::{ConnectorDocument, SignedDocuments};

/// Far more than any file of documents needs, and little enough that a
/// wrong path (a disk image, a log) is refused before it is read whole.
pub const MAX_SIGNED_FILE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum SignedFileError {
    #[error("it is {0} bytes, more than a file of documents can be ({MAX_SIGNED_FILE_BYTES})")]
    TooLarge(usize),

    #[error("it is not a file `chord ca sign` wrote: {0}")]
    Undecodable(#[from] prost::DecodeError),

    #[error("a document in it cannot be read: {0}")]
    Document(#[from] DocumentError),
}

pub fn encode(documents: Vec<ConnectorDocument>) -> Vec<u8> {
    SignedDocuments { documents }.encode_to_vec()
}

pub fn decode(bytes: &[u8]) -> Result<Vec<ConnectorDocument>, SignedFileError> {
    if bytes.len() > MAX_SIGNED_FILE_BYTES {
        return Err(SignedFileError::TooLarge(bytes.len()));
    }
    Ok(SignedDocuments::decode(bytes)?.documents)
}

/// When the file ends, or `None` for one naming no connectors, which holds
/// nothing to end. One certificate signs every document in a file, so the
/// first says it for all. Like [`signer_expiry`], it checks nothing.
pub fn expiry(bytes: &[u8]) -> Result<Option<Expiry>, SignedFileError> {
    decode(bytes)?
        .first()
        .map(|document| signer_expiry(&document.signed_document))
        .transpose()
        .map_err(SignedFileError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_come_back_as_they_were_written() {
        let documents = vec![
            ConnectorDocument {
                connector_id: "00000000-0000-4000-8000-00000000000a".to_owned(),
                signed_document: vec![1, 2, 3],
            },
            ConnectorDocument {
                connector_id: "00000000-0000-4000-8000-00000000000b".to_owned(),
                signed_document: vec![4, 5],
            },
        ];
        assert_eq!(decode(&encode(documents.clone())).unwrap(), documents);
    }

    #[test]
    fn a_file_naming_no_connectors_never_ends() {
        assert_eq!(expiry(&encode(Vec::new())).unwrap(), None);
    }

    #[test]
    fn something_else_is_refused() {
        assert!(matches!(
            decode(b"[network]\nid = \"oops\"\n"),
            Err(SignedFileError::Undecodable(_))
        ));
        assert!(matches!(
            decode(&vec![0; MAX_SIGNED_FILE_BYTES + 1]),
            Err(SignedFileError::TooLarge(_))
        ));
    }
}
