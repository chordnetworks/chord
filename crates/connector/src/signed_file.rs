//! Running the connector from a file `chord ca sign` wrote, with no control
//! plane.
//!
//! The file holds every connector's document. At start the connector takes
//! its own and hands it to its `ConfigurationKeeper` exactly as a control
//! session would, so it is verified, saved and applied the same way, and a
//! restart with the same file changes nothing. Nothing renews the
//! certificate and nothing can say the connector was deleted: to change
//! anything, sign the file again and restart.

use std::path::Path;

use chord_common::ConnectorId;
use chord_proto::signed_file;

/// This connector's document in the file at `path`, or why there is none.
pub fn document_for(path: &Path, connector: ConnectorId) -> Result<Vec<u8>, String> {
    let bytes =
        std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    let documents =
        signed_file::decode(&bytes).map_err(|error| format!("{}: {error}", path.display()))?;
    let wanted = connector.to_string();
    documents
        .into_iter()
        .find(|document| document.connector_id == wanted)
        .map(|document| document.signed_document)
        .ok_or_else(|| {
            format!(
                "{} holds no document for this connector, {connector}; is it in the \
                 permissions file under this id?",
                path.display()
            )
        })
}

#[cfg(test)]
mod tests {
    use chord_proto::v1::ConnectorDocument;

    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    fn file_holding(name: &str, connectors: &[&str]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "chord-connector-signed-{}-{name}",
            std::process::id()
        ));
        let documents = connectors
            .iter()
            .map(|id| ConnectorDocument {
                connector_id: (*id).to_owned(),
                signed_document: id.as_bytes().to_vec(),
            })
            .collect();
        std::fs::write(&path, signed_file::encode(documents)).unwrap();
        path
    }

    #[test]
    fn its_own_document_is_found() {
        let path = file_holding("found", &[A, B]);
        let document = document_for(&path, ConnectorId::parse(B).unwrap()).unwrap();
        assert_eq!(document, B.as_bytes());
    }

    #[test]
    fn a_file_without_it_says_so() {
        let path = file_holding("absent", &[A]);
        let error = document_for(&path, ConnectorId::parse(B).unwrap()).unwrap_err();
        assert!(
            error.contains("holds no document for this connector"),
            "{error}"
        );
    }

    #[test]
    fn a_missing_file_says_so() {
        let path = std::env::temp_dir().join("chord-connector-signed-nowhere");
        let error = document_for(&path, ConnectorId::parse(A).unwrap()).unwrap_err();
        assert!(error.contains("cannot read"), "{error}");
    }
}
