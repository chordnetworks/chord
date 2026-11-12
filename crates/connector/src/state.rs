//! What the agent remembers between runs: the last configuration it applied,
//! the roots it trusts configuration from, and which of the machine's
//! interfaces it switched forwarding on for.
//!
//! All live in `<identity-dir>/state/`, beside the identity rather than in
//! it, so there is one volume to keep but a state write can never damage the
//! key — the identity changes on renewal, the state on every document.
//!
//! ```text
//! <identity-dir>/state/desired-state.cose   the signed document, byte for byte
//! <identity-dir>/state/trust-anchors.pem    the roots in force
//! <identity-dir>/state/forwarding           interfaces forwarding was switched on for
//! ```
//!
//! Three rules:
//!
//! - **The document is kept as the signed bytes**, never as the configuration
//!   read out of it, and the caller verifies it again on load. Root on this
//!   machine can replace the key, but cannot hand the agent configuration
//!   Chord did not sign.
//! - **Each file starts with a line naming its kind and schema version**, so
//!   "written by a version I do not understand" and "damaged" can be told
//!   apart in the log.
//! - **Unreadable state is empty state, never fatal.** A disk glitch must not
//!   become a connector that will not start until someone visits it: the
//!   agent asks the control plane for a full document and carries on.

use std::path::{Path, PathBuf};

use chord_identity::TrustAnchors;
use tracing::warn;

use crate::files::{Secrecy, WriteError, create_private_dir, write_atomically};

const STATE_DIR: &str = "state";
const DOCUMENT_FILE: &str = "desired-state.cose";
const ANCHORS_FILE: &str = "trust-anchors.pem";
const FORWARDING_FILE: &str = "forwarding";

/// The schema this code writes and reads. Bump it when a file's layout
/// changes; an agent finding a version it does not know treats the file as
/// absent.
const STATE_SCHEMA: u32 = 1;

/// The agent's state directory.
#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
}

impl StateStore {
    /// The state kept beside the identity in `identity_dir`.
    pub fn beside_identity(identity_dir: &Path) -> Self {
        Self {
            dir: identity_dir.join(STATE_DIR),
        }
    }

    /// The last document this agent applied, unverified. `None` if there is
    /// none, or none this agent can read.
    pub fn load_document(&self) -> Option<Vec<u8>> {
        self.read(DOCUMENT_FILE)
    }

    pub fn save_document(&self, signed_bytes: &[u8]) -> Result<(), WriteError> {
        self.write(DOCUMENT_FILE, signed_bytes)
    }

    /// The roots configuration was last trusted from. `None` if never saved
    /// or unreadable, in which case the enrollment trust bundle applies.
    pub fn load_anchors(&self) -> Option<TrustAnchors> {
        let pem = self.read(ANCHORS_FILE)?;
        match TrustAnchors::from_pem(&pem) {
            Ok(anchors) => Some(anchors),
            Err(error) => {
                warn!(file = %self.path(ANCHORS_FILE).display(), %error, "saved trust anchors are damaged; ignoring them");
                None
            }
        }
    }

    pub fn save_anchors(&self, anchors: &TrustAnchors) -> Result<(), WriteError> {
        self.write(ANCHORS_FILE, anchors.to_pem().as_bytes())
    }

    /// The interfaces this agent switched forwarding on for and has not yet
    /// switched off, one name a line. Kept so that an agent that stopped
    /// without tidying up still puts them back the next time it runs, rather
    /// than taking forwarding someone else switched on for its own.
    pub fn load_forwarding(&self) -> Vec<String> {
        let Some(body) = self.read(FORWARDING_FILE) else {
            return Vec::new();
        };
        String::from_utf8_lossy(&body)
            .lines()
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub fn save_forwarding(&self, interfaces: &[String]) -> Result<(), WriteError> {
        let mut body = interfaces.join("\n");
        body.push('\n');
        self.write(FORWARDING_FILE, body.as_bytes())
    }

    fn path(&self, file: &str) -> PathBuf {
        self.dir.join(file)
    }

    fn write(&self, file: &str, body: &[u8]) -> Result<(), WriteError> {
        create_private_dir(&self.dir)?;
        let mut contents = header(file).into_bytes();
        contents.extend_from_slice(body);
        write_atomically(&self.path(file), &contents, Secrecy::Public)
    }

    /// The body of `file` after its header, or `None` — with the reason in
    /// the log — if it is missing, unreadable, damaged or from a schema this
    /// agent does not know.
    fn read(&self, file: &str) -> Option<Vec<u8>> {
        let path = self.path(file);
        let contents = match std::fs::read(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => {
                warn!(file = %path.display(), %error, "cannot read saved state; starting without it");
                return None;
            }
        };

        let expected = header(file);
        if let Some(body) = contents.strip_prefix(expected.as_bytes()) {
            return Some(body.to_vec());
        }
        let kind_prefix = format!("chord-agent-state {file} v");
        if contents.starts_with(kind_prefix.as_bytes()) {
            warn!(file = %path.display(), "saved state was written by a version of the agent this one does not understand; starting without it");
        } else {
            warn!(file = %path.display(), "saved state is damaged; starting without it");
        }
        None
    }
}

/// The first line of every state file: what it is, and which schema.
fn header(file: &str) -> String {
    format!("chord-agent-state {file} v{STATE_SCHEMA}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> StateStore {
        let dir = std::env::temp_dir().join(format!("chord-state-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        StateStore::beside_identity(&dir)
    }

    #[test]
    fn a_saved_document_comes_back_byte_for_byte() {
        let store = scratch("round-trip");
        assert_eq!(store.load_document(), None);

        store.save_document(b"\x84\x00signed\xff").unwrap();
        assert_eq!(
            store.load_document().as_deref(),
            Some(&b"\x84\x00signed\xff"[..])
        );
    }

    #[test]
    fn the_interfaces_forwarding_was_switched_on_for_are_remembered() {
        let store = scratch("forwarding");
        assert_eq!(store.load_forwarding(), Vec::<String>::new());

        store
            .save_forwarding(&["chord0".to_owned(), "eth1".to_owned()])
            .unwrap();
        assert_eq!(store.load_forwarding(), ["chord0", "eth1"]);

        store.save_forwarding(&[]).unwrap();
        assert_eq!(store.load_forwarding(), Vec::<String>::new());
    }

    /// Damage and an unknown schema are both "no state", never an error.
    #[test]
    fn unreadable_state_is_empty_state() {
        let store = scratch("unreadable");
        store.save_document(b"document").unwrap();
        let path = store.path(DOCUMENT_FILE);

        std::fs::write(&path, b"garbage").unwrap();
        assert_eq!(store.load_document(), None);

        std::fs::write(
            &path,
            format!("chord-agent-state {DOCUMENT_FILE} v99\nfuture"),
        )
        .unwrap();
        assert_eq!(store.load_document(), None);
    }
}
