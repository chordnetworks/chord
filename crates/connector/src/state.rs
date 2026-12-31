//! What the agent remembers between runs: the last configuration it applied,
//! the roots it trusts configuration from, which of the machine's interfaces it
//! switched forwarding on for, and which connectors it has encrypted with.
//!
//! All live in `<identity-dir>/state/`, beside the identity rather than in
//! it, so there is one volume to keep but a state write can never damage the
//! key — the identity changes on renewal, the state on every document.
//!
//! ```text
//! <identity-dir>/state/desired-state.cose   the signed document, byte for byte
//! <identity-dir>/state/trust-anchors.pem    the roots in force
//! <identity-dir>/state/forwarding           interfaces forwarding was switched on for
//! <identity-dir>/state/encrypted-with       connectors never again talked to readable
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
//!   agent asks the control plane for a full document and carries on. The one
//!   exception is `encrypted-with`, which nobody else can tell it again:
//!   taking it for empty could send readable what may never be, so a
//!   connector that cannot read it does not start.

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use chord_common::{ConnectorId, OverlayAddress};
use chord_identity::TrustAnchors;
use thiserror::Error;
use tracing::warn;

use crate::encryption::{Encrypted, EncryptedWith};
use crate::files::{Secrecy, WriteError, create_private_dir, write_atomically};

const STATE_DIR: &str = "state";
const DOCUMENT_FILE: &str = "desired-state.cose";
const ANCHORS_FILE: &str = "trust-anchors.pem";
const FORWARDING_FILE: &str = "forwarding";
pub(crate) const ENCRYPTED_WITH: &str = "encrypted-with";

/// The schema this code writes and reads. Bump it when a file's layout
/// changes; an agent finding a version it does not know treats the file as
/// absent, or for `encrypted-with` does not start.
const STATE_SCHEMA: u32 = 1;

/// Why a file that is there cannot be used.
#[derive(Debug, Error)]
pub enum StateError {
    #[error("cannot read {}: {source}", path.display())]
    Unreadable {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("{} was written by a version of chord this one does not understand", path.display())]
    UnknownSchema { path: PathBuf },

    #[error("{} is damaged", path.display())]
    Damaged { path: PathBuf },
}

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

    /// The connectors this one has encrypted with, in this run or before.
    /// Unlike the rest, a file that is there and cannot be read is an error:
    /// taking it for none would let this connector send readable what it
    /// said it never would.
    pub fn load_encrypted(&self) -> Result<EncryptedWith, StateError> {
        let body = self.read_body(ENCRYPTED_WITH)?.unwrap_or_default();
        encrypted_from_text(&String::from_utf8_lossy(&body)).ok_or_else(|| StateError::Damaged {
            path: self.path(ENCRYPTED_WITH),
        })
    }

    pub fn save_encrypted(&self, encrypted_with: &EncryptedWith) -> Result<(), WriteError> {
        self.save_encrypted_text(&encrypted_to_text(encrypted_with))
    }

    /// The same as text, for whoever keeps a copy. A damaged file is an error
    /// here too, so that it never replaces a good copy.
    pub fn load_encrypted_text(&self) -> Result<String, StateError> {
        Ok(encrypted_to_text(&self.load_encrypted()?))
    }

    /// Saves a copy made earlier. [`Self::load_encrypted`] is what finds out
    /// whether it is damaged.
    pub fn save_encrypted_text(&self, text: &str) -> Result<(), WriteError> {
        self.write(ENCRYPTED_WITH, text.as_bytes())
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

    /// The body of `file` after its header, or `None`, with the reason in the
    /// log, if there is none this agent can read.
    fn read(&self, file: &str) -> Option<Vec<u8>> {
        self.read_body(file).unwrap_or_else(|error| {
            warn!(%error, "starting without what was saved there");
            None
        })
    }

    /// The body of `file` after its header, or `None` if there is no file.
    fn read_body(&self, file: &str) -> Result<Option<Vec<u8>>, StateError> {
        let path = self.path(file);
        let contents = match std::fs::read(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(StateError::Unreadable { path, source }),
        };

        if let Some(body) = contents.strip_prefix(header(file).as_bytes()) {
            return Ok(Some(body.to_vec()));
        }
        let kind_prefix = format!("chord-agent-state {file} v");
        if contents.starts_with(kind_prefix.as_bytes()) {
            return Err(StateError::UnknownSchema { path });
        }
        Err(StateError::Damaged { path })
    }
}

/// One line for each connector: its id, its address, and when the two agreed
/// a key if they have, in seconds since 1970.
fn encrypted_to_text(encrypted_with: &EncryptedWith) -> String {
    let mut text = String::new();
    for (connector, encrypted) in encrypted_with {
        let _ = write!(text, "{connector} {}", encrypted.at);
        if let Some(agreed) = encrypted.agreed {
            let since = agreed.duration_since(UNIX_EPOCH).unwrap_or_default();
            let _ = write!(text, " {}", since.as_secs());
        }
        text.push('\n');
    }
    text
}

/// Reads [`encrypted_to_text`]'s lines, or `None` if any is damaged.
fn encrypted_from_text(text: &str) -> Option<EncryptedWith> {
    text.lines().map(encrypted_in).collect()
}

fn encrypted_in(line: &str) -> Option<(ConnectorId, Encrypted)> {
    let mut words = line.split(' ');
    let connector = ConnectorId::parse(words.next()?).ok()?;
    let at = OverlayAddress::new(words.next()?.parse().ok()?);
    let agreed = match words.next() {
        Some(seconds) => Some(UNIX_EPOCH.checked_add(Duration::from_secs(seconds.parse().ok()?))?),
        None => None,
    };
    let encrypted = Encrypted { at, agreed };
    words.next().is_none().then_some((connector, encrypted))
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

    #[test]
    fn the_connectors_encrypted_with_are_remembered() {
        let store = scratch("encrypted");
        assert_eq!(store.load_encrypted().unwrap(), EncryptedWith::new());

        let db = ConnectorId::parse("00000000-0000-4000-8000-00000000000b").unwrap();
        let encrypted = Encrypted {
            at: OverlayAddress::new([100, 96, 0, 3].into()),
            agreed: Some(UNIX_EPOCH + Duration::from_secs(1_798_000_000)),
        };
        let only_proved = Encrypted {
            agreed: None,
            ..encrypted
        };
        let app = ConnectorId::parse("00000000-0000-4000-8000-00000000000c").unwrap();
        let encrypted_with = EncryptedWith::from([(db, encrypted), (app, only_proved)]);
        store.save_encrypted(&encrypted_with).unwrap();
        assert_eq!(store.load_encrypted().unwrap(), encrypted_with);

        // Never taken for none, which would undo what was promised.
        let text = store.load_encrypted_text().unwrap();
        store
            .save_encrypted_text(&format!("nonsense\n{text}"))
            .unwrap();
        store.load_encrypted().unwrap_err();
        store.load_encrypted_text().unwrap_err();
        std::fs::write(store.path(ENCRYPTED_WITH), "").unwrap();
        store.load_encrypted().unwrap_err();
    }

    /// Damage and an unknown schema are both "no state", never an error,
    /// except for `encrypted-with`, which has its own test above.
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
