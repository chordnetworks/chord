//! The token the Console shows, which `chord connector join <token>` reads:
//! everything a connector needs to enroll with Chord's control plane, in
//! one word a person can paste.
//!
//! It carries what four settings carried before it: which connector, its
//! one-time enrolment token, where enrollment is, and where the control
//! plane is. Where an environment's servers are signed by a private root,
//! that root comes too, so the program alone needs nothing else. The private
//! key is not in it: `join` makes one on the machine, and only its public
//! half ever leaves.
//!
//! The text is `chord_join_` followed by standard base64 of one JSON object:
//!
//! ```text
//! {"connector":"<uuid>","name":"web-1","token":"chord_et_…",
//!  "enroll":"https://…","control":"https://…","root":"-----BEGIN CERTIFICATE-----…"}
//! ```
//!
//! The Management API writes it (`JoinTokenFormat.java`); this module reads
//! it. Both are tested against the same example, so they cannot drift. A
//! token comes from whoever pasted it, so reading one never panics: each
//! field is checked, and anything wrong is refused in a sentence.

use std::path::Path;

use chord_common::ConnectorId;
use chord_common::config::HttpsUrl;
use chord_common::enrollment::EnrollmentToken;
use chord_common::identity::identity_files;
use chord_identity::TrustAnchors;
use serde_json::Value;
use thiserror::Error;

use crate::config::ConnectorMode;
use crate::files::{Secrecy, WriteError, create_private_dir, write_atomically};

/// What every token starts with. A file and a token are told apart before
/// this is looked at; this tells a token from a mistyped word.
pub const PREFIX: &str = "chord_join_";

/// No real token comes near this, even with a root in it. Refusing longer
/// text before decoding keeps a pasted file, or worse, from being decoded.
const LONGEST: usize = 16 * 1024;

/// The enrolment token inside starts with this, as the API writes it.
const ENROLMENT_TOKEN_PREFIX: &str = "chord_et_";

/// Why text could not be read as a token.
#[derive(Debug, Error)]
pub enum JoinTokenError {
    #[error("this is not a token the Console shows: one starts `{PREFIX}`, and is pasted whole")]
    NotAToken,

    #[error("the token is damaged or cut short: {0}")]
    Damaged(String),
}

/// Everything one connector needs to enroll, as the token carries it.
#[derive(Clone)]
pub struct JoinToken {
    /// The connector's name, for what `join` says; nothing decides anything
    /// by it.
    pub name: String,
    pub connector: ConnectorId,
    /// The one-time enrolment token.
    pub secret: EnrollmentToken,
    /// Where enrollment is, checked but not yet looked up.
    pub enroll_url: HttpsUrl,
    /// Where the control plane is.
    pub control_url: HttpsUrl,
    /// The root Chord's servers chain to, when it is a private one.
    pub root_pem: Option<String>,
}

impl std::fmt::Debug for JoinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The enrolment token never appears in a log line.
        f.debug_struct("JoinToken")
            .field("name", &self.name)
            .field("connector", &self.connector)
            .finish_non_exhaustive()
    }
}

impl JoinToken {
    /// Reads a token, refusing anything that is not whole and well formed.
    pub fn from_text(text: &str) -> Result<Self, JoinTokenError> {
        let text = text.trim();
        if text.len() > LONGEST {
            return Err(JoinTokenError::Damaged(format!(
                "it is longer than any token ({} characters)",
                text.len()
            )));
        }
        let encoded = text.strip_prefix(PREFIX).ok_or(JoinTokenError::NotAToken)?;
        let bytes = boring::base64::decode_block(encoded)
            .map_err(|_| JoinTokenError::Damaged("it is not readable base64".to_owned()))?;
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| JoinTokenError::Damaged("what it holds cannot be read".to_owned()))?;

        let name = field(&value, "name", "the connector's name")?.trim();
        if !is_a_connectors_name(name) {
            return Err(JoinTokenError::Damaged(format!(
                "it names {name:?}, which is not a connector's name"
            )));
        }
        let connector = ConnectorId::parse(field(&value, "connector", "the connector")?)
            .map_err(|_| JoinTokenError::Damaged("the connector it names is not one".to_owned()))?;
        let secret = field(&value, "token", "the one-time token")?;
        if !secret.starts_with(ENROLMENT_TOKEN_PREFIX) {
            return Err(JoinTokenError::Damaged(
                "the one-time token inside it is not one".to_owned(),
            ));
        }
        let enroll_url = address(&value, "enroll", "where enrollment is")?;
        let control_url = address(&value, "control", "where the control plane is")?;
        let root_pem = match value.get("root") {
            None => None,
            Some(root) => {
                let pem = root.as_str().ok_or_else(|| {
                    JoinTokenError::Damaged("the root certificate in it is not text".to_owned())
                })?;
                TrustAnchors::from_pem(pem.as_bytes()).map_err(|error| {
                    JoinTokenError::Damaged(format!("the root certificate in it: {error}"))
                })?;
                Some(pem.to_owned())
            }
        };

        Ok(Self {
            name: name.to_owned(),
            connector,
            secret: EnrollmentToken::new(secret),
            enroll_url,
            control_url,
            root_pem,
        })
    }

    /// Where the root the token carried is kept, for trusting Chord's
    /// servers before and after enrolling; `None` when it carried none and
    /// the system's roots are trusted.
    pub fn server_root_in(&self, identity_dir: &Path) -> Option<std::path::PathBuf> {
        self.root_pem
            .as_ref()
            .map(|_| identity_dir.join(identity_files::SERVER_ROOT))
    }

    /// Writes the root the token carried, if any, into `identity_dir`.
    /// Written before enrolling, since enrolling already trusts it.
    pub fn write_server_root(&self, identity_dir: &Path) -> Result<(), WriteError> {
        let (Some(pem), Some(path)) = (&self.root_pem, self.server_root_in(identity_dir)) else {
            return Ok(());
        };
        create_private_dir(identity_dir)?;
        write_atomically(&path, pem.as_bytes(), Secrecy::Public)
    }

    /// Keeps where the control plane is, and the connector's name, beside
    /// the identity, so `chord connector run` with no flags starts it.
    pub fn keep_beside(&self, identity_dir: &Path) -> Result<(), WriteError> {
        create_private_dir(identity_dir)?;
        write_atomically(
            &identity_dir.join(identity_files::CONTROL_URL),
            format!("{}\n", self.control_url).as_bytes(),
            Secrecy::Public,
        )?;
        write_atomically(
            &identity_dir.join(identity_files::NAME),
            format!("{}\n", self.name).as_bytes(),
            Secrecy::Public,
        )
    }
}

/// The control plane's address `join` kept in `identity_dir`, if it kept
/// one and it still reads.
pub fn saved_control_url(identity_dir: &Path) -> Option<HttpsUrl> {
    let text = std::fs::read_to_string(identity_dir.join(identity_files::CONTROL_URL)).ok()?;
    HttpsUrl::parse(text.trim()).ok()
}

/// Keeps the mode a connector joined in beside its identity, so `chord
/// connector run` with no flags starts it the same way.
pub fn keep_mode(identity_dir: &Path, mode: ConnectorMode) -> Result<(), WriteError> {
    create_private_dir(identity_dir)?;
    write_atomically(
        &identity_dir.join(identity_files::MODE),
        format!("{mode}\n").as_bytes(),
        Secrecy::Public,
    )
}

/// The mode `join` kept in `identity_dir`, if it kept one and it still reads.
pub fn saved_mode(identity_dir: &Path) -> Option<ConnectorMode> {
    let text = std::fs::read_to_string(identity_dir.join(identity_files::MODE)).ok()?;
    text.trim().parse().ok()
}

/// The Management API allows a connector's name 1 to 100 characters. A
/// token's name is only printed and written into a file's contents, never
/// used as a file name as a join file's is, so any text is fine except
/// control characters, which would spoil what `join` prints.
fn is_a_connectors_name(name: &str) -> bool {
    (1..=100).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}

fn field<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a str, JoinTokenError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| JoinTokenError::Damaged(format!("it does not say {what}")))
}

fn address(value: &Value, key: &str, what: &str) -> Result<HttpsUrl, JoinTokenError> {
    HttpsUrl::parse(field(value, key, what)?)
        .map_err(|error| JoinTokenError::Damaged(format!("{what}: {error}")))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use chord_ca::dev_pki::{DevPki, DevPkiOptions};
    use chord_common::identity::TrustDomain;

    use super::*;

    /// The same string is in `JoinTokenFormatTests.java`, which checks the
    /// API writes exactly this for these values. Change both together.
    const EXAMPLE: &str = "chord_join_eyJjb25uZWN0b3IiOiIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMGEiLCJuYW1lIjoid2ViLTEiLCJ0b2tlbiI6ImNob3JkX2V0XzNmOWExYzA3XzAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYiLCJlbnJvbGwiOiJodHRwczovL2Vucm9sbC5leGFtcGxlOjg0NDMiLCJjb250cm9sIjoiaHR0cHM6Ly9jb250cm9sLmV4YW1wbGU6ODQ0NSJ9";

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("chord-join-token-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn encoded(json: &str) -> String {
        format!("{PREFIX}{}", boring::base64::encode_block(json.as_bytes()))
    }

    #[test]
    fn the_example_token_reads_as_written() {
        let token = JoinToken::from_text(EXAMPLE).unwrap();
        assert_eq!(token.name, "web-1");
        assert_eq!(
            token.connector,
            ConnectorId::parse("00000000-0000-4000-8000-00000000000a").unwrap()
        );
        assert_eq!(
            token.secret.expose(),
            format!("chord_et_3f9a1c07_{}", "0123456789abcdef".repeat(4))
        );
        assert_eq!(token.enroll_url.to_string(), "https://enroll.example:8443");
        assert_eq!(
            token.control_url.to_string(),
            "https://control.example:8445"
        );
        assert!(token.root_pem.is_none());
        assert!(!format!("{token:?}").contains("chord_et_"));
    }

    #[test]
    fn a_token_with_a_root_keeps_it() {
        let pki = DevPki::create(
            &scratch("pki"),
            &DevPkiOptions {
                trust_domain: TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let root = std::fs::read_to_string(pki.path(chord_identity::pki_files::ROOT_CERT)).unwrap();
        let json = serde_json::json!({
            "connector": "00000000-0000-4000-8000-00000000000a",
            "name": "web-1",
            "token": "chord_et_00000000_00",
            "enroll": "https://enroll.example:8443",
            "control": "https://control.example:8445",
            "root": root,
        });
        let token = JoinToken::from_text(&encoded(&json.to_string())).unwrap();
        assert_eq!(token.root_pem.as_deref(), Some(root.as_str()));
    }

    #[test]
    fn a_cut_short_or_altered_token_is_refused_in_a_sentence() {
        let cut = &EXAMPLE[..EXAMPLE.len() - 9];
        let no_root_text = encoded(
            r#"{"connector":"00000000-0000-4000-8000-00000000000a","name":"web-1","token":"chord_et_0","enroll":"https://e.example","control":"https://c.example","root":"not a certificate"}"#,
        );
        let cases = [
            ("chord_et_3f9a1c07_00", "not a token the Console shows"),
            ("web-1.join", "not a token the Console shows"),
            (cut, "damaged or cut short"),
            ("chord_join_!!!!", "not readable base64"),
            (&encoded("[1, 2]"), "does not say the connector's name"),
            (
                &encoded(r#"{"connector":"nope","name":"web-1"}"#),
                "the connector it names is not one",
            ),
            (
                &encoded(
                    r#"{"connector":"00000000-0000-4000-8000-00000000000a","name":"web-1","token":"x","enroll":"https://e.example","control":"https://c.example"}"#,
                ),
                "one-time token inside it is not one",
            ),
            (
                &encoded(
                    r#"{"connector":"00000000-0000-4000-8000-00000000000a","name":"web-1","token":"chord_et_0","enroll":"http://e.example","control":"https://c.example"}"#,
                ),
                "where enrollment is",
            ),
            (&no_root_text, "the root certificate in it"),
        ];
        for (text, expected) in cases {
            let error = JoinToken::from_text(text).unwrap_err().to_string();
            assert!(error.contains(expected), "{text}: {error}");
        }
    }

    #[test]
    fn a_name_with_spaces_is_a_name_and_a_broken_one_is_not() {
        let named = |name: &str| {
            let json = serde_json::json!({
                "connector": "00000000-0000-4000-8000-00000000000a",
                "name": name,
                "token": "chord_et_0",
                "enroll": "https://enroll.example:8443",
                "control": "https://control.example:8445",
            });
            JoinToken::from_text(&encoded(&json.to_string()))
        };

        assert_eq!(named("Acme Customer").unwrap().name, "Acme Customer");
        for broken in ["", "   ", "two\nlines", &"x".repeat(101)] {
            let error = named(broken).unwrap_err().to_string();
            assert!(
                error.contains("not a connector's name"),
                "{broken:?}: {error}"
            );
        }
    }

    #[test]
    fn an_oversized_token_is_refused_before_decoding() {
        let huge = format!("{PREFIX}{}", "A".repeat(LONGEST + 1));
        let error = JoinToken::from_text(&huge).unwrap_err().to_string();
        assert!(error.contains("longer than any token"), "{error}");
    }

    #[test]
    fn keeping_a_token_writes_the_control_address_and_name() {
        let dir = scratch("keep");
        let token = JoinToken::from_text(EXAMPLE).unwrap();
        token.write_server_root(&dir).unwrap();
        token.keep_beside(&dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(identity_files::NAME)).unwrap(),
            "web-1\n"
        );
        assert_eq!(
            saved_control_url(&dir).unwrap().to_string(),
            "https://control.example:8445"
        );
        assert!(!dir.join(identity_files::SERVER_ROOT).exists());
        assert!(token.server_root_in(&dir).is_none());
    }
}
