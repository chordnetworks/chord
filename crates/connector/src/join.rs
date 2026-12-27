//! The one file `chord server add` hands over and `chord connector join`
//! reads: everything a connector needs to join, when Chord is hosted by
//! whoever runs it and there is no control plane to enroll with.
//!
//! It is plain text, so it can be pasted into a terminal where copying a
//! file is awkward. Its first line names it and the connector it is for;
//! a comment line says it holds a private key; then come five blocks, in
//! this order, each in the familiar `-----BEGIN …-----` form:
//!
//! ```text
//! chord-join 1 web-1
//! # web-1's private key is in this file. Delete it once web-1 has joined.
//! -----BEGIN PRIVATE KEY-----                 the connector's key
//! -----BEGIN CERTIFICATE-----                 the connector's certificate
//! -----BEGIN CERTIFICATE-----                 the connector CA's
//! -----BEGIN CERTIFICATE-----                 the root
//! -----BEGIN CHORD SIGNED PERMISSIONS-----    the signed file, in base64
//! ```
//!
//! Both ends use this module, so what `add` writes and what `join` reads
//! cannot drift apart. `join` checks the whole file before writing anything,
//! and writes into the identity directory in the layout `run` already reads,
//! so a joined connector is started exactly as an enrolled one is.

use std::fmt::Write as _;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use boring::pkey::PKey;
use boring::stack::Stack;
use boring::x509::store::X509StoreBuilder;
use boring::x509::{X509, X509StoreContext};
use chord_common::ConnectorId;
use chord_common::identity::identity_files;
use chord_identity::expiry::of_certificate_pem;
use chord_identity::verification::identity_in_own_certificate;
use thiserror::Error;

use crate::files::{Secrecy, WriteError, create_private_dir, write_atomically};
use crate::identity::IdentityStore;

/// What the first line starts with. The number is the format's: a later one
/// is refused by name, never misread.
const FIRST_LINE: &str = "chord-join 1";

const PRIVATE_KEY: &str = "PRIVATE KEY";
const CERTIFICATE: &str = "CERTIFICATE";
const SIGNED_PERMISSIONS: &str = "CHORD SIGNED PERMISSIONS";

/// The five blocks, in the order they appear, and what each is called when
/// one is missing or damaged.
const BLOCKS: [(&str, &str); 5] = [
    (PRIVATE_KEY, "the private key"),
    (CERTIFICATE, "the connector's certificate"),
    (CERTIFICATE, "the connector CA's certificate"),
    (CERTIFICATE, "the root certificate"),
    (SIGNED_PERMISSIONS, "the signed file"),
];

/// Columns of base64 per line, as every PEM writer wraps them.
const BASE64_COLUMNS: usize = 64;

/// Why a file could not be joined from.
#[derive(Debug, Error)]
pub enum JoinError {
    #[error(
        "this is not a file `chord server add` wrote: its first line should start `{FIRST_LINE}`"
    )]
    NotAJoinFile,

    #[error("the file is damaged: {0}")]
    Damaged(String),

    #[error("the file cannot be trusted: {0}")]
    Untrusted(String),

    #[error("this machine has already joined as {name}, so nothing was changed")]
    AlreadyJoined { name: String },

    #[error("the file holds an older certificate than this machine has, so nothing was changed")]
    Older,

    #[error(transparent)]
    Write(#[from] WriteError),
}

/// Everything one connector needs to join, as the file carries it.
pub struct Joining {
    /// The connector's name, as `chord server add` gave it.
    pub name: String,
    pub private_key_pem: String,
    /// The connector's certificate, followed by the connector CA's, as
    /// `connector.crt` holds them.
    pub certificate_pem: String,
    /// The root, as `trust-bundle.pem` holds it.
    pub trust_bundle_pem: String,
    /// The signed file, as `chord ca sign` wrote it.
    pub signed: Vec<u8>,
}

impl std::fmt::Debug for Joining {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The private key never appears in a log line.
        f.debug_struct("Joining")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Joining {
    /// Whether `name` can be carried: up to 63 letters, digits, `-`, `_` or
    /// `.`, not starting with a dot. It becomes the file's name and is
    /// printed and written on the joining machine, so nothing else is safe.
    pub fn can_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 63
            && !name.starts_with('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    }

    /// The file's text.
    pub fn to_text(&self) -> String {
        let name = &self.name;
        let mut text = format!(
            "{FIRST_LINE} {name}\n# {name}'s private key is in this file. Delete it once {name} has joined.\n"
        );
        for pem in [
            &self.private_key_pem,
            &self.certificate_pem,
            &self.trust_bundle_pem,
        ] {
            text.push_str(pem.trim_end());
            text.push('\n');
        }
        let _ = writeln!(text, "-----BEGIN {SIGNED_PERMISSIONS}-----");
        let encoded = boring::base64::encode_block(&self.signed);
        for line in encoded.as_bytes().chunks(BASE64_COLUMNS) {
            text.push_str(&String::from_utf8_lossy(line));
            text.push('\n');
        }
        let _ = writeln!(text, "-----END {SIGNED_PERMISSIONS}-----");
        text
    }

    /// Reads a file's text, refusing anything but the five blocks in order.
    /// Lines that are blank, or start with `#`, are passed over, so a file
    /// pasted with a stray empty line still reads.
    pub fn from_text(text: &str) -> Result<Self, JoinError> {
        let mut lines = text.lines().map(str::trim_end);
        let name = lines
            .next()
            .and_then(|line| line.strip_prefix(FIRST_LINE))
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(JoinError::NotAJoinFile)?;
        if !Joining::can_name(name) {
            return Err(JoinError::Damaged(format!(
                "its first line names {name:?}, which is not a connector's name"
            )));
        }

        let blocks = blocks_in(lines)?;
        if let Some((_, missing)) = BLOCKS.get(blocks.len()) {
            return Err(JoinError::Damaged(format!(
                "it has {} of its {} blocks: {missing} is missing",
                blocks.len(),
                BLOCKS.len()
            )));
        }
        if blocks.len() > BLOCKS.len() {
            return Err(JoinError::Damaged(format!(
                "it has more than its {} blocks",
                BLOCKS.len()
            )));
        }
        for (block, (label, what)) in blocks.iter().zip(BLOCKS) {
            if block.label != label {
                return Err(JoinError::Damaged(format!(
                    "{what} should be a {label} block, not {}",
                    block.label
                )));
            }
        }
        let mut decoded = Vec::with_capacity(blocks.len());
        for (block, (_, what)) in blocks.iter().zip(BLOCKS) {
            let bytes = boring::base64::decode_block(&block.base64)
                .map_err(|_| JoinError::Damaged(format!("{what} is not readable base64")))?;
            decoded.push(bytes);
        }

        Ok(Self {
            name: name.to_owned(),
            private_key_pem: blocks[0].pem(),
            certificate_pem: format!("{}{}", blocks[1].pem(), blocks[2].pem()),
            trust_bundle_pem: blocks[3].pem(),
            signed: decoded.swap_remove(4),
        })
    }

    /// Checks that the identity in the file is whole and one its own root
    /// issued: the key is the certificate's, and the certificate chains
    /// through the connector CA to the root. Returns the connector it names.
    ///
    /// The root is the file's own, so this proves the file is not damaged or
    /// pieced together, not who wrote it: whoever holds the file can join as
    /// the connector it names, which is why it is to be deleted once used.
    pub fn check(&self) -> Result<ConnectorId, JoinError> {
        let untrusted = |what: &str| {
            let what = what.to_owned();
            move |error: boring::error::ErrorStack| {
                JoinError::Untrusted(format!("{what} cannot be read: {error}"))
            }
        };
        let key = PKey::private_key_from_pem(self.private_key_pem.as_bytes())
            .map_err(untrusted("the private key"))?;
        let chain = X509::stack_from_pem(self.certificate_pem.as_bytes())
            .map_err(untrusted("the connector's certificate"))?;
        let [certificate, connector_ca] = chain.as_slice() else {
            return Err(JoinError::Untrusted(
                "the connector's certificate should be followed by its CA's, and only that"
                    .to_owned(),
            ));
        };
        let root = X509::from_pem(self.trust_bundle_pem.as_bytes())
            .map_err(untrusted("the root certificate"))?;

        let public_key = certificate
            .public_key()
            .map_err(untrusted("the connector's certificate"))?;
        if !public_key.public_eq(&key) {
            return Err(JoinError::Untrusted(
                "the private key is not the one the connector's certificate was issued for"
                    .to_owned(),
            ));
        }
        if let Some(reason) =
            chain_failure(certificate, connector_ca, root).map_err(untrusted("the certificates"))?
        {
            return Err(JoinError::Untrusted(format!(
                "the connector's certificate does not chain to the root in the file: {reason}"
            )));
        }

        let (_, connector) = identity_in_own_certificate(self.certificate_pem.as_bytes())
            .map_err(JoinError::Untrusted)?;
        Ok(connector)
    }

    /// Checks the file, then writes the connector's identity and the signed
    /// file into `identity_dir`. A directory that already holds this connector
    /// has both replaced, and keeps its name and its mode. One that holds
    /// another connector, or this one's certificate with at least as long
    /// left, is refused, with nothing changed.
    ///
    /// The certificate is written last, by [`IdentityStore::save`], so a
    /// first join that is interrupted leaves a directory that does not count
    /// as joined. A replacement that is interrupted may leave the new key
    /// beside the old certificate. Joining again with the same file completes
    /// either.
    pub fn write_into(&self, identity_dir: &Path) -> Result<ConnectorId, JoinError> {
        let store = IdentityStore::new(identity_dir);
        let connector = self.check()?;
        let replacing = store.is_enrolled();
        if replacing {
            self.check_replaces(&store, connector)?;
        }

        create_private_dir(identity_dir)?;
        write_atomically(
            &identity_dir.join(identity_files::SIGNED_PERMISSIONS),
            &self.signed,
            Secrecy::Public,
        )?;
        if !replacing {
            write_atomically(
                &identity_dir.join(identity_files::NAME),
                format!("{}\n", self.name).as_bytes(),
                Secrecy::Public,
            )?;
        }
        store.save(
            &self.private_key_pem,
            &self.certificate_pem,
            &self.trust_bundle_pem,
        )?;
        Ok(connector)
    }

    /// Checks that the file may replace what `store` holds: it is for the
    /// same connector, and its certificate ends later. An old file joined
    /// from again would put back an old certificate, and an old signed file
    /// that `run` then refuses to start from.
    fn check_replaces(
        &self,
        store: &IdentityStore,
        connector: ConnectorId,
    ) -> Result<(), JoinError> {
        // A certificate that cannot be read names no connector, so it is
        // never taken for this one.
        let held = match store.certificate() {
            Ok(held) if held.connector == connector => held,
            _ => {
                return Err(JoinError::AlreadyJoined {
                    name: joined_name(store),
                });
            }
        };
        let held_until =
            UNIX_EPOCH + Duration::from_secs(u64::try_from(held.expires_unix_seconds).unwrap_or(0));
        let offered = of_certificate_pem(self.certificate_pem.as_bytes())
            .map_err(|error| JoinError::Untrusted(error.to_string()))?;
        if offered.at <= held_until {
            return Err(JoinError::Older);
        }
        Ok(())
    }
}

/// One `-----BEGIN …-----` block: its label and its base64, with the line
/// breaks taken out.
struct Block {
    label: String,
    base64: String,
}

impl Block {
    /// The block again as PEM, wrapped as it was written.
    fn pem(&self) -> String {
        let mut pem = format!("-----BEGIN {}-----\n", self.label);
        for line in self.base64.as_bytes().chunks(BASE64_COLUMNS) {
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        let _ = writeln!(pem, "-----END {}-----", self.label);
        pem
    }
}

/// The blocks in what follows the first line, refusing any other text.
fn blocks_in<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Vec<Block>, JoinError> {
    let mut blocks = Vec::new();
    let mut open: Option<Block> = None;
    for line in lines {
        match open.as_mut() {
            None => {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let label = line
                    .strip_prefix("-----BEGIN ")
                    .and_then(|rest| rest.strip_suffix("-----"))
                    .ok_or_else(|| {
                        JoinError::Damaged(format!("{:?} is outside any block", shortened(line)))
                    })?;
                open = Some(Block {
                    label: label.to_owned(),
                    base64: String::new(),
                });
            }
            Some(block) => {
                if let Some(label) = line
                    .strip_prefix("-----END ")
                    .and_then(|rest| rest.strip_suffix("-----"))
                {
                    if label != block.label {
                        return Err(JoinError::Damaged(format!(
                            "a {} block ends as {label}",
                            block.label
                        )));
                    }
                    blocks.extend(open.take());
                } else {
                    block.base64.push_str(line.trim());
                }
            }
        }
    }
    match open {
        Some(block) => Err(JoinError::Damaged(format!(
            "the {} block has no end: the file may have been cut short",
            block.label
        ))),
        None => Ok(blocks),
    }
}

/// Why `certificate` does not verify against `root` through `connector_ca`,
/// or `None` if it does. The time is checked too, so an expired identity is
/// refused here rather than by the relay later.
fn chain_failure(
    certificate: &X509,
    connector_ca: &X509,
    root: X509,
) -> Result<Option<String>, boring::error::ErrorStack> {
    let mut trusted = X509StoreBuilder::new()?;
    trusted.add_cert(root)?;
    let trusted = trusted.build();
    let mut intermediates = Stack::new()?;
    intermediates.push(connector_ca.clone())?;
    X509StoreContext::new()?.init(&trusted, certificate, &intermediates, |context| {
        if context.verify_cert()? {
            return Ok(None);
        }
        Ok(Some(match context.verify_result() {
            Err(error) => error.to_string(),
            Ok(()) => "it does not verify".to_owned(),
        }))
    })
}

/// The name a joined connector was given, or its identifier when it joined
/// some other way and so has no name here.
pub(crate) fn joined_name(store: &IdentityStore) -> String {
    let named = std::fs::read_to_string(store.dir().join(identity_files::NAME))
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| Joining::can_name(name));
    match (named, store.certificate()) {
        (Some(name), _) => name,
        (None, Ok(certificate)) => format!("connector {}", certificate.connector),
        (None, Err(_)) => "another connector".to_owned(),
    }
}

/// The start of a line, for an error that quotes it.
fn shortened(line: &str) -> String {
    line.chars().take(40).collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use chord_ca::{DevPki, DevPkiOptions};
    use chord_common::TrustDomain;

    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";
    const AN_HOUR: Duration = Duration::from_secs(60 * 60);

    fn scratch(name: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chord-join-{}-{name}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn pki(name: &str) -> DevPki {
        DevPki::create(
            &scratch(&format!("{name}-pki")),
            &DevPkiOptions {
                trust_domain: TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap()
    }

    fn joining(pki: &DevPki, name: &str) -> Joining {
        joining_as(pki, name, A, AN_HOUR)
    }

    fn joining_as(pki: &DevPki, name: &str, connector: &str, lifetime: Duration) -> Joining {
        let identity = pki
            .identity_lasting(ConnectorId::parse(connector).unwrap(), lifetime)
            .unwrap();
        Joining {
            name: name.to_owned(),
            private_key_pem: identity.private_key_pem,
            certificate_pem: identity.certificate_pem,
            trust_bundle_pem: identity.trust_bundle_pem,
            // Any bytes: `join` carries the signed file, and `run` verifies it.
            signed: (0..=255).collect(),
        }
    }

    #[test]
    fn a_file_reads_back_as_written() {
        let written = joining(&pki("round-trip"), "web-1");
        let text = written.to_text();
        assert!(text.starts_with("chord-join 1 web-1\n# web-1's private key"));

        let read = Joining::from_text(&text).unwrap();
        assert_eq!(read.name, "web-1");
        assert_eq!(read.private_key_pem, written.private_key_pem);
        assert_eq!(read.certificate_pem, written.certificate_pem);
        assert_eq!(read.trust_bundle_pem, written.trust_bundle_pem);
        assert_eq!(read.signed, written.signed);
        assert_eq!(read.check().unwrap(), ConnectorId::parse(A).unwrap());

        let pasted = text
            .replace('\n', "\r\n")
            .replace("-----\r\n", "-----\r\n\r\n");
        assert_eq!(Joining::from_text(&pasted).unwrap().signed, written.signed);
        assert!(!format!("{read:?}").contains("PRIVATE KEY"));
    }

    #[test]
    fn another_first_line_is_refused() {
        let text = joining(&pki("first-line"), "web-1").to_text();
        for other in [
            text.replacen("chord-join 1", "chord-join 2", 1),
            text.replacen("chord-join 1 web-1", "chord-join 1 web 1", 1),
            "-----BEGIN PRIVATE KEY-----\n".to_owned(),
            String::new(),
        ] {
            assert!(Joining::from_text(&other).is_err(), "{other:.40}");
        }
        assert!(matches!(
            Joining::from_text("hello"),
            Err(JoinError::NotAJoinFile)
        ));
    }

    #[test]
    fn a_damaged_block_is_named() {
        let text = joining(&pki("damaged"), "web-1").to_text();

        let cut_short = &text[..text.len() / 2];
        let error = Joining::from_text(cut_short).unwrap_err().to_string();
        assert!(
            error.contains("cut short") || error.contains("blocks"),
            "{error}"
        );

        let without_the_signed_file = text
            .split("-----BEGIN CHORD SIGNED PERMISSIONS-----")
            .next()
            .unwrap()
            .to_owned();
        let error = Joining::from_text(&without_the_signed_file)
            .unwrap_err()
            .to_string();
        assert!(error.contains("the signed file"), "{error}");

        let garbled = text.replacen(
            "-----BEGIN CHORD SIGNED PERMISSIONS-----\n",
            "-----BEGIN CHORD SIGNED PERMISSIONS-----\n!!!!",
            1,
        );
        let error = Joining::from_text(&garbled).unwrap_err().to_string();
        assert!(error.contains("the signed file is not readable"), "{error}");
    }

    #[test]
    fn a_key_from_another_identity_is_refused() {
        let pki = pki("other-key");
        let mut mixed = joining(&pki, "web-1");
        mixed.private_key_pem = joining(&pki, "web-1").private_key_pem;
        let error = mixed.check().unwrap_err().to_string();
        assert!(error.contains("private key is not the one"), "{error}");
    }

    #[test]
    fn an_identity_from_another_root_is_refused() {
        let mut mixed = joining(&pki("one-root"), "web-1");
        mixed.trust_bundle_pem = joining(&pki("another-root"), "web-1").trust_bundle_pem;
        let error = mixed.check().unwrap_err().to_string();
        assert!(error.contains("does not chain to the root"), "{error}");
    }

    #[test]
    fn joining_writes_the_identity_and_the_signed_file() {
        let joining = joining(&pki("writes"), "web-1");
        let dir = scratch("writes-identity");
        let connector = joining.write_into(&dir).unwrap();
        assert_eq!(connector, ConnectorId::parse(A).unwrap());

        let store = IdentityStore::new(&dir);
        assert!(store.is_enrolled());
        assert_eq!(store.certificate().unwrap().connector, connector);
        assert_eq!(
            std::fs::read(dir.join(identity_files::SIGNED_PERMISSIONS)).unwrap(),
            joining.signed
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(identity_files::NAME)).unwrap(),
            "web-1\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(identity_files::PRIVATE_KEY))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "the key is readable by root only");
        }
        assert!(crate::status::describe(&dir).is_ok());
    }

    #[test]
    fn joining_twice_is_refused_and_changes_nothing() {
        let pki = pki("twice");
        let dir = scratch("twice-identity");
        joining(&pki, "web-1").write_into(&dir).unwrap();
        let before = files_in(&dir);

        for again in [
            joining_as(&pki, "db-1", B, AN_HOUR),
            joining_as(&pki, "web-1", B, AN_HOUR),
        ] {
            let error = again.write_into(&dir).unwrap_err().to_string();
            assert_eq!(
                error,
                "this machine has already joined as web-1, so nothing was changed"
            );
        }
        assert_eq!(files_in(&dir), before);
    }

    #[test]
    fn joining_again_as_the_same_connector_replaces_the_certificate() {
        let pki = pki("replaces");
        let dir = scratch("replaces-identity");
        joining(&pki, "web-1").write_into(&dir).unwrap();
        let mode = dir.join(identity_files::MODE);
        std::fs::write(&mode, "proxy\n").unwrap();
        let before = files_in(&dir);

        let mut renewed = joining_as(&pki, "web-one", A, 2 * AN_HOUR);
        renewed.signed = b"signed again".to_vec();
        let connector = renewed.write_into(&dir).unwrap();

        assert_eq!(connector, ConnectorId::parse(A).unwrap());
        let read = |file: &str| std::fs::read(dir.join(file)).unwrap();
        assert_eq!(
            read(identity_files::PRIVATE_KEY),
            renewed.private_key_pem.as_bytes()
        );
        assert_eq!(
            read(identity_files::CERTIFICATE),
            renewed.certificate_pem.as_bytes()
        );
        assert_eq!(read(identity_files::SIGNED_PERMISSIONS), renewed.signed);
        assert_eq!(read(identity_files::NAME), b"web-1\n");
        assert_eq!(std::fs::read(&mode).unwrap(), b"proxy\n");
        assert_eq!(files_in(&dir).len(), before.len(), "no file came or went");
    }

    #[test]
    fn a_replacement_ending_no_later_is_refused_and_changes_nothing() {
        let pki = pki("older");
        let dir = scratch("older-identity");
        let first = joining(&pki, "web-1");
        first.write_into(&dir).unwrap();
        joining_as(&pki, "web-1", A, 2 * AN_HOUR)
            .write_into(&dir)
            .unwrap();
        let current = files_in(&dir);

        let same_end = Joining {
            signed: b"signed again".to_vec(),
            ..Joining::from_text(&joined_file(&dir, "web-1")).unwrap()
        };
        for again in [first, same_end] {
            assert_eq!(
                again.write_into(&dir).unwrap_err().to_string(),
                "the file holds an older certificate than this machine has, so nothing was changed"
            );
        }
        assert_eq!(files_in(&dir), current);
    }

    /// The file `dir` would have been joined from.
    fn joined_file(dir: &Path, name: &str) -> String {
        let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap();
        Joining {
            name: name.to_owned(),
            private_key_pem: read(identity_files::PRIVATE_KEY),
            certificate_pem: read(identity_files::CERTIFICATE),
            trust_bundle_pem: read(identity_files::TRUST_BUNDLE),
            signed: std::fs::read(dir.join(identity_files::SIGNED_PERMISSIONS)).unwrap(),
        }
        .to_text()
    }

    #[test]
    fn a_damaged_replacement_changes_nothing() {
        let pki = pki("damaged-replacement");
        let dir = scratch("damaged-replacement-identity");
        joining(&pki, "web-1").write_into(&dir).unwrap();
        let before = files_in(&dir);

        let mut mixed = joining(&pki, "web-1");
        mixed.private_key_pem = joining(&pki, "web-1").private_key_pem;
        assert!(matches!(
            mixed.write_into(&dir),
            Err(JoinError::Untrusted(_))
        ));
        assert_eq!(files_in(&dir), before);
    }

    fn files_in(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file())
            .map(|path| {
                let contents = std::fs::read(&path).unwrap();
                (path.display().to_string(), contents)
            })
            .collect();
        files.sort();
        files
    }
}
