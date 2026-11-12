//! A copy of this connector's identity in a Kubernetes secret, for a
//! connector that runs as a pod.
//!
//! A pod's own folder goes with the pod. When the cluster moves the pod to
//! another node, the identity in that folder is gone, and the enrolment token
//! that made it was spent long ago, so the connector could never come back.
//! The secret outlives the pod. So on Kubernetes:
//!
//! ```text
//! start, folder empty    restore the folder from the secret, if it holds one
//! enrolled or renewed    copy the folder into the secret, retrying until it lands
//! deleted in Chord       empty the secret, so a dead identity is not restored
//! ```
//!
//! The folder stays the one place the identity is read from; the secret is
//! only a copy. Nothing else in the connector knows the secret exists.
//!
//! The pod's service account may `get`, `update` and `patch` this one secret
//! by name, and nothing else (the chart's role). It cannot create it, which
//! is why the chart creates it empty. Whether secrets are encrypted at rest
//! is the cluster operator's setting, not Chord's.

use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use chord_common::identity::identity_files;
use chord_common::{Backoff, HttpsUrl};
use hyper::Method;
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::https::{HttpsError, send};
use crate::identity::{IdentityStore, IdentityWriteError};
use crate::tls::TlsTrust;

/// Where Kubernetes puts a pod's service account: its token, the namespace
/// the pod runs in, and the root the cluster's API is signed by.
const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// The cluster's API, by the name every cluster gives it inside a pod.
const API_SERVER: &str = "https://kubernetes.default.svc";

/// A merge patch replaces the keys it names and leaves the rest, so the
/// secret's other fields are never rewritten here.
const MERGE_PATCH: &str = "application/merge-patch+json";

const COPY_RETRY_INITIAL_DELAY: Duration = Duration::from_secs(1);
const COPY_RETRY_MAX_DELAY: Duration = Duration::from_secs(60);

/// The files of an identity, in the secret under the names they have in the
/// folder.
const FILES: [&str; 3] = [
    identity_files::PRIVATE_KEY,
    identity_files::CERTIFICATE,
    identity_files::TRUST_BUNDLE,
];

#[derive(Debug, Error)]
pub enum SecretError {
    #[error("cannot reach the cluster's API: {0}")]
    Unreachable(String),

    #[error("the cluster's API refused: {0}")]
    Refused(#[from] HttpsError),

    #[error("secret {name} cannot be used: {reason}")]
    Unreadable { name: String, reason: String },

    #[error("cannot read the identity to copy: {0}")]
    Folder(String),

    #[error("cannot save the identity the secret holds: {0}")]
    Store(#[from] IdentityWriteError),
}

/// The secret this connector keeps a copy of its identity in, by name, in
/// the namespace its pod runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySecret {
    name: String,
}

impl IdentitySecret {
    /// Accepts a name Kubernetes would: lowercase letters, digits, `-` and
    /// `.`. It becomes part of a request's path, so nothing else is allowed.
    pub fn new(name: &str) -> Result<Self, String> {
        let valid = !name.is_empty()
            && name.len() <= 253
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-.".contains(&byte)
            });
        if valid {
            Ok(Self {
                name: name.to_owned(),
            })
        } else {
            Err(format!(
                "{name:?} is not a name Kubernetes allows for a secret"
            ))
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Fills an empty `store` from the secret. True if the secret held an
    /// identity; false if it is still empty, as before the first enrolment.
    pub async fn restore_into(&self, store: &IdentityStore) -> Result<bool, SecretError> {
        let secret = self.call(Method::GET, None).await?;
        let Some(files) = files_in(&secret).map_err(|reason| self.unreadable(reason))? else {
            return Ok(false);
        };
        store.save(&files.private_key, &files.certificate, &files.trust_bundle)?;
        info!(secret = %self.name, "identity restored from its Kubernetes secret");
        Ok(true)
    }

    /// Copies the identity in `store` into the secret, now and again each
    /// time `changed` says it was renewed, retrying each copy until it lands.
    /// The connector runs on meanwhile: until a copy lands, only a move to
    /// another node would lose anything.
    ///
    /// Never returns while `changed` has a sender; the caller ends it by
    /// aborting its task.
    pub async fn keep_copied(self, store: IdentityStore, mut changed: watch::Receiver<()>) {
        loop {
            self.copy_until_done(&store).await;
            if changed.changed().await.is_err() {
                return;
            }
        }
    }

    /// Empties the secret, for a connector deleted in Chord.
    pub async fn clear(&self) -> Result<(), SecretError> {
        self.call(Method::PATCH, Some(clearing_body())).await?;
        Ok(())
    }

    async fn copy_until_done(&self, store: &IdentityStore) {
        let mut backoff = Backoff::new(COPY_RETRY_INITIAL_DELAY, COPY_RETRY_MAX_DELAY);
        loop {
            match self.copy(store).await {
                Ok(()) => {
                    info!(secret = %self.name, "identity copied to its Kubernetes secret");
                    return;
                }
                Err(error) => {
                    let delay = backoff.next_delay();
                    warn!(
                        %error,
                        secret = %self.name,
                        retry_in_seconds = delay.as_secs(),
                        "could not copy the identity to its Kubernetes secret"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    async fn copy(&self, store: &IdentityStore) -> Result<(), SecretError> {
        let files = IdentityFiles::read(store.dir()).map_err(SecretError::Folder)?;
        self.call(Method::PATCH, Some(patch_body(&files))).await?;
        Ok(())
    }

    /// One request about this secret. The token and namespace are read each
    /// time: the cluster replaces the token while the pod runs.
    async fn call(&self, method: Method, patch: Option<Vec<u8>>) -> Result<Bytes, SecretError> {
        let account = Path::new(SERVICE_ACCOUNT);
        let read = |file: &str| {
            std::fs::read_to_string(account.join(file))
                .map(|text| text.trim().to_owned())
                .map_err(|error| {
                    SecretError::Unreachable(format!(
                        "cannot read {}: {error}; is this a pod with a service account?",
                        account.join(file).display()
                    ))
                })
        };
        let token = read("token")?;
        let namespace = read("namespace")?;
        let endpoint = HttpsUrl::parse(API_SERVER)
            .and_then(|url| url.resolve())
            .map_err(|error| SecretError::Unreachable(error.to_string()))?;
        let request_path = format!("/api/v1/namespaces/{namespace}/secrets/{}", self.name);
        let trust = TlsTrust::CaFile(account.join("ca.crt"));

        Ok(send(
            &endpoint,
            method,
            &request_path,
            patch.map(|body| (body, MERGE_PATCH)),
            Some(&token),
            &trust,
        )
        .await?)
    }

    fn unreadable(&self, reason: String) -> SecretError {
        SecretError::Unreadable {
            name: self.name.clone(),
            reason,
        }
    }
}

/// An identity's three files, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct IdentityFiles {
    private_key: String,
    certificate: String,
    trust_bundle: String,
}

impl IdentityFiles {
    fn read(dir: &Path) -> Result<Self, String> {
        let read = |file: &str| {
            std::fs::read_to_string(dir.join(file))
                .map_err(|error| format!("{}: {error}", dir.join(file).display()))
        };
        Ok(Self {
            private_key: read(identity_files::PRIVATE_KEY)?,
            certificate: read(identity_files::CERTIFICATE)?,
            trust_bundle: read(identity_files::TRUST_BUNDLE)?,
        })
    }

    fn in_order(&self) -> [&str; 3] {
        [&self.private_key, &self.certificate, &self.trust_bundle]
    }
}

/// The patch that puts `files` in the secret. A secret's values are base64.
fn patch_body(files: &IdentityFiles) -> Vec<u8> {
    let data: Map<String, Value> = FILES
        .iter()
        .zip(files.in_order())
        .map(|(name, text)| {
            (
                (*name).to_owned(),
                Value::String(boring::base64::encode_block(text.as_bytes())),
            )
        })
        .collect();
    json!({ "data": data }).to_string().into_bytes()
}

/// The patch that takes the identity out of the secret: a merge patch
/// removes a key given as null.
fn clearing_body() -> Vec<u8> {
    let data: Map<String, Value> = FILES
        .iter()
        .map(|name| ((*name).to_owned(), Value::Null))
        .collect();
    json!({ "data": data }).to_string().into_bytes()
}

/// The identity in a secret as the cluster's API returns it: all three
/// files, or none. Part of one is refused rather than half restored, since
/// a key without its certificate is no identity.
fn files_in(secret: &[u8]) -> Result<Option<IdentityFiles>, String> {
    let secret: Value =
        serde_json::from_slice(secret).map_err(|error| format!("not JSON: {error}"))?;
    let data = secret.get("data").and_then(Value::as_object);
    let mut texts = Vec::with_capacity(FILES.len());
    for name in FILES {
        let Some(value) = data.and_then(|data| data.get(name)) else {
            continue;
        };
        let encoded = value
            .as_str()
            .ok_or_else(|| format!("{name} is not text"))?;
        let bytes = boring::base64::decode_block(encoded)
            .map_err(|error| format!("{name} is not base64: {error}"))?;
        let text = String::from_utf8(bytes).map_err(|_| format!("{name} is not text"))?;
        texts.push(text);
    }
    match <[String; 3]>::try_from(texts) {
        Ok([private_key, certificate, trust_bundle]) => Ok(Some(IdentityFiles {
            private_key,
            certificate,
            trust_bundle,
        })),
        Err(texts) if texts.is_empty() => Ok(None),
        Err(texts) => Err(format!(
            "it holds {} of an identity's {} files; empty it, or add the connector again",
            texts.len(),
            FILES.len()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files() -> IdentityFiles {
        IdentityFiles {
            private_key: "KEY".to_owned(),
            certificate: "CERT".to_owned(),
            trust_bundle: "BUNDLE".to_owned(),
        }
    }

    /// The cluster's answer after a patch: what was patched, under `data`.
    fn as_the_api_returns(patch: &[u8]) -> Vec<u8> {
        let mut secret: Value = serde_json::from_slice(patch).unwrap();
        secret["metadata"] = json!({ "name": "chord-connector-app-1" });
        secret.to_string().into_bytes()
    }

    #[test]
    fn an_identity_patched_in_is_read_back_whole() {
        let patched = patch_body(&files());
        assert_eq!(
            files_in(&as_the_api_returns(&patched)).unwrap(),
            Some(files())
        );
    }

    #[test]
    fn the_patch_carries_each_file_under_its_name_in_base64() {
        let patch: Value = serde_json::from_slice(&patch_body(&files())).unwrap();
        assert_eq!(patch["data"][identity_files::PRIVATE_KEY], "S0VZ");
        assert_eq!(patch["data"][identity_files::CERTIFICATE], "Q0VSVA==");
    }

    #[test]
    fn an_empty_secret_holds_no_identity() {
        assert_eq!(files_in(br#"{"metadata":{"name":"x"}}"#).unwrap(), None);
        assert_eq!(files_in(br#"{"data":{}}"#).unwrap(), None);
    }

    #[test]
    fn a_cleared_secret_holds_no_identity() {
        let cleared: Value = serde_json::from_slice(&clearing_body()).unwrap();
        for name in FILES {
            assert_eq!(cleared["data"][name], Value::Null);
        }
    }

    #[test]
    fn part_of_an_identity_is_refused() {
        let secret = json!({ "data": {
            identity_files::PRIVATE_KEY: "S0VZ",
            identity_files::TRUST_BUNDLE: "QlVORExF",
        }});
        let refused = files_in(secret.to_string().as_bytes()).unwrap_err();
        assert!(refused.contains("2 of"), "{refused}");
    }

    #[test]
    fn only_names_kubernetes_allows_are_accepted() {
        assert!(IdentitySecret::new("chord-connector-app-1-identity").is_ok());
        assert!(IdentitySecret::new("").is_err());
        assert!(IdentitySecret::new("Upper").is_err());
        assert!(IdentitySecret::new("../secrets").is_err());
    }
}
