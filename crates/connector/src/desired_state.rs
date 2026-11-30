//! The configuration this agent runs on, and the rules for replacing it.
//!
//! The control plane sends signed documents; [`ConfigurationKeeper`] decides
//! what each one does. A document takes effect only if every check passes,
//! in this order:
//!
//! ```text
//! verify       signature, signing chain to a trusted root, this connector, a known schema,
//!              and contents an agent can use (all inside DocumentVerifier)
//! generation   older than what is applied: ignored; the same: acknowledged again
//! anchors      a new set of roots must itself trust the document carrying it
//! persist      the signed bytes, then the roots
//! switch       publish the new configuration to everything watching it
//! acknowledge  "applied" — verified, persisted, and now this agent's configuration
//! ```
//!
//! A document that fails a check changes nothing, and the rejection is what
//! the agent acknowledges. Nothing else in the agent reads a document: the
//! node and the renewal task watch the published [`ConnectorConfiguration`].
//!
//! **Trust anchors.** A document can replace the roots this agent trusts
//! configuration from, and that is how a root is rotated without enrolling
//! the fleet again. The new set is accepted only if the document carrying it
//! verifies under the old set *and* the new one. The first is what makes it
//! a trusted instruction; the second guarantees a root both sets share — so
//! trust is always handed across, never replaced outright — and that the
//! document saved as last known good will verify again on the next start.

use chord_common::{ConnectorId, TrustDomain};
use chord_identity::{ConfigurationSignerTrust, SignerRefusal, TrustAnchors};
use chord_proto::generation::{Delivery, classify};
use chord_proto::v1::{AckResult, DesiredStateAck};
use chord_proto::{ConnectorConfiguration, DocumentError, DocumentVerifier, VerifiedDocument};
use thiserror::Error;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::files::WriteError;
use crate::state::StateStore;

/// The configuration in force, as everything outside this module sees it.
/// `None` until a document has been applied — received now, or saved from an
/// earlier run.
pub type ConfigurationWatch = watch::Receiver<Option<ConnectorConfiguration>>;

/// The document in force, as the control plane identifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub generation: u64,
    pub config_hash: [u8; 32],
}

/// Why a document was not applied.
#[derive(Debug, Error)]
enum Refusal {
    #[error(transparent)]
    Document(#[from] DocumentError),

    #[error("its new trust anchors do not trust the document itself: {0}")]
    AnchorsDoNotTrustIt(DocumentError),
}

impl Refusal {
    fn ack_result(&self) -> AckResult {
        match self {
            Self::Document(error) => error.ack_result(),
            Self::AnchorsDoNotTrustIt(_) => AckResult::RejectedInvalid,
        }
    }

    /// Whether the document was refused only because its signing
    /// certificate starts later than this machine's clock says it is now.
    fn is_clock_behind(&self) -> bool {
        matches!(
            self,
            Self::Document(DocumentError::Signer(SignerRefusal::NotYetValid))
        )
    }
}

/// What became of a document from the control plane.
#[derive(Debug)]
pub struct Received {
    /// What to acknowledge. `None` acknowledges nothing: the document was
    /// stale, or it was good but could not be saved, in which case the
    /// control plane sends it again on the next session.
    pub ack: Option<DesiredStateAck>,
    /// The document was refused because this machine's clock is behind, as a
    /// laptop's is for a while after it wakes. The control plane sends a
    /// document once per session, so the session is worth starting again to
    /// be sent it again, once the clock has caught up.
    pub clock_behind: bool,
}

/// What a document that verified means for this agent.
enum Verdict {
    /// Newer than what is applied. `new_verifier` is set when the document
    /// replaces the trust anchors.
    Apply {
        document: VerifiedDocument,
        new_verifier: Option<DocumentVerifier>,
    },
    AlreadyApplied(VerifiedDocument),
    Stale(u64),
}

/// Holds this agent's configuration and applies the documents that replace it.
#[derive(Debug)]
pub struct ConfigurationKeeper {
    connector: ConnectorId,
    trust_domain: TrustDomain,
    /// Verifies against the trust anchors in force.
    verifier: DocumentVerifier,
    applied: Option<Applied>,
    state: StateStore,
    published: watch::Sender<Option<ConnectorConfiguration>>,
}

impl ConfigurationKeeper {
    /// Starts from whatever was saved, verified again.
    ///
    /// The roots in force are the saved ones, or else the trust bundle this
    /// connector was given when it enrolled. A saved document that no longer
    /// verifies under them is ignored with a warning, and the agent waits for
    /// the control plane instead.
    pub fn load(
        state: StateStore,
        connector: ConnectorId,
        trust_domain: TrustDomain,
        enrolled_anchors: TrustAnchors,
    ) -> Self {
        let anchors = state.load_anchors().unwrap_or(enrolled_anchors);
        let (published, _) = watch::channel(None);
        let mut keeper = Self {
            connector,
            verifier: DocumentVerifier::new(ConfigurationSignerTrust::new(
                anchors,
                trust_domain.clone(),
            )),
            trust_domain,
            applied: None,
            state,
            published,
        };
        keeper.restore();
        keeper
    }

    /// Watches the configuration in force.
    pub fn watch(&self) -> ConfigurationWatch {
        self.published.subscribe()
    }

    pub fn applied(&self) -> Option<Applied> {
        self.applied
    }

    /// Acts on a document from the control plane, and says what to
    /// acknowledge.
    pub fn receive(&mut self, signed_bytes: &[u8]) -> Received {
        let verdict = match self.judge(signed_bytes) {
            Ok(verdict) => verdict,
            Err(refusal) => {
                warn!(%refusal, "rejected a configuration document; keeping the current one");
                return Received {
                    ack: Some(DesiredStateAck {
                        // Nothing in a refused document is believed, its
                        // generation included.
                        generation: 0,
                        config_hash: Vec::new(),
                        result: refusal.ack_result().into(),
                        detail: refusal.to_string(),
                    }),
                    clock_behind: refusal.is_clock_behind(),
                };
            }
        };
        let ack = match verdict {
            Verdict::Stale(generation) => {
                debug!(
                    generation,
                    "ignored a configuration older than the one applied"
                );
                None
            }
            Verdict::AlreadyApplied(document) => Some(applied_ack(&document)),
            Verdict::Apply {
                document,
                new_verifier,
            } => {
                if let Err(error) = self.persist(signed_bytes, new_verifier.as_ref()) {
                    error!(%error, generation = document.generation, "cannot save a configuration; not applying it");
                    None
                } else {
                    let ack = applied_ack(&document);
                    self.switch_to(document, new_verifier);
                    Some(ack)
                }
            }
        };
        Received {
            ack,
            clock_behind: false,
        }
    }

    /// Applies the saved document, if it still verifies, without saving it
    /// again.
    fn restore(&mut self) {
        let Some(saved) = self.state.load_document() else {
            info!("no saved configuration; waiting for the control plane");
            return;
        };
        match self.judge(&saved) {
            Ok(Verdict::Apply {
                document,
                new_verifier,
            }) => {
                // Only a run that stopped between saving a document and
                // saving its roots gets here with new roots to save.
                if let Some(verifier) = &new_verifier
                    && let Err(error) = self.state.save_anchors(verifier.trust().anchors())
                {
                    warn!(%error, "cannot save the trust anchors");
                }
                info!(
                    generation = document.generation,
                    "running on the saved configuration until the control plane says otherwise"
                );
                self.switch_to(document, new_verifier);
            }
            Ok(Verdict::AlreadyApplied(_) | Verdict::Stale(_)) => {}
            Err(refusal) => {
                warn!(%refusal, "the saved configuration does not verify; waiting for the control plane");
            }
        }
    }

    fn judge(&mut self, signed_bytes: &[u8]) -> Result<Verdict, Refusal> {
        let document = self.verifier.verify(signed_bytes, self.connector)?;
        let applied = self.applied.map(|applied| applied.generation);
        match classify(applied, document.generation) {
            Delivery::Stale => return Ok(Verdict::Stale(document.generation)),
            Delivery::AlreadyApplied => return Ok(Verdict::AlreadyApplied(document)),
            Delivery::Newer => {}
        }

        let new_anchors = document.configuration.trust_anchors();
        if new_anchors == self.verifier.trust().anchors() {
            return Ok(Verdict::Apply {
                document,
                new_verifier: None,
            });
        }
        let mut new_verifier = DocumentVerifier::new(ConfigurationSignerTrust::new(
            new_anchors.clone(),
            self.trust_domain.clone(),
        ));
        new_verifier
            .verify(signed_bytes, self.connector)
            .map_err(Refusal::AnchorsDoNotTrustIt)?;
        Ok(Verdict::Apply {
            document,
            new_verifier: Some(new_verifier),
        })
    }

    /// Saves the document, then its roots. In that order, a run that stops
    /// between the two restarts with a document that verifies under the old
    /// roots — it did when it arrived — and saves the new ones then.
    fn persist(
        &self,
        signed_bytes: &[u8],
        new_verifier: Option<&DocumentVerifier>,
    ) -> Result<(), WriteError> {
        self.state.save_document(signed_bytes)?;
        if let Some(verifier) = new_verifier {
            self.state.save_anchors(verifier.trust().anchors())?;
        }
        Ok(())
    }

    fn switch_to(&mut self, document: VerifiedDocument, new_verifier: Option<DocumentVerifier>) {
        if let Some(verifier) = new_verifier {
            info!("trust anchors replaced by the configuration");
            self.verifier = verifier;
        }
        self.applied = Some(Applied {
            generation: document.generation,
            config_hash: document.config_hash,
        });
        info!(
            generation = document.generation,
            relays = ?document.configuration.relays().iter().map(ToString::to_string).collect::<Vec<_>>(),
            network = %document.configuration.overlay_network(),
            address = %document.configuration.overlay_address(),
            "configuration applied"
        );
        self.published.send_replace(Some(document.configuration));
    }
}

fn applied_ack(document: &VerifiedDocument) -> DesiredStateAck {
    DesiredStateAck {
        generation: document.generation,
        config_hash: document.config_hash.to_vec(),
        result: AckResult::Applied.into(),
        detail: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use chord_ca::{DevPki, DevPkiOptions, pki_files};
    use chord_common::{ConnectorPolicy, HttpsUrl, OverlayAddress, OverlayNetwork};
    use chord_identity::ConfigurationSigningAuthority;
    use chord_proto::{DocumentSigner, RenewalOverrides};

    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chord-desired-{}-{name}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// A PKI that can sign configuration, and the roots it is trusted by.
    struct Signing {
        signer: DocumentSigner,
        anchors: TrustAnchors,
    }

    fn new_signing() -> Signing {
        let pki = DevPki::create(
            &scratch("pki"),
            &DevPkiOptions {
                trust_domain: development(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let certificate = ConfigurationSigningAuthority::load(pki.dir(), development())
            .unwrap()
            .issue(Duration::from_secs(60 * 60))
            .unwrap();
        Signing {
            signer: DocumentSigner::new(&certificate).unwrap(),
            anchors: TrustAnchors::from_pem(
                &std::fs::read(pki.path(pki_files::ROOT_CERT)).unwrap(),
            )
            .unwrap(),
        }
    }

    fn configuration(relay: &str, anchors: &TrustAnchors) -> ConnectorConfiguration {
        ConnectorConfiguration::new(
            vec![HttpsUrl::parse(relay).unwrap()],
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap(),
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2)),
            ConnectorPolicy::none(),
            anchors.clone(),
            RenewalOverrides::none(),
            Vec::new(),
        )
        .unwrap()
    }

    fn document(signing: &Signing, generation: u64, relay: &str) -> Vec<u8> {
        signing
            .signer
            .sign(
                &configuration(relay, &signing.anchors),
                ConnectorId::parse(A).unwrap(),
                generation,
            )
            .unwrap()
            .bytes
    }

    fn keeper(state: &StateStore, anchors: &TrustAnchors) -> ConfigurationKeeper {
        ConfigurationKeeper::load(
            state.clone(),
            ConnectorId::parse(A).unwrap(),
            development(),
            anchors.clone(),
        )
    }

    fn result(ack: &DesiredStateAck) -> AckResult {
        AckResult::try_from(ack.result).unwrap()
    }

    fn relays_in_force(keeper: &ConfigurationKeeper) -> Option<Vec<String>> {
        keeper.watch().borrow().as_ref().map(|configuration| {
            configuration
                .relays()
                .iter()
                .map(ToString::to_string)
                .collect()
        })
    }

    #[test]
    fn a_newer_document_is_applied_published_and_acknowledged() {
        let signing = new_signing();
        let mut keeper = keeper(
            &StateStore::beside_identity(&scratch("apply")),
            &signing.anchors,
        );
        assert_eq!(relays_in_force(&keeper), None);

        let ack = keeper
            .receive(&document(&signing, 2, "https://relay-1:4433"))
            .ack
            .unwrap();
        assert_eq!(result(&ack), AckResult::Applied);
        assert_eq!(ack.generation, 2);
        assert_eq!(
            relays_in_force(&keeper),
            Some(vec!["https://relay-1:4433".to_owned()])
        );
    }

    #[test]
    fn generations_only_move_forwards() {
        let signing = new_signing();
        let mut keeper = keeper(
            &StateStore::beside_identity(&scratch("generations")),
            &signing.anchors,
        );
        keeper.receive(&document(&signing, 3, "https://relay-1:4433"));

        let again = keeper
            .receive(&document(&signing, 3, "https://relay-1:4433"))
            .ack
            .unwrap();
        assert_eq!(
            result(&again),
            AckResult::Applied,
            "the same generation is acknowledged again"
        );

        assert!(
            keeper
                .receive(&document(&signing, 2, "https://relay-2:4433"))
                .ack
                .is_none(),
            "an older generation is ignored"
        );
        assert_eq!(
            relays_in_force(&keeper),
            Some(vec!["https://relay-1:4433".to_owned()])
        );
    }

    #[test]
    fn a_rejected_document_changes_nothing() {
        let signing = new_signing();
        let mut keeper = keeper(
            &StateStore::beside_identity(&scratch("rejected")),
            &signing.anchors,
        );
        keeper.receive(&document(&signing, 2, "https://relay-1:4433"));

        let for_b = signing
            .signer
            .sign(
                &configuration("https://relay-2:4433", &signing.anchors),
                ConnectorId::parse(B).unwrap(),
                3,
            )
            .unwrap();
        let ack = keeper.receive(&for_b.bytes).ack.unwrap();
        assert_eq!(result(&ack), AckResult::RejectedTarget);

        let stranger = new_signing();
        let ack = keeper
            .receive(&document(&stranger, 4, "https://relay-2:4433"))
            .ack
            .unwrap();
        assert_eq!(result(&ack), AckResult::RejectedSignature);

        assert_eq!(keeper.applied().map(|applied| applied.generation), Some(2));
        assert_eq!(
            relays_in_force(&keeper),
            Some(vec!["https://relay-1:4433".to_owned()])
        );
    }

    #[test]
    fn the_saved_configuration_is_back_after_a_restart() {
        let signing = new_signing();
        let state = StateStore::beside_identity(&scratch("restart"));
        keeper(&state, &signing.anchors).receive(&document(&signing, 5, "https://relay-1:4433"));

        let restarted = keeper(&state, &signing.anchors);
        assert_eq!(
            restarted.applied().map(|applied| applied.generation),
            Some(5)
        );
        assert_eq!(
            relays_in_force(&restarted),
            Some(vec!["https://relay-1:4433".to_owned()])
        );
    }

    /// Root on the machine can edit the saved file. The agent verifies it
    /// again on load, so an edit leaves it with no configuration rather than
    /// a forged one.
    #[test]
    fn a_tampered_saved_configuration_is_ignored() {
        let signing = new_signing();
        let state = StateStore::beside_identity(&scratch("tampered"));
        let mut saved = document(&signing, 5, "https://relay-1:4433");
        keeper(&state, &signing.anchors).receive(&saved);

        let position = saved
            .windows(b"relay-1".len())
            .position(|window| window == b"relay-1")
            .unwrap();
        saved[position + b"relay-".len()] = b'9';
        state.save_document(&saved).unwrap();

        let restarted = keeper(&state, &signing.anchors);
        assert_eq!(restarted.applied(), None);
        assert_eq!(relays_in_force(&restarted), None);
    }

    /// Rotating to a new root: a document signed under the old root hands
    /// over a set holding both, and from then on documents signed under the
    /// new root are trusted too — across a restart.
    #[test]
    fn new_trust_anchors_are_accepted_from_a_document_they_also_trust() {
        let old = new_signing();
        let new = new_signing();
        let both = TrustAnchors::from_der([old.anchors.der(), new.anchors.der()].concat()).unwrap();
        let state = StateStore::beside_identity(&scratch("rotation"));
        let mut keeper = keeper(&state, &old.anchors);

        let handover = old
            .signer
            .sign(
                &configuration("https://relay-1:4433", &both),
                ConnectorId::parse(A).unwrap(),
                2,
            )
            .unwrap();
        assert_eq!(
            result(&keeper.receive(&handover.bytes).ack.unwrap()),
            AckResult::Applied
        );

        let mut restarted = super::ConfigurationKeeper::load(
            state,
            ConnectorId::parse(A).unwrap(),
            development(),
            old.anchors.clone(),
        );
        let from_new_root = new
            .signer
            .sign(
                &configuration("https://relay-2:4433", &both),
                ConnectorId::parse(A).unwrap(),
                3,
            )
            .unwrap();
        assert_eq!(
            result(&restarted.receive(&from_new_root.bytes).ack.unwrap()),
            AckResult::Applied
        );
    }

    /// A set that drops the root the document was signed under would leave
    /// the saved document unverifiable on the next start, and hands trust
    /// over to roots nothing has vouched for. Refused.
    #[test]
    fn new_trust_anchors_that_do_not_trust_their_document_are_refused() {
        let old = new_signing();
        let new = new_signing();
        let mut keeper = keeper(
            &StateStore::beside_identity(&scratch("replaced")),
            &old.anchors,
        );

        let replacement = old
            .signer
            .sign(
                &configuration("https://relay-1:4433", &new.anchors),
                ConnectorId::parse(A).unwrap(),
                2,
            )
            .unwrap();
        let ack = keeper.receive(&replacement.bytes).ack.unwrap();
        assert_eq!(result(&ack), AckResult::RejectedInvalid);
        assert_eq!(keeper.applied(), None);
    }
}
