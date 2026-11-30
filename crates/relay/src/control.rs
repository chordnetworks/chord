//! The relay's control session: how it hears about the connectors it serves,
//! and says what it did with each.
//!
//! One long-lived session to the control gateway, kept open for as long as
//! the relay runs, as an agent keeps its own:
//!
//! ```text
//! dial --control-url        presenting the relay's certificate, which names the relay
//! hello  ─►                 the generation of each document held: none after a restart
//!        ◄─  document       verified with the agent's own code, then held
//! ack    ─►                 what was done with it
//!        ◄─  withdrawal     forgotten
//!        ◄─  synced         everything owed has been sent
//! heartbeat ─►              on a timer; liveness only
//! reached   ─►              every minute: what connectors reached in customers' networks
//! ```
//!
//! When the session ends it is dialled again after a backoff with random
//! jitter. The data path never waits on this: what is held stays held while
//! the control plane is away.

use std::sync::Arc;
use std::time::Duration;

use chord_common::{Backoff, ConnectorId, HttpsUrl, TrustDomain};
use chord_identity::client::ClientTls;
use chord_identity::{ConfigurationSignerTrust, TrustAnchors};
use chord_proto::DocumentVerifier;
use chord_proto::generation::{Delivery, classify};
use chord_proto::session::{RelayControlSession, ToRelay};
use chord_proto::transport::{DialError, dial, jittered};
use chord_proto::v1::{
    AckResult, ConnectorAck, ConnectorDocument, ConnectorWithdrawn, HeldDocument as HeldOnWire,
    Reached, RelayHello, WithdrawalReason,
};
use chord_proto::version;
use thiserror::Error;
use tokio::time::Instant;
use tonic::Status;
use tracing::{debug, info, warn};

use crate::documents::HeldDocuments;
use crate::reached::ReachedLedger;

/// This relay's version, as the control plane records it.
const RELAY_VERSION: &str = env!("CARGO_PKG_VERSION");

/// As for agents: a dead session is noticed within a minute or so, at no
/// cost to the gateway.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// The log shows what was reached within a minute of it happening.
const REACHED_INTERVAL: Duration = Duration::from_secs(60);

const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

/// Where the control gateway is, how to authenticate to it, and what its
/// documents must be signed under.
#[derive(Debug, Clone)]
pub struct ControlSettings {
    pub url: HttpsUrl,
    /// The relay's own certificate, and the root the gateway's must chain to.
    pub tls: ClientTls,
    /// The roots every document's signer must chain to.
    pub anchors: TrustAnchors,
    pub trust_domain: TrustDomain,
}

/// Why one session ended.
#[derive(Debug, Error)]
enum SessionEnd {
    #[error(transparent)]
    Dial(#[from] DialError),

    #[error("the gateway ended the session: {0}")]
    Ended(Status),

    #[error("the gateway closed the session")]
    Closed,
}

/// Keeps a control session open for as long as the relay runs.
pub async fn keep_control_session(
    settings: ControlSettings,
    documents: Arc<HeldDocuments>,
    reached: Arc<ReachedLedger>,
) {
    let mut verifier = DocumentVerifier::new(ConfigurationSignerTrust::new(
        settings.anchors.clone(),
        settings.trust_domain.clone(),
    ));
    let mut backoff = Backoff::new(RECONNECT_INITIAL_DELAY, RECONNECT_MAX_DELAY);
    loop {
        let ended = run_session(&settings, &mut verifier, &documents, &reached, &mut backoff).await;
        documents.mark_control_lost(Instant::now());

        let delay = jittered(backoff.next_delay());
        warn!(reason = %ended, retry_in = ?delay, url = %settings.url, held = documents.len(),
            "no control session; holding on to what this relay was told");
        tokio::time::sleep(delay).await;
    }
}

/// One session, from dialling to its end.
async fn run_session(
    settings: &ControlSettings,
    verifier: &mut DocumentVerifier,
    documents: &HeldDocuments,
    reached: &ReachedLedger,
    backoff: &mut Backoff,
) -> SessionEnd {
    let mut channel = match dial(&settings.url, &settings.tls).await {
        Ok(channel) => channel,
        Err(error) => return error.into(),
    };
    let hello = RelayHello {
        protocol: Some(version::protocol()),
        relay_version: RELAY_VERSION.to_owned(),
        held: documents
            .generations()
            .into_iter()
            .map(|(connector, generation)| HeldOnWire {
                connector_id: connector.to_string(),
                generation,
            })
            .collect(),
    };
    let mut session = match RelayControlSession::open(&mut channel, hello).await {
        Ok(session) => session,
        Err(status) => return SessionEnd::Ended(status),
    };
    backoff.reset();
    info!(url = %settings.url, held = documents.len(), "control session established");

    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.tick().await;
    let mut report = tokio::time::interval(REACHED_INTERVAL);
    report.tick().await;
    loop {
        tokio::select! {
            message = session.next() => match message {
                Ok(Some(ToRelay::Document(document))) => {
                    if let Some(ack) = receive(verifier, documents, &document)
                        && session.acknowledge(ack).await.is_err()
                    {
                        return SessionEnd::Closed;
                    }
                }
                Ok(Some(ToRelay::Withdrawn(withdrawn))) => withdraw(documents, &withdrawn),
                Ok(Some(ToRelay::Synced)) => {
                    documents.mark_relay_synced();
                    info!(held = documents.len(), "told everything the control plane has for this relay");
                }
                Ok(Some(ToRelay::Unknown)) => {
                    debug!("ignored a message of a kind this relay does not know");
                }
                Ok(None) => return SessionEnd::Closed,
                Err(status) => return SessionEnd::Ended(status),
            },
            _ = heartbeat.tick() => {
                if session.heartbeat().await.is_err() {
                    return SessionEnd::Closed;
                }
            }
            // Counts drained for a report that cannot be sent are lost: at
            // most a minute's, which the log can do without.
            _ = report.tick() => {
                let counts = reached.drain();
                if !counts.is_empty() && session.report_reached(Reached { counts }).await.is_err() {
                    return SessionEnd::Closed;
                }
            }
        }
    }
}

/// Acts on one connector's document, and says what to acknowledge. `None`
/// means acknowledge nothing: the document is older than the one held, as an
/// agent ignores one. A document that fails a check changes nothing held,
/// for that connector or any other.
pub fn receive(
    verifier: &mut DocumentVerifier,
    documents: &HeldDocuments,
    message: &ConnectorDocument,
) -> Option<ConnectorAck> {
    let Ok(connector) = ConnectorId::parse(&message.connector_id) else {
        warn!(connector = %message.connector_id, "refused a document naming no connector");
        return Some(refused(
            &message.connector_id,
            AckResult::RejectedTarget,
            "the message names no connector".to_owned(),
        ));
    };
    let document = match verifier.verify(&message.signed_document, connector) {
        Ok(document) => document,
        Err(error) => {
            warn!(%connector, %error, "refused a connector's document; what was held for it stays");
            return Some(refused(
                &message.connector_id,
                error.ack_result(),
                error.to_string(),
            ));
        }
    };
    let held = documents.get(connector).map(|held| held.generation);
    match classify(held, document.generation) {
        Delivery::Stale => {
            debug!(%connector, generation = document.generation, "ignored a document older than the one held");
            return None;
        }
        Delivery::AlreadyApplied => {}
        Delivery::Newer => {
            documents.hold(&document);
            let policy = document.configuration.policy();
            info!(
                %connector,
                generation = document.generation,
                network = %document.configuration.overlay_network(),
                address = %document.configuration.overlay_address(),
                may_reach = policy.may_reach().len(),
                reachable_by = policy.reachable_by().len(),
                "holding a connector's document"
            );
        }
    }
    Some(ConnectorAck {
        connector_id: message.connector_id.clone(),
        generation: document.generation,
        result: AckResult::Applied.into(),
        detail: String::new(),
    })
}

fn withdraw(documents: &HeldDocuments, withdrawn: &ConnectorWithdrawn) {
    let Ok(connector) = ConnectorId::parse(&withdrawn.connector_id) else {
        warn!(connector = %withdrawn.connector_id, "ignored a withdrawal naming no connector");
        return;
    };
    let reason = WithdrawalReason::try_from(withdrawn.reason)
        .unwrap_or(WithdrawalReason::Unspecified)
        .as_str_name();
    if documents.forget(connector) {
        info!(%connector, reason, "forgot a connector the control plane withdrew");
    } else {
        debug!(%connector, reason, "withdrawn a connector this relay did not hold");
    }
}

/// What a relay acknowledges for a document it refused. Nothing in a
/// refused document is believed, its generation included.
fn refused(connector_id: &str, result: AckResult, detail: String) -> ConnectorAck {
    ConnectorAck {
        connector_id: connector_id.to_owned(),
        generation: 0,
        result: result.into(),
        detail,
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use chord_ca::{DevPki, DevPkiOptions, pki_files};
    use chord_common::{ConnectorPolicy, OverlayAddress, OverlayNetwork};
    use chord_identity::ConfigurationSigningAuthority;
    use chord_proto::{ConnectorConfiguration, DocumentSigner, RenewalOverrides};

    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    /// A PKI that can sign configuration, and the roots it is trusted by.
    struct Signing {
        signer: DocumentSigner,
        anchors: TrustAnchors,
    }

    fn new_signing() -> Signing {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chord-relay-control-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let pki = DevPki::create(
            &dir,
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

    /// The message carrying `target`'s document of `generation`, signed by
    /// `signing`, at `last_octet` in the network.
    fn document(
        signing: &Signing,
        named: &str,
        target: &str,
        generation: u64,
        last_octet: u8,
    ) -> ConnectorDocument {
        let configuration = ConnectorConfiguration::new(
            vec![HttpsUrl::parse("https://relay-1:4433").unwrap()],
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", "100.96.0.0/20").unwrap(),
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet)),
            ConnectorPolicy::none(),
            signing.anchors.clone(),
            RenewalOverrides::none(),
            Vec::new(),
        )
        .unwrap();
        let signed = signing
            .signer
            .sign(
                &configuration,
                ConnectorId::parse(target).unwrap(),
                generation,
            )
            .unwrap();
        ConnectorDocument {
            connector_id: named.to_owned(),
            signed_document: signed.bytes,
        }
    }

    fn verifier(signing: &Signing) -> DocumentVerifier {
        DocumentVerifier::new(ConfigurationSignerTrust::new(
            signing.anchors.clone(),
            development(),
        ))
    }

    fn result(ack: &ConnectorAck) -> AckResult {
        AckResult::try_from(ack.result).unwrap()
    }

    fn held_generation(documents: &HeldDocuments, id: &str) -> Option<u64> {
        documents
            .get(ConnectorId::parse(id).unwrap())
            .map(|held| held.generation)
    }

    #[test]
    fn a_document_is_held_and_acknowledged_as_applied() {
        let signing = new_signing();
        let documents = HeldDocuments::new();

        let ack = receive(
            &mut verifier(&signing),
            &documents,
            &document(&signing, A, A, 3, 2),
        )
        .unwrap();
        assert_eq!(result(&ack), AckResult::Applied);
        assert_eq!(ack.generation, 3);
        assert_eq!(ack.connector_id, A);

        let held = documents.get(ConnectorId::parse(A).unwrap()).unwrap();
        assert_eq!(held.generation, 3);
        assert_eq!(
            held.address,
            OverlayAddress::new(Ipv4Addr::new(100, 96, 0, 2))
        );
        assert_eq!(documents.generations().len(), 1);
    }

    #[test]
    fn generations_only_move_forwards() {
        let signing = new_signing();
        let mut verifier = verifier(&signing);
        let documents = HeldDocuments::new();
        receive(&mut verifier, &documents, &document(&signing, A, A, 3, 2));

        let again = receive(&mut verifier, &documents, &document(&signing, A, A, 3, 2)).unwrap();
        assert_eq!(
            result(&again),
            AckResult::Applied,
            "the same generation is acknowledged again"
        );
        assert!(
            receive(&mut verifier, &documents, &document(&signing, A, A, 2, 9)).is_none(),
            "an older generation is ignored"
        );
        assert_eq!(held_generation(&documents, A), Some(3));
    }

    /// One broken document never takes down the rest: it is refused, said
    /// so, and everything held stays as it was.
    #[test]
    fn a_document_for_another_connector_or_badly_signed_is_refused_and_the_rest_kept() {
        let signing = new_signing();
        let mut verifier = verifier(&signing);
        let documents = HeldDocuments::new();
        receive(&mut verifier, &documents, &document(&signing, A, A, 3, 2));
        receive(&mut verifier, &documents, &document(&signing, B, B, 1, 3));

        let for_b_named_a =
            receive(&mut verifier, &documents, &document(&signing, A, B, 4, 3)).unwrap();
        assert_eq!(result(&for_b_named_a), AckResult::RejectedTarget);
        assert_eq!(for_b_named_a.generation, 0);

        let stranger = new_signing();
        let badly_signed =
            receive(&mut verifier, &documents, &document(&stranger, A, A, 5, 2)).unwrap();
        assert_eq!(result(&badly_signed), AckResult::RejectedSignature);

        let named_nobody = receive(
            &mut verifier,
            &documents,
            &document(&signing, "web-1", A, 6, 2),
        )
        .unwrap();
        assert_eq!(result(&named_nobody), AckResult::RejectedTarget);

        assert_eq!(held_generation(&documents, A), Some(3));
        assert_eq!(held_generation(&documents, B), Some(1));
    }

    #[test]
    fn a_withdrawn_connector_is_forgotten() {
        let signing = new_signing();
        let documents = HeldDocuments::new();
        receive(
            &mut verifier(&signing),
            &documents,
            &document(&signing, A, A, 3, 2),
        );

        withdraw(
            &documents,
            &ConnectorWithdrawn {
                connector_id: A.to_owned(),
                reason: WithdrawalReason::Disabled.into(),
            },
        );
        assert!(documents.is_empty());
    }
}
