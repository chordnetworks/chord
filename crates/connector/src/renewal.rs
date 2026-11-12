//! Keeping this connector's certificate from expiring.
//!
//! A certificate is short-lived on purpose, so the agent replaces it while
//! the old one still works:
//!
//! ```text
//! sleep until the renewal point of the certificate's lifetime
//! generate a fresh key pair
//! call Renew on the control gateway with a signing request over it,
//!   presenting the current certificate
//! save the new key and certificate
//! ```
//!
//! The gateway learns which connector is asking from the current
//! certificate, verified in the TLS handshake, and issues the new certificate
//! to that connector whatever the request says. A failure is retried with
//! backoff.
//!
//! The renewal point is half way through the lifetime unless the
//! configuration in force says otherwise. It is a safety setting rather than
//! a tuning one: the time left after it must cover a machine powered off for
//! a long weekend, or sitting in an image for a month before first boot. A
//! configuration may move it but never has to supply it — an agent that has
//! never received one still renews.
//!
//! The tunnel already open is not touched: QUIC authenticated it when it was
//! made. The new certificate is presented on the next connection — a
//! reconnect, the next control session, or the next start.
//!
//! If the certificate expires anyway, or the key is lost, renewal is no
//! longer possible: the gateway refuses a certificate it cannot verify, and
//! there is no path that reissues to something that cannot prove it holds
//! the previous key. Recovery is enrolling again with a new token.

use std::time::Duration;

use boring::asn1::{Asn1Time, Asn1TimeRef};
use boring::x509::X509;
use chord_common::identity::identity_files;
use chord_common::{Backoff, HttpsUrl};
use chord_proto::transport::{DialError, dial};
use chord_proto::v1::RenewRequest;
use rcgen::KeyPair;
use thiserror::Error;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::desired_state::ConfigurationWatch;
use crate::enroll::signing_request;
use crate::identity::{IdentityStore, IdentityWriteError};
use crate::tls::ClientTls;

/// Retry pacing after a failed renewal: quickly at first, then no more than
/// every few minutes, so a gateway that is down is not hammered.
const RETRY_INITIAL_DELAY: Duration = Duration::from_secs(5);
const RETRY_MAX_DELAY: Duration = Duration::from_secs(5 * 60);

/// The least time between two successful renewals. A certificate that is due
/// again as soon as it arrives — far too short a lifetime, or clocks that
/// disagree badly — must not turn the agent into a loop against the gateway.
const MIN_RENEWAL_INTERVAL: Duration = Duration::from_secs(30);

/// Renew half way through a certificate's life unless configured otherwise.
pub const DEFAULT_RENEW_AT_PERCENT: u8 = 50;

/// Where to renew, and the TLS to renew over: the connector's current
/// certificate is what proves who is asking.
#[derive(Debug, Clone)]
pub struct RenewalSettings {
    pub control: HttpsUrl,
    pub tls: ClientTls,
}

#[derive(Debug, Error)]
pub enum RenewError {
    #[error("cannot read the current certificate: {0}")]
    CurrentCertificate(String),

    #[error("cannot create a key: {0}")]
    Key(String),

    #[error("cannot reach the control gateway: {0}")]
    Unreachable(#[from] DialError),

    #[error("the control gateway refused to renew: {0}")]
    Refused(tonic::Status),

    #[error("cannot store the renewed identity: {0}")]
    Store(#[from] IdentityWriteError),
}

/// Renews certificates in `store` for as long as the agent runs, at the point
/// the configuration in force says, and says so on `renewed` after each one,
/// for whatever keeps a copy of the identity.
///
/// Never returns; the caller ends it by dropping or aborting its task.
pub async fn keep_renewed(
    settings: RenewalSettings,
    store: IdentityStore,
    mut configuration: ConfigurationWatch,
    renewed: watch::Sender<()>,
) {
    let mut backoff = Backoff::new(RETRY_INITIAL_DELAY, RETRY_MAX_DELAY);
    let mut just_renewed = false;
    loop {
        let renew_at = renew_at_percent(&configuration);
        match time_until_renewal(&store, renew_at) {
            Ok(wait) if just_renewed && wait < MIN_RENEWAL_INTERVAL => {
                warn!(
                    "a freshly renewed certificate is already due for renewal; \
                     its lifetime is too short or this machine's clock is wrong"
                );
                tokio::time::sleep(MIN_RENEWAL_INTERVAL).await;
            }
            Ok(wait) => {
                info!(
                    in_seconds = wait.as_secs(),
                    renew_at_percent = renew_at,
                    "certificate renewal scheduled"
                );
                // A new configuration may move the renewal point, so the
                // wait starts again when one arrives.
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    changed = configuration.changed() => {
                        if changed.is_ok() {
                            continue;
                        }
                        tokio::time::sleep(wait).await;
                    }
                }
            }
            Err(error) => error!(%error, "cannot tell when the certificate expires; renewing now"),
        }

        loop {
            match renew(&settings, &store).await {
                Ok(()) => {
                    backoff.reset();
                    just_renewed = true;
                    renewed.send_replace(());
                    break;
                }
                Err(error) => {
                    let delay = backoff.next_delay();
                    warn!(%error, retry_in_seconds = delay.as_secs(), "certificate renewal failed");
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

fn renew_at_percent(configuration: &ConfigurationWatch) -> u8 {
    configuration
        .borrow()
        .as_ref()
        .and_then(|configuration| configuration.renewal().renew_at())
        .unwrap_or(DEFAULT_RENEW_AT_PERCENT)
}

/// Renews once.
pub async fn renew(settings: &RenewalSettings, store: &IdentityStore) -> Result<(), RenewError> {
    let key = KeyPair::generate().map_err(|error| RenewError::Key(error.to_string()))?;
    let request = RenewRequest {
        csr_pem: signing_request(&key).map_err(|error| RenewError::Key(error.to_string()))?,
    };

    let mut channel = dial(&settings.control, &settings.tls).await?;
    let renewed = channel
        .renew(request)
        .await
        .map_err(RenewError::Refused)?
        .into_inner();

    store.save(
        &key.serialize_pem(),
        &renewed.certificate_pem,
        &renewed.trust_bundle_pem,
    )?;
    info!("certificate renewed; the next connection uses it");
    Ok(())
}

/// How long until the certificate in `store` has used `percent` of its
/// lifetime. Zero if it already has.
pub fn time_until_renewal(store: &IdentityStore, percent: u8) -> Result<Duration, String> {
    let pem = std::fs::read(store.dir().join(identity_files::CERTIFICATE))
        .map_err(|error| error.to_string())?;
    let certificate = X509::from_pem(&pem).map_err(|error| error.to_string())?;
    let now = Asn1Time::days_from_now(0).map_err(|error| error.to_string())?;

    let lifetime = seconds_between(certificate.not_before(), certificate.not_after())?;
    let elapsed = seconds_between(certificate.not_before(), &now)?;
    let renewal_point = lifetime * i64::from(percent.min(100)) / 100;
    let remaining = renewal_point.saturating_sub(elapsed).max(0);
    Ok(Duration::from_secs(u64::try_from(remaining).unwrap_or(0)))
}

fn seconds_between(from: &Asn1TimeRef, to: &Asn1TimeRef) -> Result<i64, String> {
    let diff = from.diff(to).map_err(|error| error.to_string())?;
    Ok(i64::from(diff.days) * 24 * 60 * 60 + i64::from(diff.secs))
}

#[cfg(test)]
mod tests {
    use chord_ca::{DevPki, DevPkiOptions, IdentityShape};
    use chord_common::{ConnectorId, TrustDomain};

    use super::*;

    const DAY: u64 = 24 * 60 * 60;

    fn store_with(shape: &IdentityShape, name: &str) -> IdentityStore {
        let dir = std::env::temp_dir().join(format!("chord-renewal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pki = DevPki::create(
            &dir.join("pki"),
            &DevPkiOptions {
                trust_domain: TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![],
            },
        )
        .unwrap();
        let store = IdentityStore::new(dir.join("identity"));
        let connector = ConnectorId::parse("00000000-0000-4000-8000-00000000000a").unwrap();
        pki.issue_identity(store.dir(), connector, shape).unwrap();
        store
    }

    /// Development identities live a year, so renewal is about six months off.
    #[test]
    fn renewal_is_due_half_way_through_the_certificates_life() {
        let wait = time_until_renewal(
            &store_with(&IdentityShape::Valid, "fresh"),
            DEFAULT_RENEW_AT_PERCENT,
        )
        .unwrap();
        assert!(
            (181 * DAY..=183 * DAY).contains(&wait.as_secs()),
            "expected about half a year, got {} days",
            wait.as_secs() / DAY
        );
    }

    /// A configuration can move the renewal point, here to a fifth of the
    /// way through a year: about 73 days.
    #[test]
    fn the_renewal_point_follows_the_configured_percentage() {
        let wait = time_until_renewal(&store_with(&IdentityShape::Valid, "twenty"), 20).unwrap();
        assert!(
            (72 * DAY..=74 * DAY).contains(&wait.as_secs()),
            "expected about 73 days, got {} days",
            wait.as_secs() / DAY
        );
    }

    #[test]
    fn an_expired_certificate_is_due_at_once() {
        let wait = time_until_renewal(
            &store_with(&IdentityShape::Expired, "expired"),
            DEFAULT_RENEW_AT_PERCENT,
        )
        .unwrap();
        assert_eq!(wait, Duration::ZERO);
    }
}
