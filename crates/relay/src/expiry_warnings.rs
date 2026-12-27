//! Says in the relay's log, when it runs from a signed file, that its own
//! certificate or the signed file is about to expire.
//!
//! There is no control plane to renew either, so somebody has to run `chord
//! server renew` in time. [`warnings`] decides what there is to say, and
//! [`warn_daily`] says it when the relay starts and once a day after.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chord_identity::expiry::{Expiry, of_certificate_pem};
use chord_proto::signed_file;
use tokio::time::MissedTickBehavior;
use tracing::warn;

use crate::signed_file::SignedFileSettings;

const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What to warn of at `now`, a line each: that the certificate file, `on_disk`,
/// is no longer the one the relay started with and presents, `presented`; and
/// that the one it presents, or the one the signed file is signed with, is
/// about to expire or cannot be read.
pub fn warnings(
    presented: &[u8],
    on_disk: &[u8],
    signed_file: &[u8],
    now: SystemTime,
) -> Vec<String> {
    let replaced = (presented != on_disk).then(|| {
        "this relay has a new certificate on disk; stop `chord server run` and start it again \
         to present it"
            .to_owned()
    });
    let certificate = of_certificate_pem(presented)
        .map(Some)
        .map_err(|error| error.to_string());
    let signature = signed_file::expiry(signed_file).map_err(|error| error.to_string());
    let expiring = [
        ("this relay's certificate", certificate),
        ("the signed file's signature", signature),
    ]
    .into_iter()
    .filter_map(|(thing, expiry)| warning(thing, expiry, now));
    replaced.into_iter().chain(expiring).collect()
}

fn warning(thing: &str, expiry: Result<Option<Expiry>, String>, now: SystemTime) -> Option<String> {
    let expiry = match expiry {
        Ok(expiry) => expiry.filter(|expiry| expiry.is_near(now))?,
        Err(error) => return Some(format!("cannot tell when {thing} expires: {error}")),
    };
    let when = match expiry.days_left(now) {
        ..=-1 => "has expired".to_owned(),
        1 => "expires in 1 day".to_owned(),
        days => format!("expires in {days} days"),
    };
    Some(format!(
        "{thing} {when}; on the signing machine run `chord server renew`"
    ))
}

/// Logs [`warnings`] now and once a day, until the task is ended.
pub async fn warn_daily(cert_path: PathBuf, settings: SignedFileSettings) {
    // The relay presents the certificate it started with until it is
    // restarted, so a newer one in its place is no reason to stop warning.
    let Some(presented) = read(&cert_path) else {
        return;
    };
    let mut days = tokio::time::interval(A_DAY);
    days.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        days.tick().await;
        // The relay follows this file, so what is there now is what it uses.
        let Some(signed_file) = read(&settings.path) else {
            continue;
        };
        let on_disk = read(&cert_path);
        let on_disk = on_disk.as_deref().unwrap_or(&presented);
        for line in warnings(&presented, on_disk, &signed_file, SystemTime::now()) {
            warn!("{line}");
        }
    }
}

fn read(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path)
        .inspect_err(|error| {
            warn!(%error, path = %path.display(), "cannot read when it expires");
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    use chord_ca::permissions::PermissionsFile;
    use chord_ca::{DevPki, DevPkiOptions};
    use chord_common::{RelayName, TrustDomain};

    use super::*;

    const AN_HOUR: Duration = Duration::from_secs(60 * 60);
    const A_YEAR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

    const NETWORK: &str = r#"
[network]
id = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20"
range = "100.96.0.0/24"
"#;

    const WEB_1: &str = r#"
[[connectors]]
name = "web-1"
id = "00000000-0000-4000-8000-00000000000a"
address = "100.96.0.2"
relays = ["https://localhost:4433"]
"#;

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    fn new_pki() -> DevPki {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chord-relay-expiry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        DevPki::create(
            &dir,
            &DevPkiOptions {
                trust_domain: development(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap()
    }

    fn certificate(pki: &DevPki, lifetime: Duration) -> Vec<u8> {
        let issued = pki
            .issue_relay_certificate_lasting(
                &RelayName::parse("relay-1").unwrap(),
                &["localhost".to_owned()],
                &[],
                lifetime,
            )
            .unwrap();
        std::fs::read(issued.certificate).unwrap()
    }

    fn signed(pki: &DevPki, connectors: &str, lifetime: Duration) -> Vec<u8> {
        let compiled = PermissionsFile::parse(&format!("{NETWORK}{connectors}"))
            .unwrap()
            .compile()
            .unwrap();
        chord_ca::sign::sign(pki.dir(), development(), &compiled, lifetime).unwrap()
    }

    #[test]
    fn a_year_left_is_nothing_to_warn_of() {
        let pki = new_pki();
        let certificate = certificate(&pki, A_YEAR);
        let lines = warnings(
            &certificate,
            &certificate,
            &signed(&pki, WEB_1, A_YEAR),
            SystemTime::now(),
        );
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn each_is_warned_of_by_itself() {
        let pki = new_pki();
        let certificate_line = "this relay's certificate expires in 0 days; on the signing machine run `chord server renew`";
        let signature_line = "the signed file's signature expires in 0 days; on the signing machine run `chord server renew`";
        for (of_certificate, of_signature, expected) in [
            (AN_HOUR, A_YEAR, vec![certificate_line]),
            (A_YEAR, AN_HOUR, vec![signature_line]),
            (AN_HOUR, AN_HOUR, vec![certificate_line, signature_line]),
        ] {
            let certificate = certificate(&pki, of_certificate);
            let lines = warnings(
                &certificate,
                &certificate,
                &signed(&pki, WEB_1, of_signature),
                SystemTime::now(),
            );
            assert_eq!(lines, expected);
        }
    }

    #[test]
    fn the_days_are_counted_until_it_has_expired() {
        let pki = new_pki();
        let certificate = certificate(&pki, A_YEAR);
        let signed = signed(&pki, "", A_YEAR);
        let end = of_certificate_pem(&certificate).unwrap().at;
        for (now, when) in [
            (end - 20 * A_DAY, "expires in 20 days;"),
            (end - A_DAY, "expires in 1 day;"),
            (end + AN_HOUR, "has expired;"),
        ] {
            let lines = warnings(&certificate, &certificate, &signed, now);
            assert!(
                lines.len() == 1 && lines[0].contains(when),
                "{when} {lines:?}"
            );
        }
    }

    #[test]
    fn a_file_naming_no_connectors_has_no_signature_to_warn_of() {
        let pki = new_pki();
        let certificate = certificate(&pki, A_YEAR);
        let lines = warnings(
            &certificate,
            &certificate,
            &signed(&pki, "", AN_HOUR),
            SystemTime::now(),
        );
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn a_new_certificate_on_disk_is_said_with_the_old_ones_warning() {
        let pki = new_pki();
        let signed = signed(&pki, WEB_1, A_YEAR);
        let restart = "this relay has a new certificate on disk; stop `chord server run` and start it again to present it";
        let expires = "this relay's certificate expires in 0 days; on the signing machine run `chord server renew`";
        let renewed = certificate(&pki, A_YEAR);
        for (presented, expected) in [
            (certificate(&pki, AN_HOUR), vec![restart, expires]),
            (certificate(&pki, A_YEAR), vec![restart]),
        ] {
            let lines = warnings(&presented, &renewed, &signed, SystemTime::now());
            assert_eq!(lines, expected);
        }
    }

    #[test]
    fn what_cannot_be_read_is_said() {
        let pki = new_pki();
        let lines = warnings(
            b"not a certificate",
            b"not a certificate",
            &signed(&pki, WEB_1, A_YEAR),
            SystemTime::now(),
        );
        assert!(
            lines.len() == 1
                && lines[0].starts_with("cannot tell when this relay's certificate expires: "),
            "{lines:?}"
        );
    }
}
