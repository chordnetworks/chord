//! Says in the connector's log, when it runs from a signed file, that its own
//! certificate or the signed file is about to expire.
//!
//! A connector of Chord's cloud renews its own certificate and is sent its
//! configuration, so it never needs this. One run from a signed file has
//! nobody to renew with, so somebody has to run `chord server renew` in time.
//! [`warnings`] decides what there is to say, and [`warn_daily`] says it when
//! the connector starts and once a day after.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chord_common::identity::identity_files;
use chord_identity::expiry::{Expiry, of_certificate_pem};
use chord_proto::signed_file;
use tokio::time::MissedTickBehavior;
use tracing::warn;

use crate::identity::IdentityStore;
use crate::join::joined_name;

const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What to warn of at `now`, a line each: the certificate of the connector
/// called `name`, in `cert_pem`, and the one the signed file is signed with,
/// when either is about to expire or cannot be read.
pub fn warnings(name: &str, cert_pem: &[u8], signed_file: &[u8], now: SystemTime) -> Vec<String> {
    let certificate = of_certificate_pem(cert_pem)
        .map(Some)
        .map_err(|error| error.to_string());
    let signature = signed_file::expiry(signed_file).map_err(|error| error.to_string());
    [
        (format!("{name}'s certificate"), certificate),
        ("the signed file's signature".to_owned(), signature),
    ]
    .into_iter()
    .filter_map(|(thing, expiry)| warning(&thing, expiry, now))
    .collect()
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

/// Logs [`warnings`] now and once a day, until the task is ended. Both files
/// are read each time, so what is put in place while the connector runs, for
/// its next start, ends the warning.
pub(crate) async fn warn_daily(identity: IdentityStore, signed_file: PathBuf) {
    let certificate = identity.dir().join(identity_files::CERTIFICATE);
    let mut days = tokio::time::interval(A_DAY);
    days.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        days.tick().await;
        let (Some(certificate), Some(signed_file)) = (read(&certificate), read(&signed_file))
        else {
            continue;
        };
        let name = joined_name(&identity);
        for line in warnings(&name, &certificate, &signed_file, SystemTime::now()) {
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
    use chord_common::{ConnectorId, TrustDomain};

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
            "chord-connector-expiry-{}-{}",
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
        let connector = ConnectorId::parse("00000000-0000-4000-8000-00000000000a").unwrap();
        let identity = pki.identity_lasting(connector, lifetime).unwrap();
        identity.certificate_pem.into_bytes()
    }

    fn signed(pki: &DevPki, connectors: &str, lifetime: Duration) -> Vec<u8> {
        let compiled = PermissionsFile::parse(&format!("{NETWORK}{connectors}"))
            .unwrap()
            .compile()
            .unwrap();
        chord_ca::sign::sign(pki.dir(), development(), &compiled, lifetime).unwrap()
    }

    #[test]
    fn each_is_warned_of_by_itself_and_a_year_left_is_not() {
        let pki = new_pki();
        let certificate_line = "web-1's certificate expires in 0 days; on the signing machine run `chord server renew`";
        let signature_line = "the signed file's signature expires in 0 days; on the signing machine run `chord server renew`";
        for (of_certificate, of_signature, expected) in [
            (A_YEAR, A_YEAR, vec![]),
            (AN_HOUR, A_YEAR, vec![certificate_line]),
            (A_YEAR, AN_HOUR, vec![signature_line]),
            (AN_HOUR, AN_HOUR, vec![certificate_line, signature_line]),
        ] {
            let lines = warnings(
                "web-1",
                &certificate(&pki, of_certificate),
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
            let lines = warnings("web-1", &certificate, &signed, now);
            assert!(
                lines.len() == 1 && lines[0].contains(when),
                "{when} {lines:?}"
            );
        }
    }

    #[test]
    fn a_file_naming_no_connectors_has_no_signature_to_warn_of() {
        let pki = new_pki();
        let lines = warnings(
            "web-1",
            &certificate(&pki, A_YEAR),
            &signed(&pki, "", AN_HOUR),
            SystemTime::now(),
        );
        assert!(lines.is_empty(), "{lines:?}");
    }

    #[test]
    fn what_cannot_be_read_is_said() {
        let lines = warnings("web-1", b"not a certificate", b"", SystemTime::now());
        assert!(
            lines.len() == 1
                && lines[0].starts_with("cannot tell when web-1's certificate expires: "),
            "{lines:?}"
        );
    }
}
