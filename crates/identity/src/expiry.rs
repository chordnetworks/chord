//! When a certificate ends, and whether that is soon enough to say so.
//!
//! Everything that stops working on a date does so because a certificate
//! ends. Whatever reports one, warns of one or renews one reads it here, so
//! all of them count the days alike and agree on how close is close.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boring::asn1::Asn1Time;
use boring::error::ErrorStack;
use boring::x509::{X509, X509Ref};
use thiserror::Error;
use time::OffsetDateTime;

const SECONDS_IN_A_DAY: u64 = 24 * 60 * 60;

/// How long before a certificate ends people are told to renew it.
pub const WARNING_WINDOW: Duration = Duration::from_secs(30 * SECONDS_IN_A_DAY);

#[derive(Debug, Error)]
pub enum ExpiryError {
    #[error("not a certificate: {0}")]
    Unreadable(#[from] ErrorStack),
}

/// When a certificate ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Expiry {
    pub at: SystemTime,
}

impl Expiry {
    /// When `certificate` ends.
    pub fn of_certificate(certificate: &X509Ref) -> Result<Self, ExpiryError> {
        let since_epoch = Asn1Time::from_unix(0)?.diff(certificate.not_after())?;
        let seconds = i64::from(since_epoch.days) * 24 * 60 * 60 + i64::from(since_epoch.secs);
        Ok(Self {
            at: UNIX_EPOCH + Duration::from_secs(u64::try_from(seconds).unwrap_or(0)),
        })
    }

    /// The whole days left at `now`: 0 on the last day, and negative once
    /// the certificate has ended.
    pub fn days_left(&self, now: SystemTime) -> i64 {
        let days = |seconds: u64| i64::try_from(seconds / SECONDS_IN_A_DAY).unwrap_or(i64::MAX);
        match self.at.duration_since(now) {
            Ok(left) => days(left.as_secs()),
            Err(ended) => -days(ended.duration().as_secs()) - 1,
        }
    }

    /// "expires 30 November 2027 (364 days)", or "expired 30 November 2027".
    pub fn in_words(&self, now: SystemTime) -> String {
        let date = day_in_words(self.at);
        match self.days_left(now) {
            ended if ended < 0 => format!("expired {date}"),
            1 => format!("expires {date} (1 day)"),
            days => format!("expires {date} ({days} days)"),
        }
    }

    /// Whether the certificate has ended, or does within [`WARNING_WINDOW`].
    pub fn is_near(&self, now: SystemTime) -> bool {
        self.at <= now + WARNING_WINDOW
    }
}

/// When the first certificate in `pem` ends. A certificate's file holds its
/// issuer's after it, which is not the one asked about.
pub fn of_certificate_pem(pem: &[u8]) -> Result<Expiry, ExpiryError> {
    let certificate = X509::from_pem(pem)?;
    Expiry::of_certificate(&certificate)
}

/// The day `at` falls on, for a person to read: "30 November 2027".
pub fn day_in_words(at: SystemTime) -> String {
    let seconds = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    i64::try_from(seconds)
        .ok()
        .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok())
        .map_or_else(
            || format!("at Unix second {seconds}"),
            |at| format!("{} {} {}", at.day(), at.month(), at.year()),
        )
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, KeyPair};

    use super::*;
    use crate::issuance::set_validity;

    const AN_HOUR: Duration = Duration::from_secs(60 * 60);
    const A_DAY: Duration = Duration::from_secs(SECONDS_IN_A_DAY);

    fn lasting(lifetime: Duration) -> String {
        let mut params = CertificateParams::default();
        set_validity(&mut params, lifetime).unwrap();
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn a_certificate_for_an_hour_is_near_with_no_whole_day_left() {
        let expiry = of_certificate_pem(lasting(AN_HOUR).as_bytes()).unwrap();
        let now = SystemTime::now();
        assert_eq!(expiry.days_left(now), 0);
        assert!(expiry.is_near(now));
    }

    #[test]
    fn a_certificate_for_ten_years_is_not_near() {
        let expiry = of_certificate_pem(lasting(A_DAY * 3650).as_bytes()).unwrap();
        let now = SystemTime::now();
        assert!(!expiry.is_near(now));
        assert!((3649..=3650).contains(&expiry.days_left(now)));
    }

    #[test]
    fn a_certificate_that_has_ended_is_near_with_less_than_none_left() {
        let expiry = Expiry {
            at: UNIX_EPOCH + A_DAY,
        };
        assert_eq!(expiry.days_left(expiry.at), 0);
        assert_eq!(expiry.days_left(expiry.at + AN_HOUR), -1);
        assert!(expiry.is_near(expiry.at + AN_HOUR));
    }

    #[test]
    fn an_expiry_is_said_as_its_day_and_the_days_left() {
        let expiry = Expiry {
            at: UNIX_EPOCH + A_DAY * 31,
        };
        for (now, said) in [
            (UNIX_EPOCH, "expires 1 February 1970 (31 days)"),
            (UNIX_EPOCH + A_DAY * 30, "expires 1 February 1970 (1 day)"),
            (expiry.at, "expires 1 February 1970 (0 days)"),
            (expiry.at + A_DAY, "expired 1 February 1970"),
        ] {
            assert_eq!(expiry.in_words(now), said);
        }
    }

    #[test]
    fn the_first_certificate_is_the_one_read() {
        let chain = format!("{}{}", lasting(AN_HOUR), lasting(A_DAY * 3650));
        let expiry = of_certificate_pem(chain.as_bytes()).unwrap();
        assert!(expiry.is_near(SystemTime::now()));
    }

    #[test]
    fn what_is_not_a_certificate_is_refused() {
        assert!(of_certificate_pem(b"not a certificate").is_err());
    }
}
