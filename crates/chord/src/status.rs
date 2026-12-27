//! `chord status`: what this machine hosts, which connector it is, and when
//! each thing that can expire does.
//!
//! It reads two folders and dials nothing: the one `chord server init` set
//! up, and a connector's identity directory. A machine may hold either, both
//! or neither. What the hosting folder's certificates say is read here once,
//! as [`Expiries`], for `chord server renew` to act on too.

use std::fmt::Write as _;
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow, bail};
use chord_ca::permissions::Compiled;
use chord_ca::pki_files;
use chord_common::identity::identity_files;
use chord_connector::identity::IdentityStore;
use chord_identity::Expiry;
use chord_identity::expiry::of_certificate_pem;

use crate::server::{
    SIGNED_FILE, compile_as_it_stands, connector_certificate, is_set_up, relay_certificate,
    with_dir,
};

/// When each thing in the folder `chord server init` set up ends.
pub struct Expiries {
    pub authority: Expiry,
    pub relay: Expiry,
    /// By name, in the permissions file's order. `None` for a connector
    /// whose certificate the folder does not hold: it was added before they
    /// were kept.
    pub connectors: Vec<(String, Option<Expiry>)>,
    /// `None` when the signed file names no connectors, so holds nothing to
    /// end.
    pub signed: Option<Expiry>,
}

impl Expiries {
    /// Reads them from `dir`, for the connectors `compiled` names.
    pub fn read(dir: &Path, compiled: &Compiled) -> Result<Self> {
        let mut connectors = Vec::with_capacity(compiled.connectors.len());
        for connector in &compiled.connectors {
            let certificate = connector_certificate(dir, &connector.name);
            let expiry = if certificate.exists() {
                Some(certificate_expiry(&certificate)?)
            } else {
                None
            };
            connectors.push((connector.name.clone(), expiry));
        }
        Ok(Self {
            authority: certificate_expiry(&dir.join(pki_files::ROOT_CERT))?,
            relay: certificate_expiry(&relay_certificate(dir)?)?,
            connectors,
            signed: signed_file_expiry(&dir.join(SIGNED_FILE))?,
        })
    }
}

fn certificate_expiry(path: &Path) -> Result<Expiry> {
    let pem = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    of_certificate_pem(&pem).with_context(|| format!("read the certificate in {}", path.display()))
}

fn signed_file_expiry(path: &Path) -> Result<Option<Expiry>> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    chord_proto::signed_file::expiry(&bytes)
        .with_context(|| format!("read the signed file {}", path.display()))
}

/// Describes whichever of the hosting folder `dir` and the connector in
/// `identity_dir` this machine has, or says it has neither.
pub fn describe(dir: &Path, identity_dir: &Path) -> Result<String> {
    let mut parts = Vec::new();
    if is_set_up(dir) {
        parts.push(describe_hosting(dir)?);
    }
    if IdentityStore::new(identity_dir).is_enrolled() {
        parts.push(describe_connector(identity_dir)?);
    }
    if parts.is_empty() {
        bail!(
            "neither folder has anything: {} is not set up to host Chord, and {} holds no connector",
            dir.display(),
            identity_dir.display()
        );
    }
    Ok(parts.join("\n"))
}

fn describe_hosting(dir: &Path) -> Result<String> {
    let (_, compiled) = compile_as_it_stands(dir, "chord status")?;
    let expiries = Expiries::read(dir, &compiled)?;
    let now = SystemTime::now();
    let renew = with_dir("chord server renew", dir);
    let renewable = |thing: &str, expiry: Expiry| {
        let run = if expiry.is_near(now) {
            format!(", run `{renew}`")
        } else {
            String::new()
        };
        format!("{thing} {}{run}\n", expiry.in_words(now))
    };

    let mut description = authority_line(expiries.authority, now);
    description += &renewable("the relay's certificate", expiries.relay);
    for (name, expiry) in &expiries.connectors {
        match expiry {
            Some(expiry) => {
                description += &renewable(&format!("{name}'s certificate"), *expiry);
            }
            None => {
                let _ = writeln!(
                    description,
                    "{name} was added before certificates were kept; renew reissues it"
                );
            }
        }
    }
    description += &match expiries.signed {
        Some(expiry) => renewable("the signed file", expiry),
        None => "the signed file names no connectors yet\n".to_owned(),
    };
    Ok(description)
}

/// The authority's line. Unlike the rest, renewing does not move its day, so
/// nobody is told to.
pub fn authority_line(authority: Expiry, now: SystemTime) -> String {
    let cannot = if authority.is_near(now) {
        ", and `chord server renew` cannot extend it"
    } else {
        ""
    };
    format!("the authority {}{cannot}\n", authority.in_words(now))
}

fn describe_connector(identity_dir: &Path) -> Result<String> {
    let mut description =
        chord_connector::status::describe(identity_dir).map_err(|reason| anyhow!(reason))?;
    let signed = identity_dir.join(identity_files::SIGNED_PERMISSIONS);
    if signed.is_file()
        && let Some(expiry) = signed_file_expiry(&signed)?
    {
        let now = SystemTime::now();
        let run = if expiry.is_near(now) {
            ", run `chord server renew`"
        } else {
            ""
        };
        let _ = writeln!(
            description,
            "the signed file it runs from {}{run}",
            expiry.in_words(now)
        );
    }
    Ok(description)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use chord_ca::{DEV_CA_LIFETIME, DevPki};
    use chord_common::{RelayName, TrustDomain};
    use chord_connector::join::Joining;

    use super::*;
    use crate::server::{RELAY_NAME, add, init};

    const AN_HOUR: Duration = Duration::from_secs(60 * 60);

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chord-machine-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// A folder `init` set up, with web-1 and db-1 added.
    fn hosting(name: &str) -> PathBuf {
        let dir = scratch(name);
        init(&dir, "relay.example.com").unwrap();
        add(&dir, "web-1").unwrap();
        add(&dir, "db-1").unwrap();
        dir
    }

    fn pki(dir: &Path) -> DevPki {
        DevPki::open(dir, TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()).unwrap()
    }

    /// What `chord connector join` leaves of the file `add` wrote for web-1.
    fn joined(dir: &Path, name: &str) -> PathBuf {
        let text = std::fs::read_to_string(dir.join("connectors/web-1.join")).unwrap();
        let identity_dir = scratch(name);
        Joining::from_text(&text)
            .unwrap()
            .write_into(&identity_dir)
            .unwrap();
        identity_dir
    }

    #[test]
    fn a_hosting_folder_lists_everything_that_can_expire() {
        let dir = hosting("five");
        let said = describe(&dir, &scratch("five-identity")).unwrap();
        let starts: Vec<&str> = said
            .lines()
            .map(|line| line.split(" expires ").next().unwrap())
            .collect();
        assert_eq!(
            starts,
            [
                "the authority",
                "the relay's certificate",
                "web-1's certificate",
                "db-1's certificate",
                "the signed file",
            ],
            "{said}"
        );
        assert!(said.lines().all(|line| line.ends_with(" days)")), "{said}");
    }

    #[test]
    fn a_line_about_to_expire_ends_with_what_to_run() {
        let dir = hosting("near");
        pki(&dir)
            .issue_relay_certificate_lasting(
                &RelayName::parse(RELAY_NAME).unwrap(),
                &["relay.example.com".to_owned()],
                &[],
                AN_HOUR,
            )
            .unwrap();
        let said = describe(&dir, &scratch("near-identity")).unwrap();
        let renew = format!("(0 days), run `chord server renew --dir {}`", dir.display());
        let near: Vec<&str> = said.lines().filter(|line| line.ends_with(&renew)).collect();
        assert_eq!(near.len(), 1, "{said}");
        assert!(near[0].starts_with("the relay's certificate expires "));
    }

    #[test]
    fn what_has_no_day_of_its_own_says_why() {
        let dir = scratch("no-day");
        init(&dir, "relay.example.com").unwrap();
        let elsewhere = scratch("no-day-identity");
        let said = describe(&dir, &elsewhere).unwrap();
        assert!(
            said.ends_with("the signed file names no connectors yet\n"),
            "{said}"
        );

        add(&dir, "web-1").unwrap();
        std::fs::remove_file(connector_certificate(&dir, "web-1")).unwrap();
        let said = describe(&dir, &elsewhere).unwrap();
        assert!(
            said.contains("web-1 was added before certificates were kept; renew reissues it\n"),
            "{said}"
        );
    }

    #[test]
    fn a_connector_says_when_its_certificate_and_its_signed_file_expire() {
        let hosted = hosting("connector");
        let identity_dir = joined(&hosted, "connector-identity");
        let nothing = scratch("connector-no-hosting");
        let said = describe(&nothing, &identity_dir).unwrap();
        assert!(said.starts_with("connector "), "{said}");
        assert!(said.contains("\ncertificate expires "), "{said}");
        assert!(
            said.contains("\nthe signed file it runs from expires "),
            "{said}"
        );
        assert!(!said.contains("chord server renew"), "{said}");

        let (_, compiled) = compile_as_it_stands(&hosted, "chord status").unwrap();
        let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap();
        let sign = |lifetime| {
            let signed =
                chord_ca::sign::sign(&hosted, trust_domain.clone(), &compiled, lifetime).unwrap();
            std::fs::write(
                identity_dir.join(identity_files::SIGNED_PERMISSIONS),
                signed,
            )
            .unwrap();
        };
        sign(AN_HOUR);
        let said = describe(&nothing, &identity_dir).unwrap();
        assert!(
            said.ends_with("(0 days), run `chord server renew`\n"),
            "{said}"
        );
        sign(DEV_CA_LIFETIME);

        // A machine that is both says both, apart.
        let said = describe(&hosted, &identity_dir).unwrap();
        assert!(said.starts_with("the authority expires "), "{said}");
        assert!(said.contains("\n\nconnector "), "{said}");
    }

    #[test]
    fn an_authority_about_to_expire_is_not_one_to_renew() {
        let now = SystemTime::now();
        let line = authority_line(Expiry { at: now + AN_HOUR }, now);
        assert!(line.ends_with("(0 days), and `chord server renew` cannot extend it\n"));
    }

    #[test]
    fn an_empty_machine_says_neither_folder_has_anything() {
        let dir = scratch("empty");
        let identity_dir = scratch("empty-identity");
        let said = describe(&dir, &identity_dir).unwrap_err().to_string();
        assert!(said.starts_with("neither folder has anything"), "{said}");
        for folder in [dir, identity_dir] {
            assert!(said.contains(&folder.display().to_string()), "{said}");
        }
    }
}
