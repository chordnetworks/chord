//! Command-line configuration for the connector's subcommands: the flags of
//! `chord connector run` and `chord connector uninstall`.
//!
//! Every flag can also be set by a `CHORD_…` environment variable, so the
//! connector's container image can carry its environment's settings and a
//! `docker run -e` can change one. A flag given on the command line wins.
//!
//! `uninstall` removes what `run` set up on the machine, and needs only to
//! know where its state is and what its network device is called.

use std::path::PathBuf;

use chord_common::enrollment::EnrollmentToken;
use chord_common::{ConfigError, ConnectorId, HttpsEndpoint, HttpsUrl};
use clap::Args;

use crate::enroll::EnrollmentRequest;
use crate::identity_secret::IdentitySecret;
use crate::tls::{ClientIdentity, ClientTls, TlsTrust};

/// `chord connector run`'s flags, before validation.
#[derive(Debug, Args)]
pub struct AgentConfig {
    /// The control gateway, for example `https://control.example`.
    /// It says which relays to use, and renews this connector's certificate.
    #[arg(
        long,
        env = "CHORD_CONTROL_URL",
        required_unless_present = "configuration",
        conflicts_with = "configuration"
    )]
    control_url: Option<HttpsUrl>,

    /// A file `chord ca sign` wrote, to run from instead of a control plane.
    /// It is read once, at start, and nothing renews the certificate, so
    /// issue one that lasts with `chord ca issue connector`.
    #[arg(long, env = "CHORD_CONFIGURATION")]
    configuration: Option<PathBuf>,

    /// Development only: connect to this relay instead of the ones the
    /// control plane assigns. The agent warns on every connection while it
    /// is set.
    #[arg(long, env = "CHORD_RELAY")]
    relay: Option<HttpsUrl>,

    /// Directory holding this connector's identity: its private key, its
    /// certificate and the trust bundle. On Kubernetes this must be a volume
    /// that survives a restart, or the connector loses its identity with it.
    #[arg(long, env = "CHORD_IDENTITY_DIR")]
    identity_dir: PathBuf,

    /// On Kubernetes: a secret, in the pod's own namespace, that keeps a
    /// copy of the identity, so a pod the cluster moves to another node
    /// carries on as the same connector. The pod's service account must be
    /// allowed to read and update it.
    #[arg(long, env = "CHORD_IDENTITY_SECRET")]
    identity_secret: Option<String>,

    /// The connector to enroll as. Used only when the identity directory is
    /// empty, together with the two flags below.
    #[arg(long, env = "CHORD_CONNECTOR", requires_all = ["enrollment_token", "enroll_url"])]
    connector: Option<ConnectorId>,

    /// One-time token the Management API issued for this connector. Prefer
    /// the environment variable, which keeps the token out of shell history
    /// and process listings.
    #[arg(
        long,
        env = "CHORD_ENROLLMENT_TOKEN",
        hide_env_values = true,
        requires = "connector"
    )]
    enrollment_token: Option<String>,

    /// Enrollment endpoint, for example `https://enroll.example`.
    /// Used only when enrolling. It may be given without a connector, as an
    /// agent's image gives it on every run, and is then not used.
    #[arg(long, env = "CHORD_ENROLL_URL")]
    enroll_url: Option<String>,

    /// Name of the TUN interface to create.
    #[arg(long, env = "CHORD_INTERFACE", default_value = "chord0")]
    interface: String,

    /// Trust this PEM CA for Chord's servers instead of the system's root
    /// certificates — for example a development root.
    #[arg(long, env = "CHORD_CA")]
    ca: Option<PathBuf>,
}

/// `chord connector enroll`'s flags: what `run` would enroll with, without
/// joining the network afterwards.
#[derive(Debug, Args)]
pub struct EnrollArgs {
    /// One-time token the Management API issued for this connector. Prefer
    /// the environment variable, which keeps the token out of shell history
    /// and process listings. Without one, `enroll` only says whether this
    /// machine is enrolled already.
    #[arg(
        env = "CHORD_ENROLLMENT_TOKEN",
        hide_env_values = true,
        requires_all = ["connector", "enroll_url"]
    )]
    token: Option<String>,

    /// The connector to enroll as.
    #[arg(long, env = "CHORD_CONNECTOR")]
    connector: Option<ConnectorId>,

    /// Enrollment endpoint, for example `https://enroll.example`.
    #[arg(long, env = "CHORD_ENROLL_URL")]
    enroll_url: Option<String>,

    /// Directory to write this connector's identity into.
    #[arg(long, env = "CHORD_IDENTITY_DIR")]
    identity_dir: PathBuf,

    /// Trust this PEM CA for the enrollment endpoint instead of the system's
    /// root certificates.
    #[arg(long, env = "CHORD_CA")]
    ca: Option<PathBuf>,
}

/// What `enroll` needs: where the identity goes, and how to get one.
#[derive(Debug)]
pub struct EnrollConfig {
    pub identity_dir: PathBuf,
    pub enrollment: Option<EnrollmentRequest>,
}

impl EnrollArgs {
    pub fn resolve(self) -> Result<EnrollConfig, ConfigError> {
        let trust = match self.ca {
            Some(ca) => TlsTrust::CaFile(ca),
            None => TlsTrust::SystemRoots,
        };
        Ok(EnrollConfig {
            enrollment: enrollment_request(self.connector, self.token, self.enroll_url, &trust)?,
            identity_dir: self.identity_dir,
        })
    }
}

/// How to enroll, when all three enrollment flags were given; clap makes
/// sure the token never comes without the other two.
fn enrollment_request(
    connector: Option<ConnectorId>,
    token: Option<String>,
    enroll_url: Option<String>,
    trust: &TlsTrust,
) -> Result<Option<EnrollmentRequest>, ConfigError> {
    match (connector, token, enroll_url) {
        (Some(connector), Some(token), Some(url)) => Ok(Some(EnrollmentRequest {
            endpoint: HttpsEndpoint::parse(&url)?,
            connector,
            token: EnrollmentToken::new(token),
            trust: trust.clone(),
        })),
        _ => Ok(None),
    }
}

/// `chord connector uninstall`'s flags. It runs from the same image as the
/// connector, which may not set a control URL, so it asks for nothing beyond
/// where the connector's state is and what its device is called.
#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Directory holding this connector's identity, and the record of what
    /// it set up on the machine.
    #[arg(long, env = "CHORD_IDENTITY_DIR")]
    identity_dir: PathBuf,

    /// Name of the TUN interface to remove.
    #[arg(long, env = "CHORD_INTERFACE", default_value = "chord0")]
    interface: String,
}

impl UninstallArgs {
    pub fn resolve(self) -> UninstallConfig {
        UninstallConfig {
            identity_dir: self.identity_dir,
            interface_name: self.interface,
        }
    }
}

/// What `uninstall` needs: where the record of what was set up is kept, and
/// the device to remove.
#[derive(Debug, Clone)]
pub struct UninstallConfig {
    pub identity_dir: PathBuf,
    pub interface_name: String,
}

impl AgentConfig {
    /// Validates the flags `run` was given.
    pub fn resolve(self) -> Result<ResolvedAgentConfig, ConfigError> {
        // clap allows exactly one of the two.
        let source = match (self.control_url, self.configuration) {
            (Some(url), _) => ConfigurationSource::ControlPlane(url),
            (None, Some(path)) => ConfigurationSource::SignedFile(path),
            (None, None) => {
                return Err(ConfigError::Invalid {
                    path: "--control-url".to_owned(),
                    reason: "is required unless --configuration is given".to_owned(),
                });
            }
        };
        let trust = match self.ca {
            Some(ca) => TlsTrust::CaFile(ca),
            None => TlsTrust::SystemRoots,
        };

        let enrollment = enrollment_request(
            self.connector,
            self.enrollment_token,
            self.enroll_url,
            &trust,
        )?;

        let identity_secret = self
            .identity_secret
            .as_deref()
            .map(IdentitySecret::new)
            .transpose()
            .map_err(|reason| ConfigError::Invalid {
                path: "--identity-secret".to_owned(),
                reason,
            })?;

        Ok(ResolvedAgentConfig {
            source,
            relay_override: self.relay,
            interface_name: self.interface,
            tls: ClientTls {
                trust,
                identity: ClientIdentity::in_directory(&self.identity_dir),
            },
            identity_dir: self.identity_dir,
            identity_secret,
            enrollment,
        })
    }
}

/// Where this connector's signed document comes from.
#[derive(Debug, Clone)]
pub enum ConfigurationSource {
    /// The control gateway, which sends newer documents as they are made
    /// and renews the certificate.
    ControlPlane(HttpsUrl),
    /// A file `chord ca sign` wrote, read once at start.
    SignedFile(PathBuf),
}

/// Validated configuration the rest of the agent works from.
///
/// Which relays to use, and this connector's network and address in it, are
/// not here: they come in a signed document, from `source`.
#[derive(Debug, Clone)]
pub struct ResolvedAgentConfig {
    pub source: ConfigurationSource,
    /// `--relay`, which wins over the relays the control plane assigns.
    pub relay_override: Option<HttpsUrl>,
    pub interface_name: String,
    /// Whom the agent trusts, and the identity it presents.
    pub tls: ClientTls,
    pub identity_dir: PathBuf,
    /// On Kubernetes, the secret `identity_dir` is restored from and copied
    /// to.
    pub identity_secret: Option<IdentitySecret>,
    /// How to get an identity if `identity_dir` has none. Ignored once the
    /// connector is enrolled.
    pub enrollment: Option<EnrollmentRequest>,
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use clap::CommandFactory;

    use super::*;

    /// Parses as `chord connector …` does.
    #[derive(Debug, clap::Parser)]
    enum Connector {
        Run(AgentConfig),
        Enroll(EnrollArgs),
        Uninstall(UninstallArgs),
    }

    fn run_flags(args: &[&str]) -> Result<AgentConfig, clap::Error> {
        let command_line = ["chord connector", "run"].iter().chain(args);
        match <Connector as clap::Parser>::try_parse_from(command_line)? {
            Connector::Run(config) => Ok(config),
            other => unreachable!("parsed as {other:?}"),
        }
    }

    /// The agent's image sets these, so each must keep its name.
    #[test]
    fn every_flag_can_be_set_from_its_chord_variable() {
        let command = Connector::command();
        let command = command.find_subcommand("run").unwrap();
        let variable = |flag: &str| {
            command
                .get_arguments()
                .find(|argument| argument.get_long() == Some(flag))
                .and_then(|argument| argument.get_env())
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        };
        for (flag, name) in [
            ("control-url", "CHORD_CONTROL_URL"),
            ("relay", "CHORD_RELAY"),
            ("identity-dir", "CHORD_IDENTITY_DIR"),
            ("identity-secret", "CHORD_IDENTITY_SECRET"),
            ("connector", "CHORD_CONNECTOR"),
            ("enrollment-token", "CHORD_ENROLLMENT_TOKEN"),
            ("enroll-url", "CHORD_ENROLL_URL"),
            ("interface", "CHORD_INTERFACE"),
            ("ca", "CHORD_CA"),
        ] {
            assert_eq!(variable(flag).as_deref(), Some(name), "--{flag}");
        }
    }

    /// An image gives the enrollment URL on every run, and a machine that
    /// has enrolled is started again with no connector or token.
    #[test]
    fn an_enrollment_url_alone_is_accepted_and_not_used() {
        let config = run_flags(&[
            "--control-url",
            "https://control.example",
            "--identity-dir",
            "/var/lib/chord/identity",
            "--enroll-url",
            "https://enroll.example",
        ])
        .unwrap()
        .resolve()
        .unwrap();

        assert!(config.enrollment.is_none());
        assert!(
            config.identity_secret.is_none(),
            "only Kubernetes names a secret"
        );
    }

    #[test]
    fn a_secret_for_the_identity_is_named_or_refused() {
        let with = |name: &str| {
            run_flags(&[
                "--control-url",
                "https://control.example",
                "--identity-dir",
                "/var/lib/chord",
                "--identity-secret",
                name,
            ])
            .unwrap()
            .resolve()
        };
        let config = with("chord-connector-app-1-identity").unwrap();
        assert_eq!(
            config
                .identity_secret
                .map(|secret| secret.name().to_owned()),
            Some("chord-connector-app-1-identity".to_owned())
        );
        assert!(with("Not/A/Name").is_err());
    }

    /// `uninstall` runs from the same image as the connector, which may not
    /// set a control URL, and needs nothing beyond where its state is.
    #[test]
    fn uninstall_needs_no_control_url() {
        let parsed = <Connector as clap::Parser>::try_parse_from([
            "chord connector",
            "uninstall",
            "--identity-dir",
            "/var/lib/chord/identity",
        ])
        .unwrap();
        let Connector::Uninstall(uninstall) = parsed else {
            unreachable!("parsed as {parsed:?}");
        };
        assert_eq!(uninstall.resolve().interface_name, "chord0");

        assert!(
            run_flags(&["--identity-dir", "/var/lib/chord"]).is_err(),
            "running still needs a control URL"
        );
    }

    fn enroll_flags(args: &[&str]) -> EnrollConfig {
        let command_line = ["chord connector", "enroll"].iter().chain(args);
        match <Connector as clap::Parser>::try_parse_from(command_line).unwrap() {
            Connector::Enroll(enroll) => enroll.resolve().unwrap(),
            other => unreachable!("parsed as {other:?}"),
        }
    }

    /// `chord connector enroll <token>` takes the token as its argument, as
    /// the command is usually typed, or from the variable the image's
    /// command line uses.
    #[test]
    fn enroll_takes_the_token_as_its_argument() {
        let config = enroll_flags(&[
            "chord_et_secret",
            "--connector",
            "00000000-0000-0000-0000-000000000001",
            "--enroll-url",
            "https://127.0.0.1:8443",
            "--identity-dir",
            "/var/lib/chord/identity",
        ]);
        let request = config.enrollment.unwrap();
        assert_eq!(request.token.expose(), "chord_et_secret");
    }

    #[test]
    fn enroll_without_a_token_only_checks() {
        let config = enroll_flags(&["--identity-dir", "/var/lib/chord/identity"]);
        assert!(config.enrollment.is_none());
    }

    /// One source of configuration or the other, never both.
    #[test]
    fn a_signed_file_replaces_the_control_url() {
        let config = run_flags(&[
            "--configuration",
            "/etc/chord/chord.signed",
            "--identity-dir",
            "/var/lib/chord/identity",
        ])
        .unwrap()
        .resolve()
        .unwrap();
        assert!(matches!(
            config.source,
            ConfigurationSource::SignedFile(ref path) if path == Path::new("/etc/chord/chord.signed")
        ));

        assert!(
            run_flags(&[
                "--configuration",
                "/etc/chord/chord.signed",
                "--control-url",
                "https://control.example",
                "--identity-dir",
                "/var/lib/chord/identity",
            ])
            .is_err(),
            "both at once is refused"
        );
    }
}
