//! Command-line configuration for the connector's subcommands: the flags of
//! `chord connector run`, `join`, `enroll` and `uninstall`.
//!
//! `run` takes its configuration from one of three places: a control plane
//! (`--control-url`), a signed file (`--configuration`), or, given neither,
//! what `chord connector join` left in the identity directory: a signed file
//! from a join file, or where the control plane is from a token.
//!
//! Every flag can also be set by a `CHORD_…` environment variable, so the
//! connector's container image can carry its environment's settings and a
//! `docker run -e` can change one. A flag given on the command line wins.
//!
//! `uninstall` removes what `run` set up on the machine, and needs only to
//! know where its state is and what its network device is called.

use std::path::{Path, PathBuf};

use chord_common::enrollment::EnrollmentToken;
use chord_common::identity::identity_files;
use chord_common::{ConfigError, ConnectorId, HttpsEndpoint, HttpsUrl};
use clap::Args;

use crate::enroll::EnrollmentRequest;
use crate::identity::IdentityStore;
use crate::identity_secret::IdentitySecret;
use crate::join_token::{JoinToken, saved_control_url, saved_mode};
use crate::tls::{ClientIdentity, ClientTls, TlsTrust};

/// Where a connector keeps its identity unless told otherwise: beside the
/// signing machine's own files, if both are on one machine.
pub const DEFAULT_IDENTITY_DIR: &str = "/var/lib/chord/identity";

/// How traffic gets between this machine and the tunnel. Chosen at `join`
/// and never guessed from what the process is allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ConnectorMode {
    /// A network device the kernel routes through, which needs root or a
    /// privileged container.
    #[default]
    Tun,
    /// Packets built in the process itself, which needs no privileges but
    /// cannot pass traffic on to a range behind the connector.
    Proxy,
}

impl std::fmt::Display for ConnectorMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tun => "tun",
            Self::Proxy => "proxy",
        })
    }
}

impl std::str::FromStr for ConnectorMode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "tun" => Ok(Self::Tun),
            "proxy" => Ok(Self::Proxy),
            other => Err(format!("{other:?} is not a mode: expected tun or proxy")),
        }
    }
}

/// `chord connector join`'s flags.
#[derive(Debug, Args)]
pub struct JoinArgs {
    /// The token the Console shows for this connector; or, from someone's
    /// own Chord server, the file `chord server add` wrote, such as
    /// web-1.join, or - to read that file from standard input. A token may
    /// come from the environment instead, which keeps it out of a process
    /// listing.
    #[arg(
        value_name = "FILE_OR_TOKEN",
        env = "CHORD_JOIN_TOKEN",
        hide_env_values = true
    )]
    pub file_or_token: String,

    /// Set up the connector on another machine, from where you sit. Give
    /// what you give ssh to reach it, such as ubuntu@web-1. Chord installs
    /// itself there if it is missing, joins with the token, and starts the
    /// connector as a service that comes back after a reboot. It uses your
    /// own ssh and says what it will do before it does it. The machine needs
    /// Linux with systemd.
    #[arg(
        long,
        value_name = "DESTINATION",
        conflicts_with_all = ["identity_dir", "interface", "identity_secret", "no_start"]
    )]
    pub ssh: Option<String>,

    /// With --ssh: do not ask before changing the machine.
    #[arg(short, long, requires = "ssh")]
    pub yes: bool,

    /// Directory to keep this connector's identity in.
    #[arg(long, env = "CHORD_IDENTITY_DIR", default_value = DEFAULT_IDENTITY_DIR)]
    pub identity_dir: PathBuf,

    /// Name of the TUN interface to create.
    #[arg(long, env = "CHORD_INTERFACE", default_value = "chord0")]
    pub interface: String,

    /// TUN mode creates a network device, and needs root. Proxy mode needs
    /// no privileges, but cannot pass traffic on to a range behind this
    /// connector. Kept beside the identity, so `run` starts it the same way.
    #[arg(long, env = "CHORD_MODE", default_value = "tun")]
    pub mode: ConnectorMode,

    /// On Kubernetes: a secret that keeps a copy of the identity, as for
    /// `run`. Used only when joining with a token.
    #[arg(long, env = "CHORD_IDENTITY_SECRET")]
    pub identity_secret: Option<String>,

    /// Join, then stop instead of running, for a service to start it.
    #[arg(long)]
    pub no_start: bool,
}

/// `chord connector run`'s flags, before validation.
#[derive(Debug, Args)]
pub struct AgentConfig {
    /// The control gateway, for example `https://control.example`.
    /// It says which relays to use, and renews this connector's certificate.
    /// With neither this nor `--configuration`, the connector runs from what
    /// `chord connector join` left in the identity directory.
    #[arg(long, env = "CHORD_CONTROL_URL", conflicts_with = "configuration")]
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
    #[arg(long, env = "CHORD_IDENTITY_DIR", default_value = DEFAULT_IDENTITY_DIR)]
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

    /// TUN mode or proxy mode, as for `join`. When it is not given, the mode
    /// `join` kept beside the identity, and otherwise TUN mode.
    #[arg(long, env = "CHORD_MODE")]
    mode: Option<ConnectorMode>,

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
    #[arg(long, env = "CHORD_IDENTITY_DIR", default_value = DEFAULT_IDENTITY_DIR)]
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
    /// The mode `run` is to run in: the flag, or else what `join` kept.
    pub fn mode(&self) -> ConnectorMode {
        self.mode
            .or_else(|| saved_mode(&self.identity_dir))
            .unwrap_or_default()
    }

    /// Validates the flags `run` was given.
    pub fn resolve(self) -> Result<ResolvedAgentConfig, ConfigError> {
        let mode = self.mode();

        // clap allows at most one of the two. Each source says whom to
        // trust when `--ca` does not.
        let (source, trust_by_default) = match (self.control_url, self.configuration) {
            (Some(url), _) => (
                ConfigurationSource::ControlPlane(url),
                TlsTrust::SystemRoots,
            ),
            (None, Some(path)) => (ConfigurationSource::SignedFile(path), TlsTrust::SystemRoots),
            (None, None) if ResolvedAgentConfig::has_joined(&self.identity_dir) => {
                let mut joined =
                    ResolvedAgentConfig::joined(self.identity_dir, self.interface, mode, self.ca);
                joined.relay_override = self.relay;
                return Ok(joined);
            }
            (None, None) => match saved_control_url(&self.identity_dir) {
                Some(url) => (
                    ConfigurationSource::ControlPlane(url),
                    trust_kept_in(&self.identity_dir),
                ),
                None => {
                    return Err(ConfigError::Invalid {
                        path: self.identity_dir.display().to_string(),
                        reason: "nothing has joined this machine: join it with \
                                 `chord connector join <file or token>`, or give --control-url"
                            .to_owned(),
                    });
                }
            },
        };
        let trust = match self.ca {
            Some(ca) => TlsTrust::CaFile(ca),
            None => trust_by_default,
        };

        let enrollment = enrollment_request(
            self.connector,
            self.enrollment_token,
            self.enroll_url,
            &trust,
        )?;

        let identity_secret = identity_secret_named(self.identity_secret.as_deref())?;

        Ok(ResolvedAgentConfig {
            source,
            relay_override: self.relay,
            interface_name: self.interface,
            mode,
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

/// Whom a connector that joined with a token trusts Chord's servers
/// through: the root the token carried, kept beside the identity, or the
/// system's roots when it carried none.
fn trust_kept_in(identity_dir: &Path) -> TlsTrust {
    let root = identity_dir.join(identity_files::SERVER_ROOT);
    if root.is_file() {
        TlsTrust::CaFile(root)
    } else {
        TlsTrust::SystemRoots
    }
}

fn identity_secret_named(name: Option<&str>) -> Result<Option<IdentitySecret>, ConfigError> {
    name.map(IdentitySecret::new)
        .transpose()
        .map_err(|reason| ConfigError::Invalid {
            path: "--identity-secret".to_owned(),
            reason,
        })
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
    pub mode: ConnectorMode,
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

impl ResolvedAgentConfig {
    /// Whether `chord connector join` left a connector in `identity_dir`:
    /// an identity, and the signed file beside it.
    pub fn has_joined(identity_dir: &Path) -> bool {
        IdentityStore::new(identity_dir).is_enrolled()
            && identity_dir
                .join(identity_files::SIGNED_PERMISSIONS)
                .is_file()
    }

    /// Running from what `join` left in `identity_dir`: the signed file
    /// there, and the root there to trust the relay through, unless `ca`
    /// names another. Nothing enrolls or renews, as with any signed file.
    pub fn joined(
        identity_dir: PathBuf,
        interface_name: String,
        mode: ConnectorMode,
        ca: Option<PathBuf>,
    ) -> Self {
        let trust =
            TlsTrust::CaFile(ca.unwrap_or_else(|| identity_dir.join(identity_files::TRUST_BUNDLE)));
        Self {
            source: ConfigurationSource::SignedFile(
                identity_dir.join(identity_files::SIGNED_PERMISSIONS),
            ),
            relay_override: None,
            interface_name,
            mode,
            tls: ClientTls {
                trust,
                identity: ClientIdentity::in_directory(&identity_dir),
            },
            identity_dir,
            identity_secret: None,
            enrollment: None,
        }
    }

    /// Joining with a token: what `run` is given by the four settings the
    /// token stands for. It enrolls if `identity_dir` holds no identity yet,
    /// then runs from the control plane, which renews its certificate.
    pub fn from_token(
        token: &JoinToken,
        identity_dir: PathBuf,
        interface_name: String,
        mode: ConnectorMode,
        identity_secret: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let trust = token
            .server_root_in(&identity_dir)
            .map_or(TlsTrust::SystemRoots, TlsTrust::CaFile);
        Ok(Self {
            source: ConfigurationSource::ControlPlane(token.control_url.clone()),
            relay_override: None,
            interface_name,
            mode,
            tls: ClientTls {
                trust: trust.clone(),
                identity: ClientIdentity::in_directory(&identity_dir),
            },
            enrollment: Some(EnrollmentRequest {
                endpoint: token.enroll_url.resolve()?,
                connector: token.connector,
                token: token.secret.clone(),
                trust,
            }),
            identity_secret: identity_secret_named(identity_secret)?,
            identity_dir,
        })
    }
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
            ("mode", "CHORD_MODE"),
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
    }

    /// A machine `join` was run on, with the identity directory's files
    /// present. Their contents are not read until the connector starts.
    fn joined_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chord-config-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        IdentityStore::new(&dir)
            .save("KEY", "CERT", "BUNDLE")
            .unwrap();
        std::fs::write(dir.join(identity_files::SIGNED_PERMISSIONS), b"SIGNED").unwrap();
        dir
    }

    /// After `join`, `chord connector run` alone runs from what it left:
    /// the signed file, and the root to trust the relay through.
    #[test]
    fn run_with_no_paths_runs_from_what_join_left() {
        let dir = joined_dir("joined");
        let config = run_flags(&["--identity-dir", dir.to_str().unwrap()])
            .unwrap()
            .resolve()
            .unwrap();
        assert!(matches!(
            config.source,
            ConfigurationSource::SignedFile(ref path) if *path == dir.join("permissions.signed")
        ));
        assert!(matches!(
            config.tls.trust,
            TlsTrust::CaFile(ref path) if *path == dir.join("trust-bundle.pem")
        ));
        assert!(config.enrollment.is_none());
    }

    #[test]
    fn run_with_nothing_joined_says_to_join() {
        let dir = std::env::temp_dir().join(format!("chord-config-{}-empty", std::process::id()));
        let error = run_flags(&["--identity-dir", dir.to_str().unwrap()])
            .unwrap()
            .resolve()
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("chord connector join <file or token>"),
            "{error}"
        );
        assert!(error.contains("--control-url"), "{error}");
    }

    /// A hosted connector always gives its control URL, so what `join` may
    /// have left never changes where its configuration comes from.
    #[test]
    fn a_control_url_wins_over_what_join_left() {
        let dir = joined_dir("hosted");
        let config = run_flags(&[
            "--control-url",
            "https://control.example",
            "--identity-dir",
            dir.to_str().unwrap(),
        ])
        .unwrap()
        .resolve()
        .unwrap();
        assert!(matches!(
            config.source,
            ConfigurationSource::ControlPlane(_)
        ));
        assert!(matches!(config.tls.trust, TlsTrust::SystemRoots));
    }

    /// After `join` with a token, `chord connector run` alone runs from the
    /// control plane it named, trusting the root it carried.
    #[test]
    fn run_with_no_flags_runs_from_what_a_token_join_left() {
        let dir = std::env::temp_dir().join(format!("chord-config-{}-token", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(identity_files::CONTROL_URL),
            "https://control.example:8445\n",
        )
        .unwrap();
        std::fs::write(dir.join(identity_files::SERVER_ROOT), "ROOT").unwrap();
        let config = run_flags(&["--identity-dir", dir.to_str().unwrap()])
            .unwrap()
            .resolve()
            .unwrap();
        assert!(matches!(
            config.source,
            ConfigurationSource::ControlPlane(ref url) if url.to_string() == "https://control.example:8445"
        ));
        assert!(matches!(
            config.tls.trust,
            TlsTrust::CaFile(ref path) if *path == dir.join("server-root.crt")
        ));
        assert!(config.enrollment.is_none());
    }

    #[test]
    fn the_mode_defaults_to_tun_and_proxy_is_accepted() {
        let dir = std::env::temp_dir().join(format!("chord-config-{}-mode", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mode = |extra: &[&str]| {
            let mut args = vec![
                "--control-url",
                "https://control.example",
                "--identity-dir",
                dir.to_str().unwrap(),
            ];
            args.extend_from_slice(extra);
            run_flags(&args).unwrap().resolve().unwrap().mode
        };
        assert_eq!(mode(&[]), ConnectorMode::Tun);
        assert_eq!(mode(&["--mode", "proxy"]), ConnectorMode::Proxy);
        assert!(run_flags(&["--mode", "kernel"]).is_err());
    }

    /// `join` keeps the mode beside the identity, so `run` alone starts the
    /// connector the same way; a mode given to `run` still wins.
    #[test]
    fn run_with_no_flags_runs_in_the_mode_join_kept() {
        let dir = std::env::temp_dir().join(format!("chord-config-{}-kept", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(identity_files::CONTROL_URL),
            "https://control.example\n",
        )
        .unwrap();
        let mode = |extra: &[&str]| {
            let mut args = vec!["--identity-dir", dir.to_str().unwrap()];
            args.extend_from_slice(extra);
            run_flags(&args).unwrap().resolve().unwrap().mode
        };
        assert_eq!(mode(&[]), ConnectorMode::Tun);

        crate::join_token::keep_mode(&dir, ConnectorMode::Proxy).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(identity_files::MODE)).unwrap(),
            "proxy\n"
        );
        assert_eq!(mode(&[]), ConnectorMode::Proxy);
        assert_eq!(mode(&["--mode", "tun"]), ConnectorMode::Tun);
    }

    #[test]
    fn a_token_join_without_a_root_trusts_the_system() {
        let dir = std::env::temp_dir().join(format!("chord-config-{}-public", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(identity_files::CONTROL_URL),
            "https://control.example\n",
        )
        .unwrap();
        let config = run_flags(&["--identity-dir", dir.to_str().unwrap()])
            .unwrap()
            .resolve()
            .unwrap();
        assert!(matches!(
            config.source,
            ConfigurationSource::ControlPlane(_)
        ));
        assert!(matches!(config.tls.trust, TlsTrust::SystemRoots));
    }

    /// A token stands for the four settings `run` enrolls with.
    #[test]
    fn a_token_join_is_run_with_an_enrollment() {
        let json = r#"{"connector":"00000000-0000-4000-8000-00000000000a","name":"web-1","token":"chord_et_0","enroll":"https://127.0.0.1:8443","control":"https://127.0.0.1:8445"}"#;
        let text = format!(
            "{}{}",
            crate::join_token::PREFIX,
            boring::base64::encode_block(json.as_bytes())
        );
        let token = JoinToken::from_text(&text).unwrap();
        let config = ResolvedAgentConfig::from_token(
            &token,
            PathBuf::from("/var/lib/chord/identity"),
            "chord0".to_owned(),
            ConnectorMode::Tun,
            None,
        )
        .unwrap();
        assert!(matches!(
            config.source,
            ConfigurationSource::ControlPlane(ref url) if url.to_string() == "https://127.0.0.1:8445"
        ));
        let enrollment = config.enrollment.unwrap();
        assert_eq!(enrollment.connector, token.connector);
        assert_eq!(enrollment.token.expose(), "chord_et_0");
        assert!(matches!(config.tls.trust, TlsTrust::SystemRoots));
    }

    #[test]
    fn the_identity_directory_defaults_to_var_lib_chord_identity() {
        let config = run_flags(&["--control-url", "https://control.example"])
            .unwrap()
            .resolve()
            .unwrap();
        assert_eq!(config.identity_dir, Path::new("/var/lib/chord/identity"));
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
