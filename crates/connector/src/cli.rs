//! `chord connector`: the connector's subcommands, as the `chord` binary
//! hands them over.
//!
//! `run` joins this machine to the overlay network and keeps it there;
//! `join` puts it on Chord, from the one file `chord server add` wrote (or
//! that file on standard input) or from the token the Console shows, and
//! then runs unless told not to, or with `--ssh` does all of that on another
//! machine; `enroll` only gets this
//! machine its identity, as `run` would first, and is kept for what already
//! uses it but left out of the help; `uninstall` removes what `run` set up.
//! Tracing is the caller's: the `chord` binary starts it once for every role.

use std::ffi::OsString;
use std::io::Read;
use std::path::Path;

use anyhow::{Result, bail};
use clap::Parser;

use crate::config::{
    AgentConfig, ConnectorMode, DEFAULT_IDENTITY_DIR, EnrollArgs, EnrollConfig, JoinArgs,
    ResolvedAgentConfig, UninstallArgs,
};
use crate::identity::IdentityStore;
use crate::join::{JoinError, Joining, joined_name};
use crate::join_token::{JoinToken, JoinTokenError, keep_mode, saved_mode};
use crate::node::{OverlayNode, ensure_identity, restore_identity};
use crate::over_ssh::{self, CONNECT_WAIT};
use crate::ssh::Remote;

#[derive(Debug, Parser)]
// The version too, so `docker run <image> --version` answers as it did
// before the image ran `chord connector`.
#[command(
    name = "chord connector",
    version = crate::control::AGENT_VERSION,
    about = "Put a machine on Chord, as a connector: this one, or one you can SSH to"
)]
enum ConnectorCommand {
    /// Join this machine to the overlay network through a relay, and stay
    /// joined until stopped.
    Run(AgentConfig),
    /// Put a machine on Chord: this one, or with --ssh one you can SSH to
    ///
    /// Without --ssh, it joins this machine with the token the Console shows, or the
    /// file `chord server add` wrote, then runs as `run` does; from then on,
    /// `run` alone starts it.
    ///
    ///   sudo chord connector join <token>
    ///
    /// With --ssh, it sets up the connector on another machine for you, and
    /// nothing is installed or joined on this one, which can be a Mac.
    ///
    ///   chord connector join <token> --ssh ubuntu@web-1
    #[command(verbatim_doc_comment)]
    Join(JoinArgs),
    /// Trade a one-time token for this connector's identity, as `run` does
    /// the first time, and stop there. `join` does this and more, so it is
    /// not listed; what already uses it goes on working.
    #[command(hide = true)]
    Enroll(EnrollArgs),
    /// Remove what was set up on the machine for this connector: the service
    /// `--ssh` installed, its network device and the routes into it, its
    /// firewall table, and forwarding on each interface it switched
    /// forwarding on for. Its identity is left.
    Uninstall(UninstallArgs),
}

/// Runs `chord connector` with the words that followed it on the command
/// line. Help and parse errors are printed and end the process, as for any
/// command.
pub async fn run(args: Vec<OsString>) -> Result<()> {
    let command = ConnectorCommand::parse_from(
        std::iter::once(OsString::from("chord connector")).chain(args),
    );
    match command {
        ConnectorCommand::Run(config) => {
            refuse_a_device_off_linux(config.mode())?;
            run_until_stopped(config.resolve()?).await
        }
        ConnectorCommand::Join(args) => {
            if args.ssh.is_none() {
                refuse_a_device_off_linux(args.mode)?;
            }
            join(args, std::io::stdin()).await
        }
        ConnectorCommand::Enroll(args) => enroll(args.resolve()?).await,
        ConnectorCommand::Uninstall(args) => {
            // First: a connector still running would set it all up again.
            let service = over_ssh::remove_service(
                Path::new(over_ssh::SERVICE_UNIT_PATH),
                Path::new("systemctl"),
            )?;
            if let Some(line) = service {
                println!("{line}");
            }
            crate::uninstall::uninstall(&args.resolve()).await?;
            Ok(())
        }
    }
}

const ONLY_ON_LINUX: &str = "a connector runs only on Linux, so not on this machine. \
     To set one up on a Linux machine from here, run:\n  \
     chord connector join <token> --ssh user@machine";

/// Refuses a connector that needs a network device where Chord can make none.
/// Called before anything is done: joining would use the token up, and only
/// then fail. Proxy mode needs no device, so it is let through.
fn refuse_a_device_off_linux(mode: ConnectorMode) -> Result<()> {
    if matches!(mode, ConnectorMode::Tun) && !cfg!(target_os = "linux") {
        bail!(ONLY_ON_LINUX)
    }
    Ok(())
}

/// What `join` was given: a file `chord server add` wrote, or a token.
enum Joinable {
    File { from: FileSource, joining: Joining },
    Token(JoinToken),
}

/// Where the file `chord server add` wrote came from.
enum FileSource {
    Path(String),
    /// `-`: piped in, as `chord server add --ssh` sends it, so nothing was
    /// written on this machine that needs deleting.
    StandardInput,
}

/// What `join` is given to read the file from standard input.
const STANDARD_INPUT: &str = "-";

/// `-` is the file on `standard_input`; a path to a file that exists is a
/// file; anything else is read as a token. Neither is refused in a sentence
/// that names both.
fn what_to_join(given: &str, mut standard_input: impl Read) -> Result<Joinable> {
    if given == STANDARD_INPUT {
        let mut text = String::new();
        standard_input
            .read_to_string(&mut text)
            .map_err(|error| anyhow::anyhow!("cannot read standard input: {error}"))?;
        let joining = Joining::from_text(&text)
            .map_err(|error| anyhow::anyhow!("standard input: {error}"))?;
        return Ok(Joinable::File {
            from: FileSource::StandardInput,
            joining,
        });
    }
    if Path::new(given).is_file() {
        let text = std::fs::read_to_string(given)
            .map_err(|error| anyhow::anyhow!("cannot read {given}: {error}"))?;
        let joining =
            Joining::from_text(&text).map_err(|error| anyhow::anyhow!("{given}: {error}"))?;
        return Ok(Joinable::File {
            from: FileSource::Path(given.to_owned()),
            joining,
        });
    }
    match JoinToken::from_text(given) {
        Ok(token) => Ok(Joinable::Token(token)),
        Err(JoinTokenError::NotAToken) => Err(anyhow::anyhow!(
            "{} is neither a file here nor a token: give the file `chord server add` wrote, \
             or the token the Console shows",
            shortened(given)
        )),
        Err(error) => Err(error.into()),
    }
}

/// The start of what was given, so a long paste does not fill the screen.
fn shortened(given: &str) -> String {
    const SHOWN: usize = 40;
    match given.char_indices().nth(SHOWN) {
        Some((end, _)) => format!("{}…", &given[..end]),
        None => given.to_owned(),
    }
}

async fn join(args: JoinArgs, standard_input: impl Read) -> Result<()> {
    let joinable = what_to_join(&args.file_or_token, standard_input)?;
    match (joinable, &args.ssh) {
        (Joinable::File { from, joining }, None) => join_from_file(&from, &joining, args).await,
        (Joinable::Token(token), None) => join_with_token(&token, args).await,
        (Joinable::File { joining, .. }, Some(destination)) => bail!(
            "--ssh joins with a token from the Console, and this is a file from `chord server add`. \
             To set up a connector over ssh on your own Chord server, run this where the server is, \
             in place of `chord server add {name}`:\n  \
             chord server add {name} --ssh {destination}",
            name = joining.name
        ),
        (Joinable::Token(token), Some(destination)) => {
            let said = over_ssh::join_with_token(
                &Remote::new(destination),
                args.file_or_token.trim(),
                &token.name,
                args.mode,
                (!args.yes).then_some(over_ssh::confirmed),
                CONNECT_WAIT,
            )?;
            print!("{said}");
            Ok(())
        }
    }
}

/// Checks the file, keeps what it holds in the identity directory, says so,
/// and runs from there unless `--no-start` says not to. Nothing is written
/// unless the whole file checks out and the directory holds no connector
/// yet, or holds this one with a certificate that ends sooner, which is then
/// replaced.
async fn join_from_file(from: &FileSource, joining: &Joining, args: JoinArgs) -> Result<()> {
    let store = IdentityStore::new(&args.identity_dir);
    let replacing = store.is_enrolled();
    joining.write_into(&args.identity_dir)?;

    let dir = args.identity_dir.display();
    let (name, mode) = if replacing {
        // `--mode` has a default, so it cannot say whether it was given; the
        // mode the connector joined in is the one it keeps.
        let name = joined_name(&store);
        println!("replaced {name}'s certificate, and its signed file, in {dir}.");
        (name, saved_mode(&args.identity_dir).unwrap_or_default())
    } else {
        keep_mode(&args.identity_dir, args.mode)?;
        let name = joining.name.clone();
        let mode = in_mode(args.mode);
        println!("{name} joined from a file{mode}: its private key came in the file.");
        println!("{name} has joined, and is kept in {dir}.");
        (name, args.mode)
    };
    if let FileSource::Path(file) = from {
        println!("Delete {file} now: it holds {name}'s private key.");
    }
    say_how_to_start(&name, &args.identity_dir, mode);
    if args.no_start {
        return Ok(());
    }

    run_until_stopped(ResolvedAgentConfig::joined(
        args.identity_dir,
        args.interface,
        mode,
        None,
    ))
    .await
}

/// Enrolls with the token, unless this machine already is the connector it
/// names, keeps where the control plane is, says so, and runs. A machine
/// that is another connector is refused, with nothing changed.
///
/// A container runs this again on every start, with a token that was used
/// up the first time, so being this connector already is not a mistake.
async fn join_with_token(token: &JoinToken, args: JoinArgs) -> Result<()> {
    let config = ResolvedAgentConfig::from_token(
        token,
        args.identity_dir.clone(),
        args.interface,
        args.mode,
        args.identity_secret.as_deref(),
    )?;
    let store = IdentityStore::new(&args.identity_dir);
    // On Kubernetes the identity may be in its secret, not yet on disk.
    restore_identity(&config, &store).await?;
    let already = store.is_enrolled();
    if already && store.certificate().map_err(anyhow::Error::msg)?.connector != token.connector {
        return Err(JoinError::AlreadyJoined {
            name: joined_name(&store),
        }
        .into());
    }

    let name = &token.name;
    let dir = args.identity_dir.display();
    let mode = in_mode(args.mode);
    println!(
        "{name} is joining with a token{mode}: its private key is made on this machine and never leaves it."
    );
    // Written whether or not it enrolls: a pod moved to another node gets its
    // identity back from its secret, but not the root it trusts Chord through.
    token.write_server_root(&args.identity_dir)?;
    if already {
        println!("{name} has joined this machine already, so the token was not used.");
    } else {
        tokio::select! {
            enrolled = ensure_identity(&args.identity_dir, config.enrollment.as_ref()) => enrolled?,
            () = chord_common::shutdown::requested() => return Ok(()),
        }
        println!("{name} has joined, and is kept in {dir}. The token is now used up.");
    }
    token.keep_beside(&args.identity_dir)?;
    keep_mode(&args.identity_dir, args.mode)?;
    say_how_to_start(name, &args.identity_dir, args.mode);
    if args.no_start {
        return Ok(());
    }

    run_until_stopped(config).await
}

/// What a join's first line adds about the mode: nothing for TUN mode, so
/// its output is what it always was.
fn in_mode(mode: ConnectorMode) -> &'static str {
    match mode {
        ConnectorMode::Tun => "",
        ConnectorMode::Proxy => ", in proxy mode",
    }
}

fn say_how_to_start(name: &str, identity_dir: &Path, mode: ConnectorMode) {
    // Proxy mode runs as an ordinary user; only TUN mode needs root.
    let sudo = match mode {
        ConnectorMode::Tun => "sudo ",
        ConnectorMode::Proxy => "",
    };
    println!();
    println!("From now on, start {name} with:");
    if identity_dir == Path::new(DEFAULT_IDENTITY_DIR) {
        println!("  {sudo}chord connector run");
    } else {
        println!(
            "  {sudo}chord connector run --identity-dir {}",
            identity_dir.display()
        );
    }
    println!();
}

async fn run_until_stopped(config: ResolvedAgentConfig) -> Result<()> {
    // Listening from the start, not only once packets flow. The connector is
    // often the first process in its container, which the kernel sends no
    // signal it has not asked for, so a Ctrl-C or `docker stop` while it was
    // still enrolling, or still reaching a relay, would otherwise be ignored.
    let node = tokio::select! {
        node = OverlayNode::connect(config) => node?,
        () = chord_common::shutdown::requested() => return Ok(()),
    };

    // For the person watching, in the words a set-up with `--ssh` ends with.
    // Said once: a tunnel lost and opened again later is only logged.
    let store = IdentityStore::new(&node.config().identity_dir);
    println!("{} is connected.", joined_name(&store));

    node.run().await?;
    Ok(())
}

async fn enroll(config: EnrollConfig) -> Result<()> {
    let store = IdentityStore::new(&config.identity_dir);
    let already = store.is_enrolled();
    ensure_identity(&config.identity_dir, config.enrollment.as_ref()).await?;
    let connector = store.certificate().map_err(anyhow::Error::msg)?.connector;
    if already {
        println!("already enrolled as connector {connector}");
    } else {
        println!("enrolled as connector {connector}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use clap::CommandFactory;

    use super::*;

    #[test]
    fn help_lists_run_join_and_uninstall_only() {
        let names: Vec<String> = ConnectorCommand::command()
            .get_subcommands()
            .filter(|command| !command.is_hide_set())
            .map(|command| command.get_name().to_owned())
            .collect();
        assert_eq!(names, ["run", "join", "uninstall"]);
        let help = ConnectorCommand::command().render_help().to_string();
        assert!(!help.contains("enroll"), "{help}");
    }

    /// On a Mac nothing is read or written first, so a token is not lost.
    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn a_connector_is_refused_off_linux_before_anything_is_done() {
        for args in [&["run"][..], &["join", "chord_join_x"]] {
            let error = run(args.iter().map(OsString::from).collect())
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), ONLY_ON_LINUX);
        }
        assert!(refuse_a_device_off_linux(ConnectorMode::Proxy).is_ok());
    }

    #[test]
    fn ssh_goes_only_with_what_it_can_carry_out() {
        let parsed = |flags: &[&str]| {
            ConnectorCommand::try_parse_from(
                ["chord connector", "join", "chord_join_x"]
                    .iter()
                    .chain(flags),
            )
        };
        assert!(parsed(&["--ssh", "web-1", "-y", "--mode", "proxy"]).is_ok());
        assert!(parsed(&["--yes"]).is_err());
        assert!(parsed(&["--ssh", "web-1", "--no-start"]).is_err());
        assert!(parsed(&["--ssh", "web-1", "--interface", "chord1"]).is_err());
    }

    /// A file is a self-hosted connector's, which `chord server add --ssh`
    /// sets up; it says so before touching the machine.
    #[tokio::test]
    async fn a_file_over_ssh_says_what_to_run_instead() {
        let ConnectorCommand::Join(args) =
            ConnectorCommand::parse_from(["chord connector", "join", "-", "--ssh", "ubuntu@web-1"])
        else {
            unreachable!("not read as join");
        };
        let error = join(args, join_file_for("web-1").as_bytes())
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.ends_with("chord server add web-1 --ssh ubuntu@web-1"),
            "{error}"
        );
    }

    #[test]
    fn an_existing_file_is_joined_as_a_file() {
        let path =
            std::env::temp_dir().join(format!("chord-cli-{}-web-1.join", std::process::id()));
        std::fs::write(&path, "not a join file").unwrap();
        // A file is read as a file, so what is wrong is said about the file.
        let error = what_to_join(path.to_str().unwrap(), std::io::empty())
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("not a file `chord server add` wrote"),
            "{error}"
        );
    }

    #[test]
    fn anything_else_is_read_as_a_token() {
        let error = what_to_join("chord_join_!!!!", std::io::empty())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("token is damaged"), "{error}");
    }

    #[test]
    fn neither_a_file_nor_a_token_says_so() {
        let error = what_to_join("web-1.jion", std::io::empty())
            .err()
            .unwrap()
            .to_string();
        assert_eq!(
            error,
            "web-1.jion is neither a file here nor a token: give the file `chord server add` \
             wrote, or the token the Console shows"
        );
    }

    /// A folder of its own for each call, as tests run side by side.
    fn scratch(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chord-cli-{}-{name}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// The text `chord server add` would write for `name`, from a PKI of its
    /// own.
    fn join_file_for(name: &str) -> String {
        join_file_lasting(name, Duration::from_secs(60 * 60))
    }

    fn join_file_lasting(name: &str, lifetime: Duration) -> String {
        use chord_ca::{DevPki, DevPkiOptions};
        use chord_common::{ConnectorId, TrustDomain};

        let pki = DevPki::create(
            &scratch(&format!("{name}-pki")),
            &DevPkiOptions {
                trust_domain: TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap(),
                server_names: vec!["localhost".to_owned()],
                server_addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            },
        )
        .unwrap();
        let identity = pki
            .identity_lasting(
                ConnectorId::parse("00000000-0000-4000-8000-00000000000a").unwrap(),
                lifetime,
            )
            .unwrap();
        Joining {
            name: name.to_owned(),
            private_key_pem: identity.private_key_pem,
            certificate_pem: identity.certificate_pem,
            trust_bundle_pem: identity.trust_bundle_pem,
            signed: b"SIGNED".to_vec(),
        }
        .to_text()
    }

    #[test]
    fn a_dash_reads_the_file_from_standard_input() {
        let text = join_file_for("web-1");
        let Joinable::File { from, joining } = what_to_join("-", text.as_bytes()).unwrap() else {
            unreachable!("standard input was not read as a file");
        };
        assert!(matches!(from, FileSource::StandardInput));
        assert_eq!(joining.name, "web-1");

        let error = what_to_join("-", &b"not a join file"[..])
            .err()
            .unwrap()
            .to_string();
        assert!(error.starts_with("standard input: "), "{error}");
    }

    /// `--no-start` joins and returns, leaving what `run` starts from.
    #[tokio::test]
    async fn no_start_joins_and_returns() {
        let dir = scratch("no-start");
        let ConnectorCommand::Join(args) = ConnectorCommand::parse_from([
            "chord connector",
            "join",
            "-",
            "--no-start",
            "--identity-dir",
            dir.to_str().unwrap(),
        ]) else {
            unreachable!("not read as join");
        };
        join(args, join_file_for("web-1").as_bytes()).await.unwrap();

        assert!(ResolvedAgentConfig::has_joined(&dir));
        assert_eq!(
            std::fs::read(dir.join(chord_common::identity::identity_files::SIGNED_PERMISSIONS))
                .unwrap(),
            b"SIGNED"
        );
    }

    /// `--mode` left out reads as TUN mode, which must not change how a
    /// connector in proxy mode runs.
    #[tokio::test]
    async fn joining_again_keeps_the_mode() {
        let dir = scratch("again");
        for (hours, mode) in [(1, &["--mode", "proxy"][..]), (2, &[])] {
            let file = join_file_lasting("web-1", Duration::from_secs(hours * 60 * 60));
            let flags = ["chord connector", "join", "-", "--no-start"];
            let dir = ["--identity-dir", dir.to_str().unwrap()];
            let ConnectorCommand::Join(args) =
                ConnectorCommand::parse_from([&flags[..], &dir[..], mode].concat())
            else {
                unreachable!("not read as join");
            };
            join(args, file.as_bytes()).await.unwrap();
        }
        assert_eq!(saved_mode(&dir), Some(ConnectorMode::Proxy));
    }
}
