//! `chord connector`: the connector's subcommands, as the `chord` binary
//! hands them over.
//!
//! `run` joins this machine to the overlay network and keeps it there;
//! `join` puts it on Chord, from the one file `chord server add` wrote or
//! from the token the Console shows, and then runs; `enroll` only gets this
//! machine its identity, as `run` would first, and is kept for what already
//! uses it but left out of the help; `uninstall` removes what `run` set up.
//! Tracing is the caller's: the `chord` binary starts it once for every role.

use std::ffi::OsString;
use std::path::Path;

use anyhow::Result;
use clap::Parser;

use crate::config::{
    AgentConfig, DEFAULT_IDENTITY_DIR, EnrollArgs, EnrollConfig, JoinArgs, ResolvedAgentConfig,
    UninstallArgs,
};
use crate::identity::IdentityStore;
use crate::join::{JoinError, Joining, joined_name};
use crate::join_token::{JoinToken, JoinTokenError};
use crate::node::{OverlayNode, ensure_identity, restore_identity};

#[derive(Debug, Parser)]
// The version too, so `docker run <image> --version` answers as it did
// before the image ran `chord connector`.
#[command(
    name = "chord connector",
    version = crate::control::AGENT_VERSION,
    about = "Join this machine to a Chord network"
)]
enum ConnectorCommand {
    /// Join this machine to the overlay network through a relay, and stay
    /// joined until stopped.
    Run(AgentConfig),
    /// Put this machine on Chord from the file `chord server add` wrote for
    /// it, or the token the Console shows, then run as `run` does. From then
    /// on, `run` alone starts it.
    Join(JoinArgs),
    /// Trade a one-time token for this connector's identity, as `run` does
    /// the first time, and stop there. `join` does this and more, so it is
    /// not listed; what already uses it goes on working.
    #[command(hide = true)]
    Enroll(EnrollArgs),
    /// Remove what this connector set up on the machine: its network device
    /// and the routes into it, its firewall table, and forwarding on each
    /// interface it switched forwarding on for. Its identity is left.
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
        ConnectorCommand::Run(config) => run_until_stopped(config.resolve()?).await,
        ConnectorCommand::Join(args) => join(args).await,
        ConnectorCommand::Enroll(args) => enroll(args.resolve()?).await,
        ConnectorCommand::Uninstall(args) => {
            crate::uninstall::uninstall(&args.resolve()).await?;
            Ok(())
        }
    }
}

/// What `join` was given: a file `chord server add` wrote, or a token.
enum Joinable {
    File { file: String, joining: Joining },
    Token(JoinToken),
}

/// A path to a file that exists is a file; anything else is read as a
/// token. Neither is refused in a sentence that names both.
fn what_to_join(given: &str) -> Result<Joinable> {
    if Path::new(given).is_file() {
        let text = std::fs::read_to_string(given)
            .map_err(|error| anyhow::anyhow!("cannot read {given}: {error}"))?;
        let joining =
            Joining::from_text(&text).map_err(|error| anyhow::anyhow!("{given}: {error}"))?;
        return Ok(Joinable::File {
            file: given.to_owned(),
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

async fn join(args: JoinArgs) -> Result<()> {
    match what_to_join(&args.file_or_token)? {
        Joinable::File { file, joining } => join_from_file(&file, &joining, args).await,
        Joinable::Token(token) => join_with_token(&token, args).await,
    }
}

/// Checks the file, keeps what it holds in the identity directory, says so,
/// and runs from there. Nothing is written unless the whole file checks out
/// and the directory holds no connector yet.
async fn join_from_file(file: &str, joining: &Joining, args: JoinArgs) -> Result<()> {
    joining.write_into(&args.identity_dir)?;

    let name = &joining.name;
    let dir = args.identity_dir.display();
    println!("{name} joined from a file: its private key came in the file.");
    println!("{name} has joined, and is kept in {dir}.");
    println!("Delete {file} now: it holds {name}'s private key.");
    say_how_to_start(name, &args.identity_dir);

    run_until_stopped(ResolvedAgentConfig::joined(
        args.identity_dir,
        args.interface,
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
    println!(
        "{name} is joining with a token: its private key is made on this machine and never leaves it."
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
    say_how_to_start(name, &args.identity_dir);

    run_until_stopped(config).await
}

fn say_how_to_start(name: &str, identity_dir: &Path) {
    println!();
    println!("From now on, start {name} with:");
    if identity_dir == Path::new(DEFAULT_IDENTITY_DIR) {
        println!("  sudo chord connector run");
    } else {
        println!(
            "  sudo chord connector run --identity-dir {}",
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

    #[test]
    fn an_existing_file_is_joined_as_a_file() {
        let path =
            std::env::temp_dir().join(format!("chord-cli-{}-web-1.join", std::process::id()));
        std::fs::write(&path, "not a join file").unwrap();
        // A file is read as a file, so what is wrong is said about the file.
        let error = what_to_join(path.to_str().unwrap())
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
        let error = what_to_join("chord_join_!!!!").err().unwrap().to_string();
        assert!(error.contains("token is damaged"), "{error}");
    }

    #[test]
    fn neither_a_file_nor_a_token_says_so() {
        let error = what_to_join("web-1.jion").err().unwrap().to_string();
        assert_eq!(
            error,
            "web-1.jion is neither a file here nor a token: give the file `chord server add` \
             wrote, or the token the Console shows"
        );
    }
}
