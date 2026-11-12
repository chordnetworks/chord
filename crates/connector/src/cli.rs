//! `chord connector`: the connector's subcommands, as the `chord` binary
//! hands them over.
//!
//! `run` joins this machine to the overlay network and keeps it there;
//! `enroll` only gets this machine its identity, as `run` would first;
//! `uninstall` removes what `run` set up. Tracing is the caller's: the
//! `chord` binary starts it once for every role.

use std::ffi::OsString;

use anyhow::Result;
use clap::Parser;

use crate::config::{AgentConfig, EnrollArgs, EnrollConfig, UninstallArgs};
use crate::identity::IdentityStore;
use crate::node::{OverlayNode, ensure_identity};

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
    /// Trade a one-time token for this connector's identity, as `run` does
    /// the first time, and stop there.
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
        ConnectorCommand::Run(config) => run_until_stopped(config).await,
        ConnectorCommand::Enroll(args) => enroll(args.resolve()?).await,
        ConnectorCommand::Uninstall(args) => {
            crate::uninstall::uninstall(&args.resolve()).await?;
            Ok(())
        }
    }
}

async fn run_until_stopped(config: AgentConfig) -> Result<()> {
    let config = config.resolve()?;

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
