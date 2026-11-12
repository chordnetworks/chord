//! `chord relay`: the relay's subcommand, as the `chord` binary hands it
//! over. Tracing is the caller's: the `chord` binary starts it once for
//! every role.

use std::ffi::OsString;

use anyhow::Result;
use clap::Parser;
use tracing::{error, info};

use crate::config::RelayConfig;
use crate::metrics;
use crate::server::RelayServer;

#[derive(Debug, Parser)]
#[command(
    name = "chord relay",
    about = "Relay packets between Chord overlay nodes"
)]
enum RelayCommand {
    /// Serve connectors until stopped.
    Run(RelayConfig),
}

/// Runs `chord relay` with the words that followed it on the command line.
/// Help and parse errors are printed and end the process, as for any
/// command.
pub async fn run(args: Vec<OsString>) -> Result<()> {
    let RelayCommand::Run(config) =
        RelayCommand::parse_from(std::iter::once(OsString::from("chord relay")).chain(args));

    let config = config.load()?;
    if let Some(listen) = config.metrics_listen {
        // Telemetry failing must never stop traffic, so an endpoint that
        // cannot start is reported and the relay runs on without it.
        match metrics::serve(listen) {
            Ok(()) => info!(%listen, "serving metrics"),
            Err(error) => {
                error!(%listen, %error, "could not serve metrics; continuing without them");
            }
        }
    }

    let server = RelayServer::bind(config).await?;
    server.run().await?;
    Ok(())
}
