//! Knowing when the process has been asked to stop.
//!
//! Two signals mean "stop": the interrupt a terminal sends on Ctrl-C, and the
//! terminate signal that Kubernetes, Docker and systemd send. A program has to
//! listen for the second as deliberately as for the first. The first process
//! in a container is sent no signal it has not asked to handle, so a server
//! that listened only for Ctrl-C would sit through the whole of Kubernetes's
//! grace period and then be killed, having released nothing and said goodbye
//! to nobody.

use tokio::signal::unix::{SignalKind, signal};
use tracing::{info, warn};

/// Resolves when the process is interrupted or told to terminate.
pub async fn requested() {
    let mut terminate = match signal(SignalKind::terminate()) {
        Ok(terminate) => terminate,
        Err(error) => {
            warn!(%error, "cannot listen for the terminate signal; only Ctrl-C will stop this cleanly");
            let _ = tokio::signal::ctrl_c().await;
            info!("shutdown requested");
            return;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate.recv() => {}
    }
    info!("shutdown requested");
}
