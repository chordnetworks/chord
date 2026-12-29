//! `chord connector uninstall`: removing everything the agent set up on the
//! machine, and nothing else.
//!
//! The agent leaves its network device, the routes into it, its firewall
//! table and the forwarding it switched on in place while it restarts, so a
//! restart costs a pause rather than every connection through it. That makes
//! removing a connector a deliberate step, run from the same image as the
//! agent:
//!
//! ```text
//! service       chord-connector stopped and removed, where a set-up with
//!               `--ssh` installed it (`over_ssh.rs`, called before this)
//! forwarding    switched back off on each interface the agent recorded
//!               switching on, and only those: where somebody else had it on,
//!               it stays on
//! firewall      the `chord` table removed
//! device        chord0 removed, and the kernel removes its routes with it
//! ```
//!
//! Forwarding is the part that matters. A device with no agent behind it is
//! inert: whatever is routed into it is dropped, and nothing is exposed. A
//! machine left forwarding between its networks is not.
//!
//! The identity is left where it is; the container's volume holds it, and
//! removing the volume removes it.

use chord_common::TransportError;

use crate::config::UninstallConfig;

/// Removes what the agent set up, and prints one line for each thing it did
/// or found already gone.
#[cfg(target_os = "linux")]
pub async fn uninstall(config: &UninstallConfig) -> Result<(), TransportError> {
    let report = remove_everything(config).await?;
    for line in report {
        println!("{line}");
    }
    Ok(())
}

/// The same removal, said as lines rather than printed: what a connector
/// deleted in Chord does to itself, and logs.
#[cfg(target_os = "linux")]
pub async fn remove_everything(config: &UninstallConfig) -> Result<Vec<String>, TransportError> {
    use crate::fronting::undo_everything;
    use crate::netlink::Netlink;
    use crate::state::StateStore;

    let mut report = undo_everything(&StateStore::beside_identity(&config.identity_dir)).await;
    let netlink = Netlink::connect()?;
    let device = &config.interface_name;
    if netlink.delete_interface(device).await? {
        report.push(format!("device: removed {device} and the routes into it"));
    } else {
        report.push(format!("device: no {device}"));
    }
    Ok(report)
}

#[cfg(not(target_os = "linux"))]
pub async fn remove_everything(_config: &UninstallConfig) -> Result<Vec<String>, TransportError> {
    Err(TransportError::UnsupportedPlatform(
        "removing what a connector set up",
    ))
}

#[cfg(not(target_os = "linux"))]
pub async fn uninstall(_config: &UninstallConfig) -> Result<(), TransportError> {
    Err(TransportError::UnsupportedPlatform(
        "removing what a connector set up",
    ))
}
