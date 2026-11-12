//! The agent's control session: how it hears what it should do, and says
//! what it did.
//!
//! One long-lived session to the control gateway, kept open for as long as
//! the agent runs:
//!
//! ```text
//! dial --control-url        resolved afresh every attempt, every address tried
//! hello  ─►                 who we are, what we run, which configuration we have
//!        ◄─  hello          protocol, server time, the oldest agent supported
//!        ◄─  document       verified and applied by the ConfigurationKeeper
//! ack    ─►                 what we did with it
//!        ◄─  removed        this connector was deleted in Chord
//! observed state ─►         whenever the tunnel or the configuration changes
//! heartbeat ─►              on a timer; liveness only
//! ```
//!
//! Being told the connector was deleted ends the session for good: the node
//! is told, and removes what it set up on the machine (decision 022).
//!
//! When the session ends — the gateway restarts, the network drops — it is
//! dialled again after a backoff with random jitter. Without the jitter, a
//! gateway restart would be followed by the whole fleet reconnecting in the
//! same second, every time.
//!
//! The data path never waits on this. The node forwards packets on whatever
//! configuration is in force, and a control plane that is unreachable for a
//! day changes nothing except that no new configuration arrives.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chord_common::{Backoff, HttpsUrl};
use chord_proto::session::{AgentSession, FromGateway};
use chord_proto::transport::{DialError, dial, jittered};
use chord_proto::v1::{AgentHello, ObservedState, ProtocolVersion};
use chord_proto::version;
use thiserror::Error;
use tokio::sync::watch;
use tonic::Status;
use tracing::{debug, info, warn};

use crate::desired_state::ConfigurationKeeper;
use crate::identity::IdentityStore;
use crate::observed::{SessionFacts, TunnelStatus, observed_state};
use crate::tls::ClientTls;

/// This connector's version, then `+` and the build it came from:
/// `0.1.0+3f9c2ab1c4de`. The gateway compares only the number before the
/// `+` with its minimum; the build part tells builds of one version apart,
/// and is stamped by `build.rs`.
pub const AGENT_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "+",
    env!("CHORD_CONNECTOR_BUILD")
);

/// How long the gateway has to answer a hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// Often enough that a dead session is noticed within a minute or so, rare
/// enough to cost the gateway nothing.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

/// A clock this far from the gateway's is worth a warning. Certificates are
/// checked against the clock, so a badly wrong one ends in refused handshakes.
const CLOCK_SKEW_TOLERANCE_MILLIS: i64 = 30_000;

/// Where the control gateway is, and how to authenticate to it.
#[derive(Debug, Clone)]
pub struct ControlSettings {
    pub url: HttpsUrl,
    pub tls: ClientTls,
    pub identity: IdentityStore,
}

/// Why one session ended.
#[derive(Debug, Error)]
enum SessionEnd {
    #[error(transparent)]
    Dial(#[from] DialError),

    #[error("cannot read this connector's certificate: {0}")]
    Certificate(String),

    #[error("the gateway ended the session: {0}")]
    Ended(Status),

    #[error("the gateway did not answer the hello")]
    NoHello,

    #[error("the gateway speaks protocol {0:?}, which this agent does not")]
    Protocol(Option<ProtocolVersion>),

    #[error("the gateway closed the session")]
    Closed,

    #[error(
        "a configuration was refused because this machine's clock is behind; asking for it again"
    )]
    ClockBehind,

    #[error("this connector was deleted in Chord")]
    Removed,

    /// The node has stopped, so there is nothing left to report on.
    #[error("the agent is stopping")]
    NodeStopped,
}

/// Keeps a control session open for as long as the node runs, or until the
/// gateway says this connector was deleted, which it passes on as `removed`.
pub async fn keep_control_session(
    settings: ControlSettings,
    mut keeper: ConfigurationKeeper,
    mut tunnel: watch::Receiver<TunnelStatus>,
    removed: watch::Sender<bool>,
) {
    let mut backoff = Backoff::new(RECONNECT_INITIAL_DELAY, RECONNECT_MAX_DELAY);
    loop {
        let ended = run_session(&settings, &mut keeper, &mut tunnel, &mut backoff).await;
        match ended {
            SessionEnd::NodeStopped => return,
            SessionEnd::Removed => {
                info!("the control plane says this connector was deleted");
                removed.send_replace(true);
                return;
            }
            _ => {}
        }
        let delay = jittered(backoff.next_delay());
        warn!(reason = %ended, retry_in = ?delay, url = %settings.url, "no control session; forwarding continues on the current configuration");
        tokio::time::sleep(delay).await;
    }
}

/// One session, from dialling to its end.
async fn run_session(
    settings: &ControlSettings,
    keeper: &mut ConfigurationKeeper,
    tunnel: &mut watch::Receiver<TunnelStatus>,
    backoff: &mut Backoff,
) -> SessionEnd {
    let mut channel = match dial(&settings.url, &settings.tls).await {
        Ok(channel) => channel,
        Err(error) => return error.into(),
    };
    let certificate = match settings.identity.certificate() {
        Ok(certificate) => certificate,
        Err(error) => return SessionEnd::Certificate(error),
    };
    let applied = keeper.applied();
    let hello = AgentHello {
        connector_id: certificate.connector.to_string(),
        protocol: Some(version::protocol()),
        agent_version: AGENT_VERSION.to_owned(),
        capabilities: Vec::new(),
        last_applied_generation: applied.map_or(0, |applied| applied.generation),
        last_config_hash: applied.map_or_else(Vec::new, |applied| applied.config_hash.to_vec()),
        certificate_serial: certificate.serial,
    };
    let mut session = match AgentSession::open(&mut channel, hello).await {
        Ok(session) => session,
        Err(status) => return SessionEnd::Ended(status),
    };

    let server_hello = match tokio::time::timeout(HELLO_TIMEOUT, session.next()).await {
        Ok(Ok(Some(FromGateway::Hello(hello)))) => hello,
        Ok(Err(status)) => return SessionEnd::Ended(status),
        Ok(Ok(_)) | Err(_) => return SessionEnd::NoHello,
    };
    if !version::speaks_our_protocol(server_hello.protocol.as_ref()) {
        return SessionEnd::Protocol(server_hello.protocol);
    }
    let mut facts = SessionFacts {
        applied_generation: 0,
        certificate_expires_unix_seconds: 0,
        clock_skew_millis: unix_millis() - server_hello.server_time_unix_millis,
        below_minimum_version: version::is_at_least(
            AGENT_VERSION,
            &server_hello.minimum_supported_agent_version,
        ) == Some(false),
    };
    if facts.below_minimum_version {
        warn!(
            agent_version = AGENT_VERSION,
            minimum = %server_hello.minimum_supported_agent_version,
            "this agent is older than the control plane supports; it gets no new configuration and keeps forwarding on what it has"
        );
    }
    if facts.clock_skew_millis.abs() > CLOCK_SKEW_TOLERANCE_MILLIS {
        warn!(
            skew_millis = facts.clock_skew_millis,
            "this machine's clock disagrees with the control plane's; certificates may be refused"
        );
    }
    backoff.reset();
    info!(url = %settings.url, desired_generation = server_hello.desired_generation, "control session established");

    let mut last_reported = None;
    let mut heartbeat = tokio::time::interval(HEARTBEAT_INTERVAL);
    heartbeat.tick().await;
    loop {
        facts.applied_generation = keeper.applied().map_or(0, |applied| applied.generation);
        facts.certificate_expires_unix_seconds = settings
            .identity
            .certificate()
            .map_or(0, |certificate| certificate.expires_unix_seconds);
        let observed = observed_state(&tunnel.borrow_and_update(), facts);
        if let Err(end) = report_if_changed(&session, observed, &mut last_reported).await {
            return end;
        }

        tokio::select! {
            message = session.next() => match message {
                Ok(Some(FromGateway::Snapshot(document))) => {
                    if let Some(end) = take_document(&session, keeper, &document).await {
                        return end;
                    }
                }
                Ok(Some(FromGateway::Removed)) => return SessionEnd::Removed,
                Ok(Some(FromGateway::Hello(_))) => debug!("ignored a second hello"),
                Ok(Some(FromGateway::Unknown)) => {
                    debug!("ignored a message of a kind this agent does not know");
                }
                Ok(None) => return SessionEnd::Closed,
                Err(status) => return SessionEnd::Ended(status),
            },
            changed = tunnel.changed() => {
                if changed.is_err() {
                    return SessionEnd::NodeStopped;
                }
            }
            _ = heartbeat.tick() => {
                if session.heartbeat().await.is_err() {
                    return SessionEnd::Closed;
                }
            }
        }
    }
}

/// Hands a document to the keeper and acknowledges what it did. `Some` is
/// why the session must end.
async fn take_document(
    session: &AgentSession,
    keeper: &mut ConfigurationKeeper,
    document: &[u8],
) -> Option<SessionEnd> {
    let received = keeper.receive(document);
    if let Some(ack) = received.ack
        && session.acknowledge(ack).await.is_err()
    {
        return Some(SessionEnd::Closed);
    }
    received.clock_behind.then_some(SessionEnd::ClockBehind)
}

/// Sends observed state only when it differs from what was last sent, so the
/// control plane records transitions rather than a stream of repeats.
async fn report_if_changed(
    session: &AgentSession,
    observed: ObservedState,
    last_reported: &mut Option<ObservedState>,
) -> Result<(), SessionEnd> {
    if last_reported.as_ref() == Some(&observed) {
        return Ok(());
    }
    session
        .report(observed.clone())
        .await
        .map_err(|_| SessionEnd::Closed)?;
    *last_reported = Some(observed);
    Ok(())
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
        })
}
