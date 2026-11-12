//! The etcd-backed [`ClusterDirectory`], and the only module in the relay that
//! knows etcd exists.
//!
//! etcd holds one key per claimed address, under the customer's network the
//! address is in, and the value names the relay serving it, the session
//! there, and the connector it serves:
//!
//! ```text
//! /chord/v1/addresses/<network id>/100.96.0.3  ->  {"instance":"10.0.0.7:7777","session":3,"connector":"…"}
//! ```
//!
//! The network is part of the key, so the same number claimed in two
//! customers' networks is two keys, and neither claim can meet the other.
//!
//! Three of etcd's features carry the design. **Transactions** make claiming
//! an address safe when two relays race for it, because the compare and the
//! write happen as one indivisible step. **Watches** push every change to us,
//! so each relay keeps a local copy of the whole directory and answering
//! "who owns this address" costs a `HashMap` lookup rather than a round trip.
//! **Leases** tie our keys to a heartbeat, so a relay that is killed outright
//! stops owning addresses shortly afterwards without anyone having to notice
//! and clean up.
//!
//! The awkward case is the one in between: a relay that is cut off from etcd
//! for longer than its lease, and then comes back. Everything it held was
//! deleted while its tunnels carried on working, so other relays can no
//! longer find its nodes — traffic works in one direction and not the other,
//! with every process running and every health check passing. That is what
//! the keepalive task's recovery below exists for.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chord_common::{
    Backoff, ConnectorId, OverlayAddress, OverlayNetworkId, ScopedAddress, SessionId,
};
use etcd_client::{
    Client, Compare, CompareOp, EventType, GetOptions, PutOptions, Txn, TxnOp, TxnOpResponse,
    WatchOptions, WatchStream,
};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

use crate::cluster::{ClaimHolder, ClusterDirectory, ClusterError, InstanceId, LostAddresses};
use crate::config::ClusterConfig;
use crate::metrics::{self, MirrorUpdate, ReclaimOutcome};

/// How much of the lease's lifetime to let pass between heartbeats. A third
/// means two can be lost to a blip before the lease expires.
const KEEPALIVE_FRACTION: u32 = 3;

/// Retry pacing for the two things that have to be rebuilt after etcd goes
/// away: the lease this relay's claims hang from, and the local copy of the
/// directory. Fast enough that a blip costs a moment, slow enough that a long
/// outage does not turn every relay into a hammering client.
const RETRY_INITIAL_DELAY: Duration = Duration::from_millis(250);
const RETRY_MAX_DELAY: Duration = Duration::from_secs(10);

/// What one claim looks like on the wire.
///
/// Neither the session nor the connector is used for routing. The session is
/// what makes releasing safe: a release deletes the key only if the stored
/// value still matches the one this session wrote, so a late cleanup cannot
/// remove a newer claim. The connector is what lets another relay take the
/// claim over when that connector moves there.
#[derive(Debug, Serialize, Deserialize)]
struct Claim {
    instance: InstanceId,
    session: SessionId,
    /// Absent from claims written before relays recorded it. Such a claim
    /// still routes, but nobody can take it over: there is no way to tell
    /// whether the connector asking is the one it was made for.
    #[serde(default)]
    connector: Option<ConnectorId>,
}

impl Claim {
    fn new(instance: InstanceId, holder: ClaimHolder) -> Self {
        Self {
            instance,
            session: holder.session,
            connector: Some(holder.connector),
        }
    }
}

/// Why a claim is being written, which decides whose existing claim it may
/// replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// A connector has just been admitted here. If another relay holds its
    /// address for that same connector, the connector has moved and the
    /// claim comes with it.
    Admitting,
    /// Re-taking claims after a lost lease. Only a record naming this relay
    /// is ours to replace: another relay holding the address, even for the
    /// same connector, means the connector moved while we were cut off, and
    /// taking the claim back would end its new session.
    Recovering,
}

/// A claim this relay holds, and the etcd revision it was written at.
///
/// The revision is how the watch tells a takeover from history: a record
/// naming another relay only means we lost the address if it is newer than
/// our own claim.
#[derive(Debug, Clone, Copy)]
struct HeldClaim {
    holder: ClaimHolder,
    revision: i64,
}

/// Everything the directory and its background tasks both need.
///
/// The tasks outlive any single method call and must be able to act on the
/// directory's behalf — the keepalive task re-takes claims after a lost
/// lease, the watch task rewrites the mirror — so what they share lives here
/// rather than in the struct they would otherwise have to hold. Keeping them
/// off the directory itself is what lets dropping it stop them.
struct Shared {
    /// Which relay this is. Written into every claim, and compared against
    /// when resolving so a relay never forwards a packet to itself.
    instance: InstanceId,

    /// Cloned rather than shared: every etcd call needs `&mut`, and a clone is
    /// a second handle to the same connection rather than a second connection.
    client: Client,

    /// The root, for example `/chord/v1`. Key building appends to it.
    key_prefix: String,

    /// How long a lease survives without a heartbeat. Kept because a lease
    /// that is lost has to be replaced by one just like it.
    lease_ttl_seconds: i64,

    /// etcd's id for the lease our claims hang from.
    ///
    /// Atomic because the keepalive task replaces it when a lease is lost and
    /// regranted, while `claim` reads it to attach new claims to the current
    /// one. Both reach it through a shared reference.
    lease: AtomicI64,

    /// The local copy of the directory, maintained by the watch task.
    ///
    /// `RwLock` because reads happen on every forwarded packet while writes
    /// happen only when a machine joins or leaves somewhere in the cluster.
    /// `std`'s rather than tokio's because the guard is never held across an
    /// `await` — and with `std`'s, the compiler enforces that.
    mirror: RwLock<HashMap<ScopedAddress, InstanceId>>,

    /// What this relay currently holds, and for whom.
    ///
    /// The mirror cannot answer this: it says who owns an address, not which
    /// of our own sessions the claim was made for, and after a lost lease it
    /// says nothing at all — the entries have been deleted. This is the list
    /// the keepalive task re-takes, so without it a recovered relay would
    /// have nothing to recover, and the list the watch checks takeovers
    /// against.
    claims: Mutex<HashMap<ScopedAddress, HeldClaim>>,

    /// Where to report an address we could not re-take. Set once, just after
    /// construction, by whoever assembles the cluster.
    lost: OnceLock<LostAddresses>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `etcd_client::Client` has no `Debug`, so the fields worth seeing
        // are listed by hand.
        f.debug_struct("Shared")
            .field("instance", &self.instance)
            .field("key_prefix", &self.key_prefix)
            .field("lease", &self.lease.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

pub struct EtcdClusterDirectory {
    shared: Arc<Shared>,

    /// The keepalive and watch tasks, held so that dropping this directory
    /// stops them.
    ///
    /// Neither task holds the directory — they share its state rather than
    /// the struct — so without this they would outlive it, and a dropped
    /// directory would go on heartbeating a lease nobody can see. Tying them
    /// to it keeps "this directory is gone" and "this relay has stopped
    /// owning addresses" the same event.
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for EtcdClusterDirectory {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl std::fmt::Debug for EtcdClusterDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtcdClusterDirectory")
            .field("instance", &self.shared.instance)
            .field("key_prefix", &self.shared.key_prefix)
            .field("lease", &self.shared.lease.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl EtcdClusterDirectory {
    /// Connects, takes out a lease, mirrors what etcd already holds, and
    /// starts the tasks that keep both alive.
    ///
    /// Failing here stops the relay starting, and that is deliberate: an
    /// instance that cannot reach the directory cannot safely admit anyone,
    /// because it would hand out addresses another instance may already own.
    pub async fn connect(
        config: &ClusterConfig,
        instance: InstanceId,
    ) -> Result<Arc<Self>, ClusterError> {
        let mut client = Client::connect(&config.etcd_endpoints, None)
            .await
            .map_err(|error| unavailable("connect to etcd", &error))?;

        // The lease comes first: every claim written later attaches to it.
        let granted = client
            .lease_grant(config.lease_ttl_seconds, None)
            .await
            .map_err(|error| unavailable("grant lease", &error))?;

        let shared = Arc::new(Shared {
            instance,
            client,
            key_prefix: config.key_prefix.clone(),
            lease_ttl_seconds: config.lease_ttl_seconds,
            lease: AtomicI64::new(granted.id()),
            mirror: RwLock::new(HashMap::new()),
            claims: Mutex::new(HashMap::new()),
            lost: OnceLock::new(),
        });

        // Filling the mirror before returning matters: the relay starts
        // admitting nodes the moment this call does, and `owner` must already
        // know what the rest of the cluster holds.
        let stream = shared.resynchronise().await?;

        info!(
            %instance,
            endpoints = ?config.etcd_endpoints,
            lease = granted.id(),
            known_addresses = shared.mirror_len(),
            "cluster directory ready"
        );

        // Spawned last, after everything that can fail has succeeded, so no
        // error path leaves a task running against a half-built directory.
        let tasks = vec![
            tokio::spawn(keep_lease_alive(
                Arc::clone(&shared),
                keepalive_interval(config.lease_ttl_seconds),
            )),
            tokio::spawn(follow_directory(Arc::clone(&shared), stream)),
        ];

        Ok(Arc::new(Self { shared, tasks }))
    }
}

impl Shared {
    /// Records a claim in etcd, attached to the current lease, and returns
    /// the revision it was written at.
    ///
    /// Version 0 means the key has never been written, or was written and
    /// deleted: either way nobody holds this address. Testing that and
    /// writing in one transaction is what stops two relays both believing
    /// they won. The `or_else` fetches the existing claim so a rejection can
    /// name who actually holds it — or so we can recognise it as one we may
    /// replace.
    async fn write_claim(
        &self,
        address: ScopedAddress,
        holder: ClaimHolder,
        purpose: Purpose,
    ) -> Result<i64, ClusterError> {
        let key = address_key(&self.key_prefix, address);
        let value = encode_claim(&Claim::new(self.instance, holder))?;

        let transaction = Txn::new()
            .when([Compare::version(key.as_str(), CompareOp::Equal, 0)])
            .and_then([TxnOp::put(
                key.as_str(),
                value.clone(),
                Some(PutOptions::new().with_lease(self.lease.load(Ordering::Relaxed))),
            )])
            .or_else([TxnOp::get(key.as_str(), None)]);

        let response = self
            .client
            .clone()
            .txn(transaction)
            .await
            .map_err(|error| unavailable("claim address", &error))?;

        if response.succeeded() {
            return revision_of(&response);
        }

        // Somebody holds it. The `or_else` branch says who.
        let Some(existing) = existing_claim(&response) else {
            // The key exists but its value is not a claim we can read.
            // Refusing is still right; we just cannot say who holds it.
            return Err(ClusterError::Unavailable(format!(
                "address {address} is held by a record this relay cannot read"
            )));
        };

        // A record naming this relay can outlive the lease we made it under,
        // and the commonest way is an etcd restart: etcd reloads its leases
        // with their TTL running again, so the keepalive we could not send
        // while it was down did not kill the lease after all, and our old
        // keys are still there when we come back with a new one. Treating
        // that as "somebody else has this address" would mean a relay ending
        // its own healthy sessions.
        if existing.owner == self.instance {
            let revision = self.replace_claim(&key, value, address, &existing).await?;
            info!(%address, "took back a claim of ours that outlived its lease");
            return Ok(revision);
        }

        // The connector has moved here and, moving make-before-break, still
        // has its tunnel to the old relay open. The claim is its claim. The
        // old relay sees the record change hands through its watch and ends
        // its session there.
        if purpose == Purpose::Admitting && existing.connector == Some(holder.connector) {
            let revision = self.replace_claim(&key, value, address, &existing).await?;
            info!(
                %address,
                connector = %holder.connector,
                from = %existing.owner,
                "connector moved here; took its claim over from the relay it left"
            );
            return Ok(revision);
        }

        Err(ClusterError::AddressClaimed {
            address,
            owner: existing.owner,
        })
    }

    /// Overwrites a claim we have just read, attached to the current lease.
    ///
    /// The condition is that the record has not changed since that read, so
    /// if another relay writes in the meantime this loses rather than
    /// overwrites — and the caller is told to try again rather than that the
    /// address is taken, because it may well not be.
    async fn replace_claim(
        &self,
        key: &str,
        value: Vec<u8>,
        address: ScopedAddress,
        existing: &ExistingClaim,
    ) -> Result<i64, ClusterError> {
        let transaction = Txn::new()
            .when([Compare::mod_revision(
                key,
                CompareOp::Equal,
                existing.revision,
            )])
            .and_then([TxnOp::put(
                key,
                value,
                Some(PutOptions::new().with_lease(self.lease.load(Ordering::Relaxed))),
            )]);

        let response = self
            .client
            .clone()
            .txn(transaction)
            .await
            .map_err(|error| unavailable("replace claim", &error))?;

        if response.succeeded() {
            return revision_of(&response);
        }
        Err(ClusterError::Unavailable(format!(
            "address {address} changed hands while this relay was taking it"
        )))
    }

    /// Rebuilds the local copy of the directory from scratch and returns a
    /// watch that carries on from exactly where the copy ends.
    ///
    /// etcd numbers every change with a revision that only goes up, and a
    /// read tells you which revision it reflects. Watching from the next one
    /// is what closes the gap between the two calls. Without it, a write
    /// landing in between is lost, and the mirror is quietly wrong about one
    /// address until something else touches that key — a fault that appears
    /// on perhaps one startup in a thousand and looks like "packets to one
    /// machine don't work sometimes".
    ///
    /// Replacing the whole map rather than merging into it is what makes this
    /// safe to call again later: entries that disappeared while we were not
    /// watching go with it. The mirror is a cache of something we can always
    /// re-derive, so throwing it away is never wrong.
    async fn resynchronise(&self) -> Result<WatchStream, ClusterError> {
        let mut client = self.client.clone();
        let prefix = addresses_prefix(&self.key_prefix);

        let snapshot = client
            .get(prefix.as_str(), Some(GetOptions::new().with_prefix()))
            .await
            .map_err(|error| unavailable("read directory snapshot", &error))?;

        let revision = snapshot
            .header()
            .ok_or_else(|| ClusterError::Unavailable("etcd snapshot had no header".to_owned()))?
            .revision();

        let records: Vec<(ScopedAddress, InstanceId, i64)> = snapshot
            .kvs()
            .iter()
            .filter_map(|kv| {
                let address = address_from_key(&self.key_prefix, kv.key_str().ok()?)?;
                let claim: Claim = serde_json::from_slice(kv.value()).ok()?;
                Some((address, claim.instance, kv.mod_revision()))
            })
            .collect();

        let stream = client
            .watch(
                prefix.as_str(),
                Some(
                    WatchOptions::new()
                        .with_prefix()
                        .with_start_revision(revision + 1),
                ),
            )
            .await
            .map_err(|error| unavailable("watch directory", &error))?;

        if let Ok(mut mirror) = self.mirror.write() {
            *mirror = records
                .iter()
                .map(|(address, owner, _)| (*address, *owner))
                .collect();
            metrics::cluster_mirror_entries(mirror.len());
        }

        // A takeover that happened while the watch was down never arrived as
        // an event, so the snapshot is the only place to notice it.
        for (address, owner, revision) in records {
            self.notice_claim(address, owner, revision);
        }
        Ok(stream)
    }

    /// Takes out a new lease to replace one that has expired.
    async fn regrant_lease(&self) -> Result<i64, ClusterError> {
        let granted = self
            .client
            .clone()
            .lease_grant(self.lease_ttl_seconds, None)
            .await
            .map_err(|error| unavailable("regrant lease", &error))?;
        self.lease.store(granted.id(), Ordering::Relaxed);
        Ok(granted.id())
    }

    /// Writes every address this relay is still serving back into etcd under
    /// the current lease, and reports the ones another relay has taken.
    ///
    /// Most will succeed and nobody will ever have known. A failure means
    /// another relay legitimately owns that address now, and the only honest
    /// response is to stop serving it: the node's agent reconnects and is told
    /// where it lives. This is the one path in the whole design that ends a
    /// working session on purpose, so it is logged as loudly as a log line
    /// allows.
    async fn reclaim_everything(&self) {
        // Scoped so the lock is released before the first `await` below.
        // Holding it across one would not compile, which is the point of
        // using `std`'s lock rather than tokio's.
        let held: Vec<(ScopedAddress, ClaimHolder)> = {
            let Ok(claims) = self.claims.lock() else {
                error!("claim record lock poisoned; this relay cannot re-take its addresses");
                return;
            };
            claims
                .iter()
                .map(|(address, held)| (*address, held.holder))
                .collect()
        };

        for (address, holder) in held {
            let session = holder.session;
            match self.write_claim(address, holder, Purpose::Recovering).await {
                Ok(revision) => {
                    info!(%address, %session, "address re-taken after losing the lease");
                    metrics::cluster_reclaim(ReclaimOutcome::Ok);
                    self.record_claim(address, holder, revision);
                }
                Err(error) => {
                    metrics::cluster_reclaim(ReclaimOutcome::Taken);
                    error!(%address, %session, %error, "another relay now owns this address; ending the session here");
                    self.forget_claim(address, holder);
                    if let Some(lost) = self.lost.get() {
                        lost.report(address);
                    }
                }
            }
        }
    }

    fn record_claim(&self, address: ScopedAddress, holder: ClaimHolder, revision: i64) {
        if let Ok(mut claims) = self.claims.lock() {
            claims.insert(address, HeldClaim { holder, revision });
        }
    }

    /// Forgets a claim, but only if it is still the one this holder made —
    /// the same rule `release` applies to etcd itself, one layer in.
    fn forget_claim(&self, address: ScopedAddress, holder: ClaimHolder) {
        if let Ok(mut claims) = self.claims.lock()
            && claims
                .get(&address)
                .is_some_and(|held| held.holder == holder)
        {
            claims.remove(&address);
        }
    }

    /// Checks a record the directory now shows against what this relay
    /// holds, and reports the address as lost if another relay has taken it
    /// over — normally because its connector moved there.
    ///
    /// Only a record newer than our own claim counts. The watch can still be
    /// delivering a connector's move away after the connector has come
    /// straight back and we have re-taken its address; acting on that old
    /// event would end the session it came back to.
    fn notice_claim(&self, address: ScopedAddress, owner: InstanceId, revision: i64) {
        if owner == self.instance {
            return;
        }
        let taken_over = match self.claims.lock() {
            Ok(mut claims) => {
                let superseded = claims
                    .get(&address)
                    .is_some_and(|held| held.revision < revision);
                if superseded {
                    claims.remove(&address);
                }
                superseded
            }
            Err(_) => false,
        };
        if taken_over {
            info!(%address, %owner, "another relay has taken over this address");
            if let Some(lost) = self.lost.get() {
                lost.report(address);
            }
        }
    }

    fn mirror_len(&self) -> usize {
        self.mirror.read().map_or(0, |mirror| mirror.len())
    }
}

#[async_trait]
impl ClusterDirectory for EtcdClusterDirectory {
    fn instance(&self) -> InstanceId {
        self.shared.instance
    }

    async fn claim(&self, address: ScopedAddress, holder: ClaimHolder) -> Result<(), ClusterError> {
        let revision = self
            .shared
            .write_claim(address, holder, Purpose::Admitting)
            .await?;
        // Recorded only once etcd has agreed, so the list the keepalive task
        // re-takes never contains something this relay does not own.
        self.shared.record_claim(address, holder, revision);
        debug!(%address, session = %holder.session, "address claimed");
        Ok(())
    }

    async fn release(&self, address: ScopedAddress, holder: ClaimHolder) {
        self.shared.forget_claim(address, holder);

        let key = address_key(&self.shared.key_prefix, address);
        let Ok(value) = encode_claim(&Claim::new(self.shared.instance, holder)) else {
            return;
        };
        let session = holder.session;

        // Delete only if the stored value is still the one this session wrote.
        // Without the compare, a session cleaning up late would delete
        // whatever claim now sits at the key, including a newer relay's. This
        // is `OverlayRouter::remove`'s rule, one layer out.
        let transaction = Txn::new()
            .when([Compare::value(key.as_str(), CompareOp::Equal, value)])
            .and_then([TxnOp::delete(key.as_str(), None)]);

        match self.shared.client.clone().txn(transaction).await {
            Ok(response) if response.succeeded() => debug!(%address, %session, "address released"),
            Ok(_) => debug!(%address, %session, "address already belongs to a newer claim"),
            Err(error) => warn!(%address, %error, "could not release address; the lease will"),
        }
    }

    fn owner(&self, address: ScopedAddress) -> Option<InstanceId> {
        // Deliberately never touches the network: this runs for every packet
        // whose destination is not local.
        let mirror = self.shared.mirror.read().ok()?;
        mirror.get(&address).copied()
    }

    fn report_lost_addresses_to(&self, lost: LostAddresses) {
        // Set once, and only by whoever assembled the cluster. A second
        // caller would silently replace the first's reports, so it is refused
        // rather than allowed to quietly win.
        if self.shared.lost.set(lost).is_err() {
            warn!("cluster directory already reports lost addresses somewhere");
        }
    }

    /// Hands the lease back, which deletes every claim on it in one step.
    ///
    /// The lease would expire on its own, so this only shortens the window in
    /// which a restarted relay's addresses cannot be reclaimed elsewhere.
    async fn shutdown(&self) {
        let lease = self.shared.lease.load(Ordering::Relaxed);
        match self.shared.client.clone().lease_revoke(lease).await {
            Ok(_) => info!(lease, "cluster directory claims released"),
            Err(error) => debug!(lease, %error, "could not revoke lease; it will expire"),
        }
    }
}

/// Keeps this relay's claims alive, and puts them back if they are ever lost.
///
/// The heartbeat is the ordinary case and says nothing. Losing the lease is
/// the interesting one: etcd has deleted every claim this relay holds, while
/// its tunnels carry on working and its nodes notice nothing. Other relays
/// can no longer find those nodes, so packets to them are dropped — traffic
/// that works one way and not the other, with nothing obviously broken
/// anywhere. Recovering means taking a new lease and writing every claim
/// back.
async fn keep_lease_alive(shared: Arc<Shared>, interval: Duration) {
    let mut restart = Backoff::new(RETRY_INITIAL_DELAY, RETRY_MAX_DELAY);

    loop {
        let lease = shared.lease.load(Ordering::Relaxed);
        let started = Instant::now();
        let reason = heartbeat_until_lost(&shared, interval).await;
        warn!(
            lease,
            reason, "this relay's claims are gone from the directory; taking them back"
        );
        metrics::cluster_lease_lost();

        take_out_a_new_lease(&shared).await;
        shared.reclaim_everything().await;

        // A keepalive that survived a while and then failed is a blip, and
        // the next one should start immediately. One that fails the instant
        // it starts would otherwise spin here, hammering an etcd that is
        // evidently in no state to answer.
        if started.elapsed() >= interval {
            restart.reset();
        }
        tokio::time::sleep(restart.next_delay()).await;
    }
}

/// Sends keepalives until the lease is gone, and says why it went.
async fn heartbeat_until_lost(shared: &Shared, interval: Duration) -> &'static str {
    let lease = shared.lease.load(Ordering::Relaxed);
    let Ok((mut keeper, mut responses)) = shared.client.clone().lease_keep_alive(lease).await
    else {
        return "the keepalive could not be started";
    };

    loop {
        tokio::time::sleep(interval).await;

        if keeper.keep_alive().await.is_err() {
            return "the keepalive could not be sent";
        }
        match responses.message().await {
            // A zero TTL is etcd saying the lease is already gone.
            Ok(Some(response)) if response.ttl() > 0 => {}
            Ok(Some(_)) => return "the lease expired",
            Ok(None) => return "the keepalive stream ended",
            Err(_) => return "the keepalive failed",
        }
    }
}

/// Retries until it has a lease, because without one this relay cannot own an
/// address and every node it admits from here on would be invisible to the
/// rest of the cluster.
async fn take_out_a_new_lease(shared: &Shared) {
    let mut backoff = Backoff::new(RETRY_INITIAL_DELAY, RETRY_MAX_DELAY);
    loop {
        match shared.regrant_lease().await {
            Ok(lease) => {
                info!(lease, "took out a new lease");
                return;
            }
            Err(error) => {
                warn!(%error, "could not take out a new lease; retrying");
                tokio::time::sleep(backoff.next_delay()).await;
            }
        }
    }
}

/// Applies every change etcd reports to the local copy of the directory, and
/// rebuilds that copy from scratch whenever the watch breaks.
///
/// The snapshot taken during `connect` is a photograph of one moment. Without
/// this, that moment is all this relay would ever know, and every machine that
/// joined or left elsewhere would be invisible to it.
async fn follow_directory(shared: Arc<Shared>, first_stream: WatchStream) {
    let mut stream = first_stream;
    let mut backoff = Backoff::new(RETRY_INITIAL_DELAY, RETRY_MAX_DELAY);

    loop {
        let reason = apply_changes(&shared, &mut stream).await;
        warn!(
            reason,
            "directory watch ended; rebuilding this relay's copy"
        );
        metrics::cluster_watch_restarted();

        // Rebuilding is always safe and always enough: the copy is a cache of
        // something etcd can always be asked for again. That is also the
        // answer to `ErrCompacted`, which is etcd saying the history we would
        // resume from has been discarded — there is nothing to resume, so we
        // start over rather than trying.
        loop {
            tokio::time::sleep(backoff.next_delay()).await;
            match shared.resynchronise().await {
                Ok(fresh) => {
                    info!(
                        known_addresses = shared.mirror_len(),
                        "rebuilt this relay's copy of the directory"
                    );
                    stream = fresh;
                    backoff.reset();
                    break;
                }
                Err(error) => warn!(%error, "could not rebuild the directory copy; retrying"),
            }
        }
    }
}

/// Applies watch events until the stream ends, and says why it ended.
async fn apply_changes(shared: &Shared, stream: &mut WatchStream) -> &'static str {
    loop {
        let message = match stream.message().await {
            Ok(Some(message)) => message,
            Ok(None) => return "etcd closed it",
            Err(_) => return "it failed",
        };

        for event in message.events() {
            // Keys written by something else may share our prefix. Skipping
            // what we cannot read is correct, and this runs on input we do not
            // control, so it must never panic.
            let Some(kv) = event.kv() else { continue };
            let Ok(key) = kv.key_str() else { continue };
            let Some(address) = address_from_key(&shared.key_prefix, key) else {
                continue;
            };

            let Ok(mut mirror) = shared.mirror.write() else {
                return "the mirror lock was poisoned";
            };
            match event.event_type() {
                EventType::Put => {
                    let Ok(claim) = serde_json::from_slice::<Claim>(kv.value()) else {
                        continue;
                    };
                    debug!(%address, instance = %claim.instance, "directory: address claimed");
                    mirror.insert(address, claim.instance);
                    metrics::cluster_mirror_update(MirrorUpdate::Put);
                    shared.notice_claim(address, claim.instance, kv.mod_revision());
                }
                EventType::Delete => {
                    debug!(%address, "directory: address released");
                    mirror.remove(&address);
                    metrics::cluster_mirror_update(MirrorUpdate::Delete);
                }
            }
            metrics::cluster_mirror_entries(mirror.len());
        }
    }
}

/// Everything under here is an address claim. The trailing slash matters: it
/// is what a prefix watch and a prefix read match on.
fn addresses_prefix(key_prefix: &str) -> String {
    format!("{key_prefix}/addresses/")
}

/// The key one address's claim lives at: its network, then its number.
fn address_key(key_prefix: &str, address: ScopedAddress) -> String {
    format!(
        "{}{}/{}",
        addresses_prefix(key_prefix),
        address.network,
        address.address
    )
}

/// The address a key refers to, or `None` if it is not one of ours.
fn address_from_key(key_prefix: &str, key: &str) -> Option<ScopedAddress> {
    let (network, address) = key
        .strip_prefix(&addresses_prefix(key_prefix))?
        .split_once('/')?;
    Some(ScopedAddress {
        network: OverlayNetworkId::parse(network).ok()?,
        address: OverlayAddress::new(address.parse::<Ipv4Addr>().ok()?),
    })
}

/// Encodes a claim for the wire.
///
/// `release` compares the stored bytes against a freshly encoded claim, so
/// this has to produce the same bytes for the same claim every time. Serde
/// emits fields in declaration order, which it does.
fn encode_claim(claim: &Claim) -> Result<Vec<u8>, ClusterError> {
    serde_json::to_vec(claim)
        .map_err(|error| ClusterError::Unavailable(format!("encode claim: {error}")))
}

/// The claim already at a key, read back by the `or_else` branch of a failed
/// claim.
#[derive(Debug)]
struct ExistingClaim {
    owner: InstanceId,
    connector: Option<ConnectorId>,
    /// Which revision the record is at, so a takeover can insist nothing has
    /// changed since it was read.
    revision: i64,
}

fn existing_claim(response: &etcd_client::TxnResponse) -> Option<ExistingClaim> {
    response.op_responses().into_iter().find_map(|op| {
        let TxnOpResponse::Get(get) = op else {
            return None;
        };
        let kv = get.kvs().first()?;
        let claim: Claim = serde_json::from_slice(kv.value()).ok()?;
        Some(ExistingClaim {
            owner: claim.instance,
            connector: claim.connector,
            revision: kv.mod_revision(),
        })
    })
}

/// The revision a successful transaction was committed at, which for a
/// single put is the revision the key now carries.
fn revision_of(response: &etcd_client::TxnResponse) -> Result<i64, ClusterError> {
    response
        .header()
        .map(etcd_client::ResponseHeader::revision)
        .ok_or_else(|| ClusterError::Unavailable("etcd answered a claim with no header".to_owned()))
}

/// Heartbeat at a fraction of the lease's lifetime, and never less than once
/// a second however short the lease.
fn keepalive_interval(lease_ttl_seconds: i64) -> Duration {
    let ttl = u64::try_from(lease_ttl_seconds).unwrap_or(1);
    Duration::from_secs((ttl / u64::from(KEEPALIVE_FRACTION)).max(1))
}

fn unavailable(action: &str, error: &etcd_client::Error) -> ClusterError {
    ClusterError::Unavailable(format!("{action}: {error}"))
}

#[cfg(test)]
mod tests {
    use chord_common::OverlayNetwork;

    use super::*;

    const PREFIX: &str = "/chord/v1";
    const ACME: &str = "5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20";
    const GLOBEX: &str = "6a1f0c4e-2b7d-4e8a-9c3f-5d2e1b0a7c64";

    fn acme() -> OverlayNetwork {
        OverlayNetwork::parse(ACME, "100.96.0.0/20").unwrap()
    }

    /// Another customer, given the very range Acme has.
    fn globex() -> OverlayNetwork {
        OverlayNetwork::parse(GLOBEX, "100.96.0.0/20").unwrap()
    }

    fn address_in(network: OverlayNetwork, last_octet: u8) -> ScopedAddress {
        network.scoped(OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last_octet)))
    }

    /// An address in Acme, where most of these tests take place.
    fn address(last_octet: u8) -> ScopedAddress {
        address_in(acme(), last_octet)
    }

    fn holder(connector: &str, session: u64) -> ClaimHolder {
        ClaimHolder {
            connector: ConnectorId::parse(connector).unwrap(),
            session: SessionId(session),
        }
    }

    fn connector_a(session: u64) -> ClaimHolder {
        holder("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", session)
    }

    fn connector_b(session: u64) -> ClaimHolder {
        holder("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", session)
    }

    #[test]
    fn a_key_round_trips_through_an_address() {
        let key = address_key(PREFIX, address(2));
        assert_eq!(key, format!("/chord/v1/addresses/{ACME}/100.96.0.2"));
        assert_eq!(address_from_key(PREFIX, &key), Some(address(2)));
    }

    #[test]
    fn the_same_number_in_two_networks_is_two_keys() {
        let in_acme = address_key(PREFIX, address_in(acme(), 2));
        let in_globex = address_key(PREFIX, address_in(globex(), 2));

        assert_ne!(in_acme, in_globex);
        assert_eq!(
            address_from_key(PREFIX, &in_globex),
            Some(address_in(globex(), 2))
        );
    }

    #[test]
    fn keys_belonging_to_something_else_are_not_addresses() {
        let not_ours = [
            "/other/thing".to_owned(),
            "/chord/v1/leases/7".to_owned(),
            format!("/chord/v1/addresses/{ACME}/not-an-address"),
            "/chord/v1/addresses/not-a-network/100.96.0.2".to_owned(),
            // A claim from before keys named their network. Nobody can say
            // whose address it was, so it is left to expire with its lease.
            "/chord/v1/addresses/100.96.0.2".to_owned(),
            // A different cluster sharing the same etcd.
            format!("/chord/v2/addresses/{ACME}/100.96.0.2"),
        ];
        for key in not_ours {
            assert_eq!(address_from_key(PREFIX, &key), None, "{key}");
        }
    }

    #[test]
    fn a_claim_encodes_the_same_way_every_time() {
        // `release` compares stored bytes against a re-encoded claim, so this
        // is load-bearing rather than cosmetic.
        let claim = Claim::new(
            InstanceId::new(([10, 0, 0, 7], 7777).into()),
            connector_a(3),
        );
        let encoded = encode_claim(&claim).unwrap();
        assert_eq!(encoded, encode_claim(&claim).unwrap());
        assert_eq!(
            String::from_utf8(encoded).unwrap(),
            r#"{"instance":"10.0.0.7:7777","session":3,"connector":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}"#
        );
    }

    #[test]
    fn a_decoded_claim_names_its_relay_and_connector() {
        let claim: Claim = serde_json::from_str(
            r#"{"instance":"10.0.0.7:7777","session":3,"connector":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}"#,
        )
        .unwrap();
        assert_eq!(
            claim.instance,
            InstanceId::new(([10, 0, 0, 7], 7777).into())
        );
        assert_eq!(claim.session, SessionId(3));
        assert_eq!(claim.connector, Some(connector_a(3).connector));
    }

    /// A claim written by a relay from before claims named their connector
    /// still routes; it just cannot be taken over.
    #[test]
    fn a_claim_without_a_connector_still_decodes() {
        let claim: Claim =
            serde_json::from_str(r#"{"instance":"10.0.0.7:7777","session":3}"#).unwrap();
        assert_eq!(claim.connector, None);
    }

    /// The tests below need a real etcd, so they are ignored by default and
    /// CI stays green without one. To run them:
    ///
    /// ```text
    /// docker run -d -p 2379:2379 --name etcd quay.io/coreos/etcd:v3.5.13 \
    ///   /usr/local/bin/etcd --advertise-client-urls http://0.0.0.0:2379 \
    ///                       --listen-client-urls http://0.0.0.0:2379
    /// cargo test -p chord-relay -- --ignored
    /// ```
    ///
    /// Each run uses its own key prefix, so they neither collide with each
    /// other nor need the store emptied in between.
    fn etcd_config(prefix: &str) -> ClusterConfig {
        ClusterConfig {
            etcd_endpoints: vec!["http://127.0.0.1:2379".to_owned()],
            peer_listen: "0.0.0.0:7777".parse().unwrap(),
            peer_advertise: "127.0.0.1:7777".parse().unwrap(),
            key_prefix: format!("/chord-test/{prefix}"),
            lease_ttl_seconds: 5,
        }
    }

    /// The whole of Phase 1 in one test: two relays against one etcd, a claim
    /// on the first appearing in the second's mirror, and the address freed
    /// again when it is released.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn two_relays_share_one_directory() {
        let relay_one = InstanceId::new(([127, 0, 0, 1], 7777).into());
        let relay_two = InstanceId::new(([127, 0, 0, 1], 7778).into());
        let config = etcd_config("share");

        let first = EtcdClusterDirectory::connect(&config, relay_one)
            .await
            .expect("etcd must be running; see the comment on etcd_config");
        let second = EtcdClusterDirectory::connect(&config, relay_two)
            .await
            .unwrap();

        // Nobody has claimed anything yet.
        assert_eq!(first.owner(address(2)), None);
        assert_eq!(second.owner(address(2)), None);

        first.claim(address(2), connector_a(0)).await.unwrap();

        // The second relay learns about it through its watch, so allow a
        // moment for the event to arrive.
        assert_eq!(
            eventually(|| second.owner(address(2))).await,
            Some(relay_one),
            "a claim on one relay must reach the other's mirror"
        );

        // And the second relay cannot take an address the first holds.
        let error = second.claim(address(2), connector_b(1)).await.unwrap_err();
        assert!(
            matches!(error, ClusterError::AddressClaimed { owner, .. } if owner == relay_one),
            "expected the claim to name relay one, got {error}"
        );

        first.release(address(2), connector_a(0)).await;
        assert!(
            eventually_gone(|| second.owner(address(2))).await,
            "releasing must reach the other relay's mirror too"
        );
        second.claim(address(2), connector_b(1)).await.unwrap();

        first.shutdown().await;
        second.shutdown().await;
    }

    /// Two customers hold the same number, each on a relay of its own. Both
    /// claims stand, and every relay's copy says which relay serves which.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn the_same_number_in_two_networks_is_two_claims() {
        let relay_one = InstanceId::new(([127, 0, 0, 1], 7777).into());
        let relay_two = InstanceId::new(([127, 0, 0, 1], 7778).into());
        let config = etcd_config("two-networks");

        let first = EtcdClusterDirectory::connect(&config, relay_one)
            .await
            .expect("etcd must be running; see the comment on etcd_config");
        let second = EtcdClusterDirectory::connect(&config, relay_two)
            .await
            .unwrap();

        first
            .claim(address_in(acme(), 2), connector_a(0))
            .await
            .unwrap();
        second
            .claim(address_in(globex(), 2), connector_b(0))
            .await
            .expect("another customer's claim on the same number must not be in the way");

        assert_eq!(
            eventually(|| first.owner(address_in(globex(), 2))).await,
            Some(relay_two)
        );
        assert_eq!(
            eventually(|| second.owner(address_in(acme(), 2))).await,
            Some(relay_one)
        );

        first.release(address_in(acme(), 2), connector_a(0)).await;
        assert!(eventually_gone(|| second.owner(address_in(acme(), 2))).await);
        assert_eq!(
            second.owner(address_in(globex(), 2)),
            Some(relay_two),
            "releasing one customer's claim must leave the other's alone"
        );

        first.shutdown().await;
        second.shutdown().await;
    }

    /// A relay that restarts comes back holding nothing, and its nodes
    /// reconnect. Each claim is written again under its own customer's
    /// network, where the rest of the cluster looks for it.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn a_restarted_relay_claims_under_each_network_again() {
        let relay = InstanceId::new(([127, 0, 0, 1], 7777).into());
        let config = etcd_config("restart");
        let both_customers = [
            address_key(&config.key_prefix, address_in(acme(), 2)),
            address_key(&config.key_prefix, address_in(globex(), 2)),
        ];

        let before = EtcdClusterDirectory::connect(&config, relay)
            .await
            .expect("etcd must be running; see the comment on etcd_config");
        before
            .claim(address_in(acme(), 2), connector_a(0))
            .await
            .unwrap();
        before
            .claim(address_in(globex(), 2), connector_b(1))
            .await
            .unwrap();
        assert_eq!(stored_keys(&config).await, both_customers);

        before.shutdown().await;
        drop(before);
        assert!(
            stored_keys(&config).await.is_empty(),
            "a relay that stops takes its claims with it"
        );

        // The new process numbers its sessions from zero again, and its nodes
        // come back in whatever order they reconnect.
        let after = EtcdClusterDirectory::connect(&config, relay).await.unwrap();
        after
            .claim(address_in(globex(), 2), connector_b(0))
            .await
            .unwrap();
        after
            .claim(address_in(acme(), 2), connector_a(1))
            .await
            .unwrap();
        assert_eq!(stored_keys(&config).await, both_customers);

        after.shutdown().await;
    }

    /// A relay that dies without releasing anything stops owning its
    /// addresses once its lease runs out. This is what stops a crashed relay
    /// black-holing an address forever.
    #[tokio::test]
    #[ignore = "needs a local etcd; takes longer than the lease TTL"]
    async fn a_lost_relays_claims_expire_on_their_own() {
        let config = etcd_config("expiry");
        let observer =
            EtcdClusterDirectory::connect(&config, InstanceId::new(([127, 0, 0, 1], 7778).into()))
                .await
                .expect("etcd must be running; see the comment on etcd_config");

        // A relay that claims an address and then vanishes. Dropping it
        // without calling `shutdown` is what a crash looks like: nothing is
        // revoked, and the keepalive task goes with the runtime.
        {
            let doomed = EtcdClusterDirectory::connect(
                &config,
                InstanceId::new(([127, 0, 0, 1], 7779).into()),
            )
            .await
            .unwrap();
            doomed.claim(address(9), connector_a(0)).await.unwrap();
        }

        assert!(
            eventually(|| observer.owner(address(9))).await.is_some(),
            "the claim should be visible before it expires"
        );

        // No keepalive is coming, so etcd drops the key and the watch tells
        // every other relay.
        let ttl = Duration::from_secs(u64::try_from(config.lease_ttl_seconds).unwrap_or(5) + 5);
        let expired = tokio::time::timeout(ttl, async {
            while observer.owner(address(9)).is_some() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        assert!(expired.is_ok(), "a dead relay's claims must expire");

        observer.shutdown().await;
    }

    /// An etcd restart brings the old keys back with their leases running
    /// again, so a relay can meet a claim that names itself, made under a
    /// lease it has already given up on. That is its own claim and its own
    /// node, and it must take it back rather than conclude somebody else has
    /// the address and end a perfectly healthy session.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn a_relay_takes_back_a_claim_that_names_itself() {
        let relay_one = InstanceId::new(([127, 0, 0, 1], 7777).into());
        let config = etcd_config("self-claim");

        let directory = EtcdClusterDirectory::connect(&config, relay_one)
            .await
            .expect("etcd must be running; see the comment on etcd_config");
        directory.claim(address(2), connector_a(0)).await.unwrap();

        // A second lease, as a relay that lost the first one would take out,
        // with the original claim still sitting in etcd.
        let replacement = directory.shared.regrant_lease().await.unwrap();
        directory.claim(address(2), connector_a(0)).await.unwrap();
        assert_eq!(
            directory.shared.lease.load(Ordering::Relaxed),
            replacement,
            "the claim should now hang from the new lease"
        );

        // Another relay's claim is still refused, which is the whole point of
        // the check the takeover sits behind.
        let other =
            EtcdClusterDirectory::connect(&config, InstanceId::new(([127, 0, 0, 1], 7778).into()))
                .await
                .unwrap();
        let error = other.claim(address(2), connector_b(1)).await.unwrap_err();
        assert!(
            matches!(error, ClusterError::AddressClaimed { owner, .. } if owner == relay_one),
            "another relay must still be refused, got {error}"
        );

        directory.shutdown().await;
        other.shutdown().await;
    }

    /// A relay cut off from etcd for longer than its lease loses every claim
    /// it holds, while its tunnels carry on working. When it comes back it
    /// must take those claims straight back, or the rest of the cluster goes
    /// on believing its nodes do not exist.
    ///
    /// Revoking the lease from a second client is what being cut off looks
    /// like from etcd's side, without having to break the network.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn a_relay_takes_its_claims_back_after_losing_its_lease() {
        let relay_one = InstanceId::new(([127, 0, 0, 1], 7777).into());
        let config = etcd_config("lease-loss");

        let directory = EtcdClusterDirectory::connect(&config, relay_one)
            .await
            .expect("etcd must be running; see the comment on etcd_config");
        let observer =
            EtcdClusterDirectory::connect(&config, InstanceId::new(([127, 0, 0, 1], 7778).into()))
                .await
                .unwrap();

        // The same number in two customers' networks, so the claims being
        // put back have to land under the right network each.
        directory.claim(address(2), connector_a(0)).await.unwrap();
        directory
            .claim(address_in(globex(), 2), connector_b(1))
            .await
            .unwrap();
        assert_eq!(
            eventually(|| observer.owner(address(2))).await,
            Some(relay_one)
        );

        let lost_lease = directory.shared.lease.load(Ordering::Relaxed);
        Client::connect(&config.etcd_endpoints, None)
            .await
            .unwrap()
            .lease_revoke(lost_lease)
            .await
            .unwrap();

        // The keepalive notices, takes out a new lease, and writes the claim
        // back under it.
        let recovered = tokio::time::timeout(Duration::from_secs(20), async {
            while directory.shared.lease.load(Ordering::Relaxed) == lost_lease {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(recovered.is_ok(), "a lost lease must be replaced");

        for taken_back in [address(2), address_in(globex(), 2)] {
            assert_eq!(
                eventually(|| observer.owner(taken_back)).await,
                Some(relay_one),
                "the claim must be back, and the rest of the cluster must see it"
            );
        }

        directory.shutdown().await;
        observer.shutdown().await;
    }

    /// The other outcome: while this relay was cut off, another one
    /// legitimately took the address. It cannot have it back, and the session
    /// it is still serving has to end — so the address is reported rather
    /// than silently dropped.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn an_address_taken_while_we_were_away_is_reported_as_lost() {
        let config = etcd_config("lease-loss-contested");
        let directory =
            EtcdClusterDirectory::connect(&config, InstanceId::new(([127, 0, 0, 1], 7777).into()))
                .await
                .expect("etcd must be running; see the comment on etcd_config");
        let newcomer =
            EtcdClusterDirectory::connect(&config, InstanceId::new(([127, 0, 0, 1], 7778).into()))
                .await
                .unwrap();

        let (reports, mut lost) = LostAddresses::channel();
        directory.report_lost_addresses_to(reports);
        directory.claim(address(2), connector_a(0)).await.unwrap();

        // Cut off: the lease goes, and with it the claim.
        let lease = directory.shared.lease.load(Ordering::Relaxed);
        Client::connect(&config.etcd_endpoints, None)
            .await
            .unwrap()
            .lease_revoke(lease)
            .await
            .unwrap();

        // Another relay takes the address before we are back.
        let taken = tokio::time::timeout(Duration::from_secs(10), async {
            while newcomer.claim(address(2), connector_b(1)).await.is_err() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(
            taken.is_ok(),
            "the address must become free once the lease is revoked"
        );

        let reported = tokio::time::timeout(Duration::from_secs(20), lost.recv())
            .await
            .expect("the loss must be reported rather than passed over in silence");
        assert_eq!(reported, Some(address(2)));

        directory.shutdown().await;
        newcomer.shutdown().await;
    }

    /// A connector moving relays: the relay it moved to takes the claim in
    /// one step, the relay it left is told, and that relay's late release
    /// leaves the new claim where it is. A different connector asking for the
    /// same address is still refused.
    #[tokio::test]
    #[ignore = "needs a local etcd; see etcd_config"]
    async fn a_connector_that_moves_relays_takes_its_claim_with_it() {
        let relay_one = InstanceId::new(([127, 0, 0, 1], 7777).into());
        let relay_two = InstanceId::new(([127, 0, 0, 1], 7778).into());
        let config = etcd_config("move");

        let left = EtcdClusterDirectory::connect(&config, relay_one)
            .await
            .expect("etcd must be running; see the comment on etcd_config");
        let joined = EtcdClusterDirectory::connect(&config, relay_two)
            .await
            .unwrap();
        let (reports, mut lost) = LostAddresses::channel();
        left.report_lost_addresses_to(reports);
        left.claim(address(2), connector_a(0)).await.unwrap();

        let error = joined.claim(address(2), connector_b(1)).await.unwrap_err();
        assert!(
            matches!(error, ClusterError::AddressClaimed { owner, .. } if owner == relay_one),
            "another connector must still be refused, got {error}"
        );

        joined.claim(address(2), connector_a(1)).await.unwrap();

        let reported = tokio::time::timeout(Duration::from_secs(5), lost.recv())
            .await
            .expect("the relay the connector left must be told");
        assert_eq!(reported, Some(address(2)));
        assert_eq!(left.owner(address(2)), Some(relay_two));

        left.release(address(2), connector_a(0)).await;
        assert_eq!(
            eventually(|| joined.owner(address(2))).await,
            Some(relay_two),
            "the old relay's late release must not delete the moved claim"
        );

        left.shutdown().await;
        joined.shutdown().await;
    }

    /// Every key under the test's prefix, as etcd holds them, in order.
    async fn stored_keys(config: &ClusterConfig) -> Vec<String> {
        let stored = Client::connect(&config.etcd_endpoints, None)
            .await
            .unwrap()
            .get(
                addresses_prefix(&config.key_prefix),
                Some(GetOptions::new().with_prefix()),
            )
            .await
            .unwrap();
        stored
            .kvs()
            .iter()
            .map(|kv| kv.key_str().unwrap().to_owned())
            .collect()
    }

    /// Watches deliver asynchronously, so a test that has just written
    /// something has to allow a moment for it to come back.
    async fn eventually(mut lookup: impl FnMut() -> Option<InstanceId>) -> Option<InstanceId> {
        for _ in 0..50 {
            if let Some(found) = lookup() {
                return Some(found);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        None
    }

    /// The same wait, for something disappearing rather than arriving.
    async fn eventually_gone(mut lookup: impl FnMut() -> Option<InstanceId>) -> bool {
        for _ in 0..50 {
            if lookup().is_none() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    #[test]
    fn the_heartbeat_fits_several_times_into_the_lease() {
        assert_eq!(keepalive_interval(10), Duration::from_secs(3));
        assert_eq!(keepalive_interval(30), Duration::from_secs(10));
        // Never zero, however short or nonsensical the configured lease.
        assert_eq!(keepalive_interval(1), Duration::from_secs(1));
        assert_eq!(keepalive_interval(0), Duration::from_secs(1));
        assert_eq!(keepalive_interval(-5), Duration::from_secs(1));
    }
}
