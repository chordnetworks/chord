//! Proxy mode's ports: a port on the connector that stands for one host and
//! port the connector may reach.
//!
//! ```text
//! application ── TCP ──▶ a listener here ── bytes ──▶ a connection the stack
//!  (port 15432)          (every interface)            opens from the overlay
//!                                                     address to 10.0.5.20:5432
//! ```
//!
//! [`Listeners`] keeps one listener per local port of each [`Port`] in the
//! configuration, and joins each connection accepted there to a connection
//! the user-space stack opens to the port's host. A port permits nothing:
//! what the stack sends passes the connector's own policy check like any
//! other packet, so a port no permission covers is refused at once.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use chord_common::Port;
use smoltcp::iface::SocketHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

use crate::user_space::{SharedStack, SocketState};

/// How much is read from an application at a time, and the most held for a
/// host before reading more.
const CHUNK_BYTES: usize = 16 * 1024;

/// How long to wait after a failed accept before the next. Such a failure
/// (no file descriptors left, say) usually fails again at once.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// The ports a proxy-mode connector listens on, each carried through its
/// stack.
#[derive(Debug)]
pub struct Listeners {
    stack: SharedStack,
    /// Each port in force, with the task listening on each of its local
    /// ports. Ending a task ends the connections it accepted.
    listening: HashMap<Port, Vec<JoinHandle<()>>>,
}

impl Listeners {
    pub fn new(stack: SharedStack) -> Self {
        Self {
            stack,
            listening: HashMap::new(),
        }
    }

    /// Listens on exactly `ports`: stops listening on any not among them,
    /// ending their connections, and starts on any new. A local port that
    /// cannot be listened on is logged, and the rest still are.
    pub async fn follow(&mut self, ports: &[Port]) {
        let wanted: HashSet<&Port> = ports.iter().collect();
        let gone: Vec<Port> = self
            .listening
            .keys()
            .filter(|port| !wanted.contains(port))
            .copied()
            .collect();
        for port in gone {
            let tasks = self.listening.remove(&port).unwrap_or_default();
            for task in &tasks {
                task.abort();
            }
            // Waited for, so a changed port can listen on the same local port
            // at once: a listener is only closed once its task has ended.
            for task in tasks {
                if let Err(error) = task.await
                    && !error.is_cancelled()
                {
                    warn!(%port, %error, "a listener for this port had failed");
                }
            }
            info!(%port, "no longer listening on this port");
        }
        for port in ports {
            if !self.listening.contains_key(port) {
                let tasks = self.listen(*port).await;
                // A port with no local port listened on is left out, so the
                // next configuration change tries it again.
                if !tasks.is_empty() {
                    self.listening.insert(*port, tasks);
                }
            }
        }
    }

    async fn listen(&self, port: Port) -> Vec<JoinHandle<()>> {
        let mut tasks = Vec::new();
        for local_port in port.local().first()..=port.local().last() {
            match TcpListener::bind((Ipv4Addr::UNSPECIFIED, local_port)).await {
                Ok(listener) => tasks.push(tokio::spawn(accept(
                    listener,
                    self.stack.clone(),
                    port,
                    local_port,
                ))),
                Err(error) => {
                    warn!(%port, local_port, %error, "cannot listen on this local port");
                }
            }
        }
        if !tasks.is_empty() {
            info!(%port, "listening on this port");
        }
        tasks
    }
}

impl Drop for Listeners {
    /// A task is not ended by dropping its handle, so the listeners would
    /// otherwise outlive the node.
    fn drop(&mut self) {
        for task in self.listening.values().flatten() {
            task.abort();
        }
    }
}

/// Accepts connections on `local_port` of `port`, carrying each to the
/// port's host, until this task is ended.
async fn accept(listener: TcpListener, stack: SharedStack, port: Port, local_port: u16) {
    let Some(host_port) = port.destination_port_for(local_port) else {
        warn!(%port, local_port, "this local port is not one of the port's; not listening on it");
        return;
    };
    let host = SocketAddrV4::new(port.address(), host_port);
    // Dropped with this task, which ends every connection it accepted.
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((application, from)) => {
                    debug!(%from, %port, "accepted a connection");
                    connections.spawn(carry(stack.clone(), application, host));
                }
                Err(error) => {
                    warn!(%port, local_port, %error, "could not accept a connection");
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// Joins `application` to a new connection from the overlay address to
/// `host`, copying bytes both ways until either side has closed.
async fn carry(stack: SharedStack, mut application: TcpStream, host: SocketAddrV4) {
    let handle = match stack.connect(host) {
        Ok(handle) => handle,
        Err(error) => {
            warn!(%host, %error, "could not open a connection to the port's host");
            return;
        }
    };
    let _forget = Forget {
        stack: stack.clone(),
        handle,
    };
    let (mut from_application, mut to_application) = application.split();
    let mut to_host = Vec::new();
    let mut from_host = Vec::new();
    let mut chunk = vec![0; CHUNK_BYTES];
    let mut application_finished = false;
    loop {
        let moved = stack.moved();
        tokio::pin!(moved);
        moved.as_mut().enable();

        let state = stack.pump(handle, &mut from_host, &mut to_host);
        if !from_host.is_empty() {
            if to_application.write_all(&from_host).await.is_err() {
                return;
            }
            from_host.clear();
        }
        match state {
            SocketState::Open => {}
            SocketState::ClosedByPeer => {
                let _ = to_application.shutdown().await;
                return;
            }
            SocketState::Refused => {
                info!(%host, "the connection was refused: no permission covers it, or nothing there accepts it");
                return;
            }
        }
        if application_finished && to_host.is_empty() {
            stack.close(handle);
        }

        tokio::select! {
            read = from_application.read(&mut chunk), if !application_finished && to_host.len() < CHUNK_BYTES => {
                match read {
                    Ok(0) => application_finished = true,
                    Err(error) => {
                        debug!(%host, %error, "the application's connection failed; closing the host's side");
                        application_finished = true;
                    }
                    Ok(read) => to_host.extend_from_slice(&chunk[..read]),
                }
            }
            () = &mut moved => {}
        }
    }
}

/// Removes a connection from the stack however its task ends, including
/// when the task is ended with its port.
struct Forget {
    stack: SharedStack,
    handle: SocketHandle,
}

impl Drop for Forget {
    fn drop(&mut self) {
        self.stack.remove(self.handle);
    }
}

#[cfg(test)]
mod tests {
    use chord_common::{OverlayAddress, PortRange};

    use super::*;
    use crate::user_space::UserSpaceInterface;

    fn stack() -> SharedStack {
        let address = OverlayAddress::new(Ipv4Addr::new(100, 64, 0, 7));
        SharedStack::new(UserSpaceInterface::new(address).unwrap())
    }

    /// A local port nothing is listening on now.
    fn free_local_port() -> u16 {
        std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// Whether `local_port` can be listened on within two seconds.
    ///
    /// Not at once, because another test may be starting a program: until it
    /// runs, the new process holds a copy of every socket this one had open,
    /// closed here or not. The wait blocks the only thread, on purpose, so a
    /// listener whose task had not ended yet would never close.
    fn is_soon_free(local_port: u16) -> bool {
        (0..200).any(|_| {
            let free = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, local_port)).is_ok();
            if !free {
                std::thread::sleep(Duration::from_millis(10));
            }
            free
        })
    }

    #[tokio::test]
    async fn a_port_no_longer_named_stops_listening() {
        let local_port = free_local_port();
        let port = Port::new(
            PortRange::new(local_port, local_port).unwrap(),
            Ipv4Addr::new(10, 0, 5, 20),
            5432,
        )
        .unwrap();
        let mut listeners = Listeners::new(stack());

        listeners.follow(&[port]).await;
        assert!(
            TcpListener::bind((Ipv4Addr::UNSPECIFIED, local_port))
                .await
                .is_err(),
            "the port is listened on"
        );

        listeners.follow(&[]).await;
        assert!(is_soon_free(local_port), "the port is free again");
    }
}
