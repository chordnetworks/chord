//! `chord server`: the one machine that signs and relays, for someone
//! hosting Chord themselves.
//!
//! ```text
//! chord server init --address relay.example.com
//! chord server run
//! chord server add web-1
//! chord server add db-1 --ssh db-1
//! chord server allow web-1 db-1 --tcp 5432
//! chord server port app-1 15432 10.0.5.20:5432
//! chord server renew
//! ```
//!
//! `init` makes, in one folder, everything a relay running from a signed
//! file needs: a certificate authority, the relay's certificate, a
//! permissions file naming the network and no connectors, and that file
//! signed. `run` is `chord relay run` with its paths filled in from the
//! folder. `add` gives a connector an identity and the lowest free address,
//! appends it to the permissions file and signs the file again. `allow`
//! appends a permission, or more ports to one already there, and signs the
//! file again. `port` appends a port for a connector in proxy mode to
//! listen on, and signs the file again. Each is a short sequence over
//! `chord-ca` and `chord-relay` and does nothing those cannot, so the folder is one that `chord ca …
//! --dir` and `chord relay run` read flag for flag, and every check of a
//! permission is the `ca` crate's.
//!
//! `renew` extends whatever is about to expire: the relay's certificate,
//! connectors' certificates, and the signed file, which ends with the
//! certificate that signed it. The authority is the one thing it cannot.
//!
//! The folder is flat: `chord ca init`'s files as they always are, beside a
//! connector's `identity/` when the same machine runs one, and `connectors/`,
//! where `add` writes one file per connector, `<name>.join`, for the person
//! to copy to its machine and join with `chord connector join`, and keeps its
//! certificate, `<name>.crt`, to know when it ends. `permissions.toml` stays
//! the one record of connectors and permissions: `add`, `allow` and `port` append to it, and `allow` otherwise
//! changes only the value of one permission's `ports`, so every other line
//! a person wrote stays as it was.
//!
//! `add --ssh <destination>` does the connector's side too, over the
//! person's own `ssh` (see `ssh.rs`): it joins it on that machine from the
//! file held in memory, so the file is written on neither, and makes it a
//! service. The destination is kept on the connector's entry, so `allow`
//! and `port` then put each new signed file in place there themselves and
//! restart the connector, and `renew` its new certificate; a connector
//! without one is still told what to copy.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use boring::x509::X509;
use chord_ca::permissions::{Compiled, CompiledConnector, PermissionsFile, port_entry, port_range};
use chord_ca::{DEV_CA_LIFETIME, DevPki, DevPkiOptions, pki_files};
use chord_common::identity::identity_files;
use chord_common::{
    ConnectorId, ConnectorPolicy, Grant, GrantProtocol, HttpsUrl, OverlayAddress, OverlayNetwork,
    OverlayNetworkId, Port, PortRange, RelayName, TrustDomain,
};
use chord_connector::config::DEFAULT_IDENTITY_DIR;
use chord_connector::join::Joining;
use chord_identity::Expiry;
use chord_identity::expiry::WARNING_WINDOW;
use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;
use serde::Deserialize;
use uuid::Uuid;

use crate::ssh::{Remote, SERVICE, SERVICE_UNIT_PATH, service_unit, shell_word};
use crate::status::{Expiries, authority_line};

/// Beside the connector's default identity directory, `/var/lib/chord/identity`.
pub const DEFAULT_DIR: &str = "/var/lib/chord";

/// The relay's name in its certificate. Nothing checks it when the relay
/// runs from a signed file; it is the name the quickstart has always used.
pub const RELAY_NAME: &str = "file-1";

/// The quickstart's range, chosen by the owner for A29 with no flag to
/// change it: room for 253 connectors.
const NETWORK_RANGE: &str = "100.96.0.0/24";

const PERMISSIONS_FILE: &str = "permissions.toml";
pub const SIGNED_FILE: &str = "permissions.signed";

/// Where each connector's certificate is kept, and where `add` writes the
/// file it joins with, inside the server's folder.
const CONNECTORS_DIR: &str = "connectors";

/// What the connector logs once its tunnel is up, in `chord-connector`'s
/// `node.rs`: the line a person waits for in its log.
const TUNNEL_UP: &str = "forwarding packets";

/// How long `add --ssh` waits for a connector to connect, and how often it
/// looks.
#[derive(Debug, Clone, Copy)]
struct Wait {
    tries: u32,
    every: Duration,
}

const CONNECT_WAIT: Wait = Wait {
    tries: 30,
    every: Duration::from_secs(2),
};

#[derive(Debug, Parser)]
#[command(
    name = "chord server",
    about = "Host Chord yourself: set up the machine that signs and relays, add connectors, allow one to reach another, and run its relay"
)]
struct ServerCommand {
    /// The folder the certificate authority, the relay's certificate and the
    /// permissions file are kept in.
    #[arg(long, global = true, env = "CHORD_DIR", default_value = DEFAULT_DIR)]
    dir: PathBuf,

    #[command(subcommand)]
    action: Action,
}

#[derive(Debug, Subcommand)]
enum Action {
    /// Set up the folder: a certificate authority, a certificate for the
    /// relay, and a permissions file naming no connectors yet, signed.
    /// A folder already set up is left alone.
    Init {
        /// The name or IP address your connectors dial this machine at, such
        /// as relay.example.com.
        #[arg(long)]
        address: String,
    },

    /// Start the relay from the folder `init` set up.
    Run,

    /// Add a connector: an identity, an address, a block in
    /// permissions.toml, and the file signed again. It says what to copy to
    /// the connector's machine and what to run there.
    Add {
        /// What to call the connector, such as web-1. Permissions name it.
        name: String,
        /// What you give ssh to reach the connector's machine, such as web-1
        /// or admin@192.0.2.20. Chord then joins it there and makes it a
        /// service, over your own ssh, and later puts each new signed file
        /// in place there. The machine needs chord installed already.
        #[arg(long, value_name = "DESTINATION")]
        ssh: Option<String>,
        /// With --ssh: do not ask before changing the machine.
        #[arg(long, requires = "ssh")]
        yes: bool,
    },

    /// Let one connector reach another, one way: the permission added to
    /// permissions.toml and the file signed again. It says which machines
    /// need the new file and what to restart.
    Allow {
        /// The connector that may reach, such as web-1.
        from: String,
        /// The connector it may reach, such as db-1.
        to: String,
        #[command(flatten)]
        protocol: ProtocolFlags,
        /// A range of machines behind the destination connector, such as
        /// 10.0.5.0/24, reached through it in place of the connector itself.
        #[arg(long, value_name = "RANGE")]
        behind: Option<String>,
    },

    /// Give a connector in proxy mode a local port that stands for a host
    /// and port: the port added to permissions.toml and the file signed
    /// again. A port permits nothing; a permission must still cover the
    /// host.
    Port {
        /// The connector that listens, such as app-1.
        connector: String,
        /// The port it listens on, such as 15432, or a run such as 9000-9009.
        local: String,
        /// The host and port it stands for, such as 10.0.5.20:5432. For a
        /// run of ports, the host alone: each port goes to the same port
        /// there.
        #[arg(value_name = "ADDRESS[:PORT]")]
        to: String,
    },

    /// Extend for a year everything that expires within 30 days: the
    /// relay's certificate, connectors' certificates and the signed file. It
    /// says what it did about each, and what to run on which machine.
    Renew,
}

/// Exactly one protocol. TCP and UDP take ports, separated by commas, each
/// one port or a run such as 8000-8099; given none, every port.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct ProtocolFlags {
    /// TCP, on these ports, or on every port when none are given.
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "PORTS")]
    tcp: Option<String>,
    /// UDP, on these ports, or on every port when none are given.
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_name = "PORTS")]
    udp: Option<String>,
    /// Ping.
    #[arg(long)]
    icmp: bool,
    /// Every protocol, on every port.
    #[arg(long)]
    any: bool,
}

impl ProtocolFlags {
    /// The protocol, and the ports as typed, if any were. `--tcp` alone
    /// arrives as an empty value.
    fn requested(&self) -> (GrantProtocol, Option<&str>) {
        fn typed(ports: &str) -> Option<&str> {
            (!ports.is_empty()).then_some(ports)
        }
        match (&self.tcp, &self.udp) {
            (Some(ports), _) => (GrantProtocol::Tcp, typed(ports)),
            (_, Some(ports)) => (GrantProtocol::Udp, typed(ports)),
            _ if self.icmp => (GrantProtocol::Icmp, None),
            _ => (GrantProtocol::Any, None),
        }
    }
}

/// What `allow` was asked for, as typed. Nothing here is checked; the `ca`
/// crate checks it as it reads the file it is written into.
struct NewPermission {
    from: String,
    to: String,
    protocol: GrantProtocol,
    /// Empty for every port.
    ports: Vec<String>,
    behind: Option<String>,
}

impl NewPermission {
    /// The command that asked for it, to be run again after a failure.
    fn command(&self, dir: &Path) -> String {
        let mut words = vec![
            "chord server allow".to_owned(),
            self.from.clone(),
            self.to.clone(),
            format!("--{}", self.protocol),
        ];
        if !self.ports.is_empty() {
            words.push(self.ports.join(","));
        }
        if let Some(range) = &self.behind {
            words.push(format!("--behind {range}"));
        }
        with_dir(&words.join(" "), dir)
    }
}

/// Runs `chord server` with the words that followed it on the command line.
/// Help and parse errors are printed and end the process, as for any
/// command.
pub async fn run(args: Vec<OsString>) -> Result<()> {
    let command =
        ServerCommand::parse_from(std::iter::once(OsString::from("chord server")).chain(args));
    match command.action {
        Action::Init { address } => {
            print!("{}", init(&command.dir, &address)?);
            Ok(())
        }
        Action::Run => run_relay(&command.dir).await,
        Action::Add {
            name,
            ssh: None,
            yes: _,
        } => {
            print!("{}", add(&command.dir, &name)?);
            Ok(())
        }
        Action::Add {
            name,
            ssh: Some(destination),
            yes,
        } => {
            let remote = Remote::new(&destination);
            let asked = if yes {
                None
            } else {
                Some(confirmed as fn() -> Result<bool>)
            };
            print!(
                "{}",
                add_over_ssh(&command.dir, &name, &remote, asked, CONNECT_WAIT)?
            );
            Ok(())
        }
        Action::Allow {
            from,
            to,
            protocol,
            behind,
        } => {
            let (protocol, ports) = protocol.requested();
            let new = NewPermission {
                from,
                to,
                protocol,
                ports: ports.map(split_ports).unwrap_or_default(),
                behind,
            };
            print!("{}", allow(&command.dir, &new, &Remote::new)?);
            Ok(())
        }
        Action::Port {
            connector,
            local,
            to,
        } => {
            print!(
                "{}",
                port(&command.dir, &connector, &local, &to, &Remote::new)?
            );
            Ok(())
        }
        Action::Renew => {
            print!("{}", renew(&command.dir, &Remote::new)?);
            Ok(())
        }
    }
}

/// `5432,8000-8099` as its two parts, each still to be read as a port.
fn split_ports(text: &str) -> Vec<String> {
    text.split(',').map(|part| part.trim().to_owned()).collect()
}

/// Sets up `dir` for a relay connectors dial at `address`, and returns what
/// to tell the person who asked.
pub fn init(dir: &Path, address: &str) -> Result<String> {
    if is_set_up(dir) {
        bail!(
            "{} is already set up to host Chord, so nothing was changed. Start the relay with: {}",
            dir.display(),
            with_dir("chord server run", dir)
        );
    }
    // Checked before anything is written, so a mistyped address leaves no
    // half-made folder that the check above would then refuse.
    let ip = address.parse::<IpAddr>().ok();
    // A relay's URL is `https://host:port`, which has no room for an IPv6
    // address's colons: `https://::1` would read as port 1.
    if matches!(ip, Some(IpAddr::V6(_))) {
        bail!(
            "--address {address} is an IPv6 address, which connectors cannot dial a relay at yet. Give a name or an IPv4 address"
        );
    }
    // Only checked here: `add` reads the URL back from the relay's
    // certificate, which holds exactly this address.
    HttpsUrl::parse(&format!("https://{address}")).with_context(|| {
        format!("--address {address:?} is not a name or IP address connectors can dial")
    })?;
    let (dns_names, addresses) = match ip {
        Some(ip) => (Vec::new(), vec![ip]),
        None => (vec![address.to_owned()], Vec::new()),
    };

    let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
    let pki = DevPki::create(
        dir,
        &DevPkiOptions {
            trust_domain: trust_domain.clone(),
            server_names: vec!["localhost".to_owned()],
            server_addresses: vec![IpAddr::from([127, 0, 0, 1])],
        },
    )
    .with_context(|| format!("make a certificate authority in {}", dir.display()))?;
    pki.issue_relay_certificate(&RelayName::parse(RELAY_NAME)?, &dns_names, &addresses)
        .with_context(|| format!("issue the relay a certificate for {address}"))?;

    let network = OverlayNetworkId::from_uuid(random_uuid("the network's id")?);
    let permissions = permissions_template(dir, network);
    let permissions_path = dir.join(PERMISSIONS_FILE);
    std::fs::write(&permissions_path, &permissions)
        .with_context(|| format!("write {}", permissions_path.display()))?;
    let compiled = PermissionsFile::parse(&permissions)
        .and_then(|file| file.compile())
        .context("check the permissions file just written")?;
    let signed = chord_ca::sign::sign(dir, trust_domain, &compiled, DEV_CA_LIFETIME)
        .context("sign the permissions file")?;
    let signed_path = dir.join(SIGNED_FILE);
    std::fs::write(&signed_path, signed)
        .with_context(|| format!("write {}", signed_path.display()))?;

    Ok(format!(
        "{dir} is ready to host Chord:\n  \
         a certificate authority, so this machine can sign (lasts ten years)\n  \
         a certificate for the relay at {address}\n  \
         addresses for connectors from {NETWORK_RANGE}\n  \
         {PERMISSIONS_FILE}, naming no connectors yet, signed into {SIGNED_FILE} (lasts a year)\n\
         \n\
         Start the relay with:\n  \
         {run}\n",
        dir = dir.display(),
        run = with_dir("chord server run", dir),
    ))
}

/// Starts the relay from the files `init` wrote, until it is asked to stop.
async fn run_relay(dir: &Path) -> Result<()> {
    if !dir.join(pki_files::ROOT_CERT).exists() {
        return Err(not_set_up(dir));
    }
    chord_relay::cli::run(relay_args(dir)?).await
}

/// Adds the connector `name` to the folder `init` set up, and returns what
/// to tell the person who asked.
///
/// Everything that can refuse is checked, and the new file signed in memory,
/// before anything is written, so a refusal changes nothing.
pub fn add(dir: &Path, name: &str) -> Result<String> {
    let file = join_file(dir, name);
    let new = new_connector(dir, name, None)?;
    if file.exists() {
        bail!(
            "{} already exists, so nothing was changed. If an earlier add stopped part way, remove it and run add again.",
            file.display()
        );
    }

    // The connector's file first and the permissions file last, so a
    // failure part way leaves the permissions file as it was, and the file
    // left behind is refused above with what to do.
    write_join_file(dir, &file, &new.joining)?;
    keep_certificate(dir, name, &new.joining)?;
    replace(&dir.join(SIGNED_FILE), &new.signed)?;
    replace(&dir.join(PERMISSIONS_FILE), new.text.as_bytes())?;

    Ok(format!(
        "{added}\
         \n\
         Everything {name} needs to join is in this one file. It holds {name}'s private key, so copy it to {name} only by a way you trust:\n  \
         {file}\n\
         \n\
         The relay admits {name} as soon as the file is signed, so there is nothing to restart. On {name}, wherever you copied the file to:\n  \
         sudo chord connector join {name}.join\n\
         \n\
         Once {name} has joined, delete the file on both machines.\n\
         \n\
         {reaches_nothing}",
        added = added_words(&new),
        reaches_nothing = reaches_nothing(name),
        file = file.display(),
    ))
}

/// A connector ready to add: every refusal checked, its identity issued and
/// the file signed with it, all in memory, with nothing yet written.
struct NewConnector {
    name: String,
    address: OverlayAddress,
    /// `permissions.toml` with the connector appended.
    text: String,
    signed: Vec<u8>,
    joining: Joining,
}

/// The first two lines `add` says, with or without `--ssh`.
fn added_words(new: &NewConnector) -> String {
    format!(
        "{name} is added: it has its own identity, and is at {address} inside Chord.\n\
         {PERMISSIONS_FILE} names it, and is signed again into {SIGNED_FILE} (lasts a year).\n",
        name = new.name,
        address = new.address,
    )
}

fn reaches_nothing(name: &str) -> String {
    format!(
        "{name} can reach nothing, and nothing can reach it, until a permission in {PERMISSIONS_FILE} says so.\n"
    )
}

/// Everything `add` checks, issues and signs before it writes, for the
/// connector `name` reached at `ssh`, if it is.
fn new_connector(dir: &Path, name: &str, ssh: Option<&str>) -> Result<NewConnector> {
    let permissions_path = dir.join(PERMISSIONS_FILE);
    check_set_up(dir)?;
    check_name(name)?;
    let (text, compiled) = compile_as_it_stands(dir, "chord server add")?;
    if compiled
        .connectors
        .iter()
        .any(|connector| connector.name == name)
    {
        bail!(
            "{name} already exists in {}, so nothing was changed.",
            permissions_path.display()
        );
    }
    let used: Vec<OverlayAddress> = compiled
        .connectors
        .iter()
        .map(|connector| connector.address)
        .collect();
    let Some(address) = lowest_free_address(compiled.network, &used) else {
        bail!(
            "every address in {NETWORK_RANGE} a connector may hold is taken, so nothing was changed."
        );
    };

    let relay = relay_url(dir)?;
    let id = ConnectorId::from_uuid(random_uuid("the connector's id")?);
    let added = with_connector(&text, name, id, address, &relay, ssh);
    let added_compiled = PermissionsFile::parse(&added)
        .and_then(|file| file.compile())
        .context("check the permissions file with the connector added")?;
    let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
    let signed = chord_ca::sign::sign(dir, trust_domain.clone(), &added_compiled, DEV_CA_LIFETIME)
        .context("sign the permissions file")?;
    let joining = joining_for(dir, name, id, trust_domain, &signed)?;
    Ok(NewConnector {
        name: name.to_owned(),
        address,
        text: added,
        signed,
        joining,
    })
}

/// Adds the connector `name` as `add` does, then joins it on the machine
/// `remote` reaches and makes it a service there, and returns what to tell
/// the person who asked. `ask`, when given, asks before the machine is
/// changed.
///
/// Its join file is held in memory and streamed to `join` on the machine,
/// so it is written on neither. Until the machine has joined and started
/// the service, a failure puts the permissions file and the signed file
/// back as they were, so the same command can be run again.
fn add_over_ssh(
    dir: &Path,
    name: &str,
    remote: &Remote,
    ask: Option<fn() -> Result<bool>>,
    wait: Wait,
) -> Result<String> {
    let destination = remote.destination();
    let again = with_dir(&format!("chord server add {name} --ssh {destination}"), dir);
    let new = new_connector(dir, name, Some(destination))?;

    let installed = remote
        .run("check chord is installed", "chord version")
        .and_then(|_| remote.run("find chord", "command -v chord"));
    let chord = match installed {
        Ok(path) if !path.trim().is_empty() => path.trim().to_owned(),
        failed => {
            let why = failed
                .err()
                .map(|error| format!("{error:#}\n"))
                .unwrap_or_default();
            bail!(
                "{why}chord must be installed on {destination} before {name} can join there, so nothing was changed. Install it there as the quickstart says, then run {again}"
            );
        }
    };

    println!("{}", what_will_happen(destination, name));
    if let Some(ask) = ask
        && !ask()?
    {
        return Ok("Nothing was changed.\n".to_owned());
    }

    let before = Before::of(dir)?;
    replace(&dir.join(SIGNED_FILE), &new.signed)?;
    replace(&dir.join(PERMISSIONS_FILE), new.text.as_bytes())?;

    let sent = remote.upload(&[
        ("the join file", new.joining.to_text().as_bytes()),
        ("the service's unit", service_unit(&chord).as_bytes()),
    ]);
    let files = match sent {
        Ok(files) => files,
        Err(error) => {
            return Err(before.put_back(
                dir,
                &error,
                &format!("Nothing was changed on {destination}. Run {again} once that is fixed."),
            ));
        }
    };
    // `join -` reads the file on standard input, so it does not tell the
    // person to delete a file this same command removes.
    let script = format!(
        "{chord} connector join - --no-start < \"$1\" \
         && install -m 644 \"$2\" {SERVICE_UNIT_PATH} \
         && systemctl daemon-reload \
         && systemctl enable --now {SERVICE}",
        chord = shell_word(&chord),
    );
    if let Err(error) = remote.as_root(
        &format!("join as {name}, and start it as the {SERVICE} service"),
        &script,
        &files,
    ) {
        return Err(before.put_back(
            dir,
            &error,
            &format!(
                "If {name} joined before the step failed, its identity is in {DEFAULT_IDENTITY_DIR} on {destination}: remove it with sudo rm -r {DEFAULT_IDENTITY_DIR}, then run {again}. Otherwise nothing was changed there; run {again} once that is fixed."
            ),
        ));
    }

    keep_certificate(dir, name, &new.joining)
        .with_context(|| format!("{name} has joined, but its certificate could not be kept"))?;
    let connected = if has_connected(remote, wait) {
        format!("{name} is connected.\n")
    } else {
        format!(
            "{name} is set up and started, but has not connected yet. On {destination}: journalctl -u {SERVICE}\n"
        )
    };
    Ok(format!(
        "{added}\
         \n\
         {name} has joined on {destination}, and runs there as the {SERVICE} service, which starts it again on every boot. Nothing was left on either machine to delete.\n\
         \n\
         {reaches_nothing}\
         \n\
         {connected}",
        added = added_words(&new),
        reaches_nothing = reaches_nothing(name),
    ))
}

/// What `add --ssh` says it will do on the machine, before asking.
fn what_will_happen(destination: &str, name: &str) -> String {
    format!(
        "On {destination}, {name} will join and the {SERVICE} service will be installed, to start {name} now and on every boot. Its private key goes over ssh into a file only you can read there, which is removed again in the same command. sudo may ask for your password; twice if your login cannot read the machine's journal."
    )
}

/// "Continue? [y/N]", answered at the terminal.
fn confirmed() -> Result<bool> {
    print!("Continue? [y/N] ");
    std::io::stdout()
        .flush()
        .context("ask whether to continue")?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("read the answer")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// The two files `add` changes, as they were before it changed them.
struct Before {
    permissions: Vec<u8>,
    signed: Vec<u8>,
}

impl Before {
    fn of(dir: &Path) -> Result<Self> {
        let read = |file: &str| {
            let path = dir.join(file);
            std::fs::read(&path).with_context(|| format!("read {}", path.display()))
        };
        Ok(Self {
            permissions: read(PERMISSIONS_FILE)?,
            signed: read(SIGNED_FILE)?,
        })
    }

    /// Writes both files back, and says why with `error`, that they are as
    /// they were, and `then`.
    fn put_back(&self, dir: &Path, error: &anyhow::Error, then: &str) -> anyhow::Error {
        let restored = replace(&dir.join(SIGNED_FILE), &self.signed)
            .and_then(|()| replace(&dir.join(PERMISSIONS_FILE), &self.permissions));
        match restored {
            Ok(()) => anyhow!(
                "{error:#}\n{PERMISSIONS_FILE} and {SIGNED_FILE} are as they were before. {then}"
            ),
            Err(restoring) => anyhow!(
                "{error:#}\nPutting {PERMISSIONS_FILE} and {SIGNED_FILE} back as they were failed too: {restoring:#}"
            ),
        }
    }
}

/// Whether the connector on the machine `remote` reaches logs its tunnel up
/// within `wait`. A question failing counts as not yet: the person is told
/// how to look, and nothing is undone.
///
/// The log is read as the login first. A login that may not read the
/// system's log is told so by `journalctl`, and then the whole wait runs on
/// the machine under one `sudo`, so it asks for a password once.
fn has_connected(remote: &Remote, wait: Wait) -> bool {
    println!("{}: wait for it to connect…", remote.destination());
    let is_active = format!("systemctl is-active {SERVICE}");
    // Its notices about what it may not read go to standard error, and a
    // refusal must not end the wait as a failed step would.
    let log = format!("journalctl -u {SERVICE} -o cat --since -5min 2>&1; true");
    for attempt in 0..wait.tries {
        if attempt > 0 {
            std::thread::sleep(wait.every);
        }
        let Ok(read) = remote.ask("read its log", &log) else {
            continue;
        };
        if needs_root_to_read(&read) {
            return has_connected_as_root(remote, wait);
        }
        let running = remote
            .ask("is it running", &is_active)
            .is_ok_and(|said| said.trim() == "active");
        if running && read.contains(TUNNEL_UP) {
            return true;
        }
    }
    false
}

/// What `journalctl` says when the login may not read the system's log.
fn needs_root_to_read(log: &str) -> bool {
    [
        "insufficient permissions",
        "No journal files",
        "not seeing messages from other users",
    ]
    .iter()
    .any(|notice| log.contains(notice))
}

/// [`has_connected`]'s wait, run on the machine as root in one command.
fn has_connected_as_root(remote: &Remote, wait: Wait) -> bool {
    let script = format!(
        "i=0; while [ \"$i\" -lt {tries} ]; do \
         journalctl -u {SERVICE} -o cat --since -5min | grep -q -F {line} && exit 0; \
         i=$((i + 1)); sleep {every}; done; exit 1",
        tries = wait.tries,
        line = shell_word(TUNNEL_UP),
        every = wait.every.as_secs(),
    );
    remote
        .as_root("read its log as root, until it connects", &script, &[])
        .is_ok()
}

/// Where `add` writes the one file a connector joins with.
fn join_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(CONNECTORS_DIR).join(format!("{name}.join"))
}

/// Where the folder keeps a connector's certificate, so it knows when the
/// certificate ends.
pub fn connector_certificate(dir: &Path, name: &str) -> PathBuf {
    dir.join(CONNECTORS_DIR).join(format!("{name}.crt"))
}

fn keep_certificate(dir: &Path, name: &str, joining: &Joining) -> Result<()> {
    let connectors = dir.join(CONNECTORS_DIR);
    std::fs::create_dir_all(&connectors)
        .with_context(|| format!("make {}", connectors.display()))?;
    replace(
        &connector_certificate(dir, name),
        joining.certificate_pem.as_bytes(),
    )
}

/// Refuses unless `dir` holds what `init` wrote.
fn check_set_up(dir: &Path) -> Result<()> {
    let set_up = [
        dir.join(pki_files::ROOT_CERT),
        dir.join(PERMISSIONS_FILE),
        relay_certificate(dir)?,
    ]
    .iter()
    .all(|file| file.exists());
    if set_up { Ok(()) } else { Err(not_set_up(dir)) }
}

/// `permissions.toml`'s text, and what it compiles to as it stands.
/// Signing over a person's broken edit would lose it, so it is theirs to fix
/// first, with the file's own error; `command` is what to run again after.
pub fn compile_as_it_stands(dir: &Path, command: &str) -> Result<(String, Compiled)> {
    let path = dir.join(PERMISSIONS_FILE);
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let compiled = PermissionsFile::parse(&text)
        .and_then(|file| file.compile())
        .map_err(|error| {
            anyhow!(
                "{} does not check as it stands, so nothing was changed. Fix it, then run {} again: {error}",
                path.display(),
                with_dir(command, dir)
            )
        })?;
    Ok((text, compiled))
}

/// Lets `new.from` reach `new.to`, and returns what to tell the person who
/// asked. Each end added with `--ssh` gets the new signed file put in place
/// over `reach`, and is restarted.
///
/// As in `add`, everything that can refuse is checked, and the new file
/// signed in memory, before anything is written, so a refusal changes
/// nothing. A permission already as wide as asked is said so, with nothing
/// written: what was asked for is already true.
fn allow(dir: &Path, new: &NewPermission, reach: &dyn Fn(&str) -> Remote) -> Result<String> {
    check_set_up(dir)?;
    let (text, compiled) = compile_as_it_stands(dir, "chord server allow")?;
    let permissions_path = dir.join(PERMISSIONS_FILE);
    let named = |name: &str| {
        compiled
            .connectors
            .iter()
            .find(|connector| connector.name == name)
            .ok_or_else(|| {
                anyhow!(
                    "{name} is not a connector in {}, so nothing was changed. Add it first with: {}",
                    permissions_path.display(),
                    with_dir(&format!("chord server add {name}"), dir)
                )
            })
    };
    let from = named(&new.from)?;
    let to = named(&new.to)?;
    let ports = new
        .ports
        .iter()
        .map(|text| {
            port_range(text).map_err(|error| {
                anyhow!(
                    "--{} {}: {error}, so nothing was changed.",
                    new.protocol,
                    new.ports.join(",")
                )
            })
        })
        .collect::<Result<Vec<PortRange>>>()?;
    let behind = new
        .behind
        .as_deref()
        .map(|text| {
            text.parse::<Ipv4Net>()
                .map(|range| range.trunc())
                .map_err(|error| anyhow!("--behind {text}: {error}, so nothing was changed."))
        })
        .transpose()?;
    let reached = in_reach(&new.to, behind);

    let existing = granted(from.policy.may_reach(), to.address, new.protocol, behind);
    let changed_text = match existing {
        None => with_permission(
            &text,
            &new.from,
            &new.to,
            new.protocol,
            &new.ports,
            behind.map(|range| range.to_string()).as_deref(),
        ),
        Some(grant) if covers(grant.ports(), &ports) => {
            return Ok(format!(
                "{} may already reach {reached} {}, so nothing was changed.\n",
                new.from,
                in_words(new.protocol, grant.ports())
            ));
        }
        Some(grant) => with_more_ports(dir, &text, new, behind, grant.ports(), &ports)?,
    };

    let changed = PermissionsFile::parse(&changed_text)
        .and_then(|file| file.compile())
        .map_err(|error| anyhow!("{error}, so nothing was changed."))?;
    let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
    let signed = chord_ca::sign::sign(dir, trust_domain, &changed, DEV_CA_LIFETIME)
        .context("sign the permissions file")?;
    let Some(grant) = changed
        .connectors
        .iter()
        .find(|connector| connector.name == new.from)
        .and_then(|from| granted(from.policy.may_reach(), to.address, new.protocol, behind))
    else {
        bail!("the signed file does not hold the permission asked for, so nothing was changed.");
    };

    // Only the two ends need the new file on their machines now. The
    // permissions file is written last, so a failure part way leaves it as
    // it was and running the same command again does everything again.
    let again = || {
        format!(
            "{PERMISSIONS_FILE} was not changed, so run {} again",
            new.command(dir)
        )
    };
    replace(&dir.join(SIGNED_FILE), &signed).with_context(again)?;
    replace(&permissions_path, changed_text.as_bytes()).with_context(again)?;

    let delivered = [from, to].map(|end| (end.name.as_str(), deliver(end, &signed, reach)));
    Ok(now_allowed(dir, new, &reached, &grant, &delivered))
}

/// Gives `connector` the local port `local`, standing for `to`, and returns
/// what to tell the person who asked. A connector added with `--ssh` gets
/// the new signed file put in place over `reach`, and is restarted.
///
/// As in `allow`, everything that can refuse is checked, and the new file
/// signed in memory, before anything is written, so a refusal changes
/// nothing. A port already there is said so, with nothing written.
fn port(
    dir: &Path,
    connector: &str,
    local: &str,
    to: &str,
    reach: &dyn Fn(&str) -> Remote,
) -> Result<String> {
    check_set_up(dir)?;
    let (text, compiled) = compile_as_it_stands(dir, "chord server port")?;
    let permissions_path = dir.join(PERMISSIONS_FILE);
    let Some(listening) = compiled
        .connectors
        .iter()
        .find(|named| named.name == connector)
    else {
        bail!(
            "{connector} is not a connector in {}, so nothing was changed. Add it first with: {}",
            permissions_path.display(),
            with_dir(&format!("chord server add {connector}"), dir)
        );
    };
    let new = port_entry(local, to)
        .map_err(|error| anyhow!("{local} {to}: {error}, so nothing was changed."))?;
    if listening.ports.contains(&new) {
        return Ok(format!(
            "{connector} already has the port {new}, so nothing was changed.\n"
        ));
    }

    let changed_text = with_port(&text, connector, local, to);
    let changed = PermissionsFile::parse(&changed_text)
        .and_then(|file| file.compile())
        .map_err(|error| anyhow!("{error}, so nothing was changed."))?;
    let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
    let signed = chord_ca::sign::sign(dir, trust_domain, &changed, DEV_CA_LIFETIME)
        .context("sign the permissions file")?;

    let again = || {
        format!(
            "{PERMISSIONS_FILE} was not changed, so run {} again",
            with_dir(&format!("chord server port {connector} {local} {to}"), dir)
        )
    };
    replace(&dir.join(SIGNED_FILE), &signed).with_context(again)?;
    replace(&permissions_path, changed_text.as_bytes()).with_context(again)?;

    let delivered = [(connector, deliver(listening, &signed, reach))];
    Ok(now_listening(
        dir,
        connector,
        &new,
        &listening.policy,
        &delivered,
    ))
}

/// What `renew` found to extend.
struct Due<'a> {
    relay: bool,
    /// Those whose certificate is about to expire, and those whose
    /// certificate the folder does not hold, so cannot say when it does.
    connectors: Vec<(&'a CompiledConnector, Option<Expiry>)>,
    signed: bool,
}

impl<'a> Due<'a> {
    fn among(expiries: &Expiries, compiled: &'a Compiled, now: SystemTime) -> Self {
        Self {
            relay: expiries.relay.is_near(now),
            connectors: compiled
                .connectors
                .iter()
                .zip(&expiries.connectors)
                .map(|(connector, (_, expiry))| (connector, *expiry))
                .filter(|(_, expiry)| expiry.is_none_or(|expiry| expiry.is_near(now)))
                .collect(),
            signed: expiries.signed.is_some_and(|expiry| expiry.is_near(now)),
        }
    }

    fn is_nothing(&self) -> bool {
        !self.relay && self.connectors.is_empty() && !self.signed
    }

    fn names(&self, connector: &str) -> bool {
        self.connectors.iter().any(|(due, _)| due.name == connector)
    }

    /// Each thing to extend, a line each.
    fn in_words(&self, expiries: &Expiries, now: SystemTime) -> String {
        let mut words = String::new();
        if self.relay {
            let _ = writeln!(
                words,
                "  the relay's certificate {}",
                expiries.relay.in_words(now)
            );
        }
        for (connector, expiry) in &self.connectors {
            let name = &connector.name;
            let _ = match expiry {
                Some(expiry) => {
                    writeln!(words, "  {name}'s certificate {}", expiry.in_words(now))
                }
                None => writeln!(words, "  {name} was added before certificates were kept"),
            };
        }
        if let Some(expiry) = expiries.signed
            && self.signed
        {
            let _ = writeln!(words, "  the signed file {}", expiry.in_words(now));
        }
        words
    }
}

/// Extends for a year everything in `dir` that is about to expire, and
/// returns what to tell the person who asked. A connector added with `--ssh`
/// has what it needs put in place over `reach`, and is restarted.
///
/// Everything that can refuse is checked, and the file signed in memory,
/// before anything is written, so a refusal changes nothing. A failure after
/// that says what was already done, since what it told the person to carry
/// to a machine is still theirs to carry.
fn renew(dir: &Path, reach: &dyn Fn(&str) -> Remote) -> Result<String> {
    check_set_up(dir)?;
    let (_, compiled) = compile_as_it_stands(dir, "chord server renew")?;
    let expiries = Expiries::read(dir, &compiled)?;
    let now = SystemTime::now();
    let due = Due::among(&expiries, &compiled, now);
    let window = WARNING_WINDOW.as_secs() / (24 * 60 * 60);
    if due.is_nothing() {
        let authority = if expiries.authority.is_near(now) {
            authority_line(expiries.authority, now)
        } else {
            String::new()
        };
        return Ok(format!(
            "Nothing expires within {window} days, so nothing was changed.\n{authority}"
        ));
    }
    for (connector, _) in &due.connectors {
        check_name(&connector.name)?;
        let file = join_file(dir, &connector.name);
        if connector.ssh.is_none() && file.exists() {
            bail!(
                "{} already exists, so nothing was changed. If {} has joined with it, remove it and run {} again.",
                file.display(),
                connector.name,
                with_dir("chord server renew", dir)
            );
        }
    }

    // Signed before any connector's file is made, so each carries the newest
    // signed file: a connector refuses one older than it last applied.
    let signed = if due.signed {
        let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
        chord_ca::sign::sign(dir, trust_domain, &compiled, DEV_CA_LIFETIME)
            .context("sign the permissions file")?
    } else {
        let path = dir.join(SIGNED_FILE);
        std::fs::read(&path).with_context(|| format!("read {}", path.display()))?
    };

    let mut said = format!(
        "Expiring within {window} days, or not known:\n{}\n",
        due.in_words(&expiries, now)
    );
    extend(dir, &compiled, &due, &signed, reach, &mut said).map_err(|error| {
        anyhow!(
            "{said}\n{error:#}\nWhat is said above was done. Run {} again for the rest.",
            with_dir("chord server renew", dir)
        )
    })?;
    said += &left_as_it_was(&expiries, &due, now);
    Ok(said)
}

/// Extends what is `due`, adding to `said` what became of each as it goes.
///
/// The signed file is replaced here only after the connectors' certificates,
/// so a renewal stopped part way is still due the file, and running it again
/// delivers it to every connector.
fn extend(
    dir: &Path,
    compiled: &Compiled,
    due: &Due,
    signed: &[u8],
    reach: &dyn Fn(&str) -> Remote,
    said: &mut String,
) -> Result<()> {
    let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
    if due.relay {
        let (dns_names, addresses) = relay_address(dir)?;
        let relay = RelayName::parse(RELAY_NAME)?;
        DevPki::open(dir, trust_domain.clone())
            .and_then(|pki| {
                pki.issue_relay_certificate_lasting(&relay, &dns_names, &addresses, DEV_CA_LIFETIME)
            })
            .context("issue the relay a new certificate")?;
        let _ = writeln!(
            said,
            "the relay has a new certificate; stop `{run}` and start it again",
            run = with_dir("chord server run", dir)
        );
    }

    // The connectors whose new identity brought them `signed` with it.
    let mut has_signed = Vec::new();
    for (connector, _) in &due.connectors {
        let name = &connector.name;
        let joining = joining_for(dir, name, connector.id, trust_domain.clone(), signed)?;
        let Some(destination) = &connector.ssh else {
            let file = join_file(dir, name);
            write_join_file(dir, &file, &joining)?;
            // Said before the certificate is kept, so a failure to keep it
            // still says what was written.
            let _ = write!(
                said,
                "{name} has a new certificate, in one file. It holds {name}'s private key, so copy it to {name} only by a way you trust:\n  \
                 {file}\n\
                 On {name}, stop its connector and run `sudo chord connector join {name}.join`, which starts it again with the new certificate. Then delete the file on both machines.\n",
                file = file.display()
            );
            keep_certificate(dir, name, &joining)?;
            has_signed.push(name.as_str());
            continue;
        };
        match rejoin(&reach(destination), name, &joining) {
            Ok(()) => {
                // Kept only now: until the machine has it, the folder must
                // go on saying the old one is about to expire.
                let _ = writeln!(
                    said,
                    "{name}: its new certificate is in place and it has restarted."
                );
                keep_certificate(dir, name, &joining)?;
                has_signed.push(name.as_str());
            }
            Err(error) => {
                let _ = writeln!(
                    said,
                    "{error:#}\n{name}: its certificate is still the old one here, so run {} again once that is fixed.",
                    with_dir("chord server renew", dir)
                );
            }
        }
    }

    if due.signed {
        replace(&dir.join(SIGNED_FILE), signed)?;
        let _ = writeln!(said, "{SIGNED_FILE} is signed again (lasts a year).");
        let delivered: Vec<(&str, Delivery)> = compiled
            .connectors
            .iter()
            .filter(|connector| !has_signed.contains(&connector.name.as_str()))
            .map(|connector| (connector.name.as_str(), deliver(connector, signed, reach)))
            .collect();
        *said += &deliveries_in_words(dir, &delivered);
    }
    Ok(())
}

/// Gives the connector `name` its new certificate on the machine `remote`
/// reaches, and restarts it there.
fn rejoin(remote: &Remote, name: &str, joining: &Joining) -> Result<()> {
    // Root's path may not hold the place the login finds it.
    let found = remote.run("find chord", "command -v chord")?;
    let files = remote.upload(&[("its new certificate", joining.to_text().as_bytes())])?;
    remote.as_root(
        &format!("put it in place and restart {name}"),
        &format!(
            "{chord} connector join \"$1\" --no-start && systemctl restart {SERVICE}",
            chord = shell_word(found.trim())
        ),
        &files,
    )?;
    Ok(())
}

/// The days left of what `renew` did not touch.
fn left_as_it_was(expiries: &Expiries, due: &Due, now: SystemTime) -> String {
    let mut words = format!(
        "\nNot changed:\n  {}",
        authority_line(expiries.authority, now)
    );
    if !due.relay {
        let _ = writeln!(
            words,
            "  the relay's certificate {}",
            expiries.relay.in_words(now)
        );
    }
    for (name, expiry) in &expiries.connectors {
        if let Some(expiry) = expiry
            && !due.names(name)
        {
            let _ = writeln!(words, "  {name}'s certificate {}", expiry.in_words(now));
        }
    }
    if let Some(expiry) = expiries.signed
        && !due.signed
    {
        let _ = writeln!(words, "  the signed file {}", expiry.in_words(now));
    }
    words
}

/// What became of the new signed file for one connector that needs it.
enum Delivery {
    /// Put in place over `ssh`, and the connector restarted.
    InPlace,
    /// Its entry has no `ssh`, so the person copies the file.
    ByHand,
    /// `ssh` failed, for the reason given.
    Failed(String),
}

/// Puts `signed` in place on `connector`'s machine and restarts it there,
/// if its entry says how to reach it.
fn deliver(
    connector: &CompiledConnector,
    signed: &[u8],
    reach: &dyn Fn(&str) -> Remote,
) -> Delivery {
    let Some(destination) = &connector.ssh else {
        return Delivery::ByHand;
    };
    let remote = reach(destination);
    let put = remote
        .upload(&[("the new signed file", signed)])
        .and_then(|files| {
            remote.as_root(
                &format!("put it in place and restart {}", connector.name),
                &format!(
                    "install -m 600 \"$1\" {} && systemctl restart {SERVICE}",
                    shell_word(&joined_signed_file())
                ),
                &files,
            )
        });
    match put {
        Ok(_) => Delivery::InPlace,
        Err(error) => Delivery::Failed(format!("{error:#}")),
    }
}

/// Where `join` keeps the signed file on a connector's machine.
fn joined_signed_file() -> String {
    Path::new(DEFAULT_IDENTITY_DIR)
        .join(identity_files::SIGNED_PERMISSIONS)
        .display()
        .to_string()
}

/// What happened to the new signed file on each connector that needs it: a
/// line for each one it was put in place on or failed for, then what to copy
/// and restart by hand for the rest.
fn deliveries_in_words(dir: &Path, delivered: &[(&str, Delivery)]) -> String {
    let signed = dir.join(SIGNED_FILE);
    let signed = signed.display();
    let joined = joined_signed_file();
    let mut words = String::new();
    let mut by_hand = Vec::new();
    for (name, delivery) in delivered {
        match delivery {
            Delivery::InPlace => {
                let _ = writeln!(
                    words,
                    "{name}: the new file is in place and it has restarted."
                );
            }
            Delivery::Failed(why) => {
                let _ = writeln!(
                    words,
                    "{why}\n{name}: the new file is signed all the same, so copy {signed} to {joined} on {name} by hand, then restart {name}."
                );
            }
            Delivery::ByHand => by_hand.push(*name),
        }
    }
    let names = by_hand.join(" and ");
    let (needs, machines) = match by_hand.len() {
        0 => return words,
        1 => ("needs", "its machine"),
        _ => ("each need", "each of their machines"),
    };
    if !words.is_empty() {
        words.push('\n');
    }
    let _ = write!(
        words,
        "{names} {needs} the new signed file. Copy\n  \
         {signed}\n\
         to this place on {machines}:\n  \
         {joined}\n\
         \n\
         Then restart {names}.\n"
    );
    words
}

/// What `port` says once the port is signed: what it stands for, whether a
/// permission covers the host yet, and where the connector's new signed file
/// went or must go.
fn now_listening(
    dir: &Path,
    connector: &str,
    new: &Port,
    policy: &ConnectorPolicy,
    delivered: &[(&str, Delivery)],
) -> String {
    let host = host_in_words(new);
    let carries = if permits(policy, new) {
        format!(
            "A permission from {connector} covers {host}, so the port carries connections once {connector} restarts."
        )
    } else {
        format!("It carries nothing until a permission from {connector} covers {host}.")
    };
    format!(
        "{connector} has the port {local}, which stands for {host}.\n\
         {carries}\n\
         {PERMISSIONS_FILE} has it, and is signed again into {SIGNED_FILE} (lasts a year).\n\
         \n\
         {deliveries}",
        local = new.local(),
        deliveries = deliveries_in_words(dir, delivered),
    )
}

/// "10.0.5.21:5432", or "10.0.5.30 on ports 9000 to 9009" for a run.
fn host_in_words(port: &Port) -> String {
    let local = port.local();
    if local.first() == local.last() {
        format!("{}:{}", port.address(), port.port())
    } else {
        format!(
            "{} on ports {} to {}",
            port.address(),
            local.first(),
            local.last()
        )
    }
}

/// Whether `policy` lets its connector open a TCP connection to every host
/// port `port` stands for. A port carries only TCP.
fn permits(policy: &ConnectorPolicy, port: &Port) -> bool {
    let local = port.local();
    let last_on_host = port.port().checked_add(local.last() - local.first());
    let Some(Ok(on_host)) = last_on_host.map(|last| PortRange::new(port.port(), last)) else {
        return false;
    };
    policy.may_reach().iter().any(|grant| {
        let reaches_host = match grant.range_behind() {
            Some(range) => range.contains(&port.address()),
            None => grant.address().as_ipv4() == port.address(),
        };
        let carries_tcp = matches!(grant.protocol(), GrantProtocol::Tcp | GrantProtocol::Any);
        reaches_host && carries_tcp && covers(grant.ports(), &[on_host])
    })
}

/// `text` with the ports `asked` for added to the permission `new` names,
/// which allows `allowed` today. Asked for every port, it becomes every
/// port, which the file writes as no ports at all.
fn with_more_ports(
    dir: &Path,
    text: &str,
    new: &NewPermission,
    behind: Option<Ipv4Net>,
    allowed: &[PortRange],
    asked: &[PortRange],
) -> Result<String> {
    let path = dir.join(PERMISSIONS_FILE);
    let Some(line) = ports_line(text, &new.from, &new.to, new.protocol, behind) else {
        bail!(
            "cannot find the ports of the permission from {} to {} in {}, so nothing was changed.",
            new.from,
            new.to,
            path.display()
        );
    };
    let mut joined = Vec::new();
    if !asked.is_empty() {
        joined.extend(line.get_ref().iter().cloned());
        joined.extend(
            asked
                .iter()
                .filter(|range| !covers(allowed, &[**range]))
                .map(PortRange::to_string),
        );
    }
    with_ports(text, &line, &joined).ok_or_else(|| {
        anyhow!(
            "cannot change the ports in {}, so nothing was changed.",
            path.display()
        )
    })
}

/// What `allow` says once the permission is signed: what is now allowed,
/// that it is one way, and where each end's new signed file went or must
/// go.
fn now_allowed(
    dir: &Path,
    new: &NewPermission,
    reached: &str,
    grant: &Grant,
    delivered: &[(&str, Delivery)],
) -> String {
    format!(
        "{from} may now reach {reached} {words}.\n\
         This is one way: {to} cannot reach {from} by it.\n\
         {PERMISSIONS_FILE} has it, and is signed again into {SIGNED_FILE} (lasts a year).\n\
         \n\
         {deliveries}",
        from = new.from,
        to = new.to,
        words = in_words(new.protocol, grant.ports()),
        deliveries = deliveries_in_words(dir, delivered),
    )
}

/// The grant among `grants` that a permission of `protocol` to the
/// connector at `address`, or to `behind` through it, made.
fn granted(
    grants: &[Grant],
    address: OverlayAddress,
    protocol: GrantProtocol,
    behind: Option<Ipv4Net>,
) -> Option<Grant> {
    grants
        .iter()
        .find(|grant| {
            grant.address() == address
                && grant.protocol() == protocol
                && grant.range_behind() == behind
        })
        .cloned()
}

/// Whether ports `allowed` already cover every one `asked` for. No ports
/// is every port, both ways.
fn covers(allowed: &[PortRange], asked: &[PortRange]) -> bool {
    allowed.is_empty()
        || (!asked.is_empty()
            && asked.iter().all(|wanted| {
                allowed
                    .iter()
                    .any(|range| range.first() <= wanted.first() && wanted.last() <= range.last())
            }))
}

/// "db-1", or "10.0.5.0/24 behind db-1".
fn in_reach(to: &str, behind: Option<Ipv4Net>) -> String {
    match behind {
        None => to.to_owned(),
        Some(range) => format!("{range} behind {to}"),
    }
}

/// How a grant's protocol and ports are said: "on TCP port 5432", "on TCP
/// ports 5432 and 8000 to 8099", "on every TCP port", "by ping (ICMP)", "on
/// every protocol and port".
fn in_words(protocol: GrantProtocol, ports: &[PortRange]) -> String {
    let name = match protocol {
        GrantProtocol::Tcp => "TCP",
        GrantProtocol::Udp => "UDP",
        GrantProtocol::Icmp => return "by ping (ICMP)".to_owned(),
        GrantProtocol::Any => return "on every protocol and port".to_owned(),
    };
    let said = |range: &PortRange| {
        if range.first() == range.last() {
            range.first().to_string()
        } else {
            format!("{} to {}", range.first(), range.last())
        }
    };
    match ports {
        [] => format!("on every {name} port"),
        [one] if one.first() == one.last() => format!("on {name} port {}", one.first()),
        [all_but_last @ .., last] => {
            let last = said(last);
            if all_but_last.is_empty() {
                format!("on {name} ports {last}")
            } else {
                let listed: Vec<String> = all_but_last.iter().map(said).collect();
                format!("on {name} ports {} and {last}", listed.join(", "))
            }
        }
    }
}

/// What `chord connector join` reads: the connector's identity, the root
/// certificate, and the signed file. The identity is issued straight into
/// it, in memory, so its private key is written nowhere but where it goes.
fn joining_for(
    dir: &Path,
    name: &str,
    connector: ConnectorId,
    trust_domain: TrustDomain,
    signed: &[u8],
) -> Result<Joining> {
    let identity = DevPki::open(dir, trust_domain)
        .with_context(|| format!("open the certificate authority in {}", dir.display()))?
        .identity_lasting(connector, DEV_CA_LIFETIME)
        .context("issue the connector's identity")?;
    Ok(Joining {
        name: name.to_owned(),
        private_key_pem: identity.private_key_pem,
        certificate_pem: identity.certificate_pem,
        trust_bundle_pem: identity.trust_bundle_pem,
        signed: signed.to_vec(),
    })
}

/// `joining` as the one file `add` writes, readable by its owner only.
fn write_join_file(dir: &Path, file: &Path, joining: &Joining) -> Result<()> {
    let connectors = dir.join(CONNECTORS_DIR);
    std::fs::create_dir_all(&connectors)
        .with_context(|| format!("make {}", connectors.display()))?;
    write_owner_only(file, joining.to_text().as_bytes())
        .with_context(|| format!("write {}", file.display()))
}

/// Writes a new file readable by its owner only, created so rather than
/// restricted afterwards: the file holds a private key.
fn write_owner_only(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options.open(path)?;
    handle.write_all(contents)?;
    handle.sync_all()
}

/// Writes `contents` beside `path` and renames it over `path`, so a failure
/// leaves the old file whole.
fn replace(path: &Path, contents: &[u8]) -> Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let new = PathBuf::from(new);
    std::fs::write(&new, contents).with_context(|| format!("write {}", new.display()))?;
    std::fs::rename(&new, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

/// The name becomes a file's name, the first line of that file, and a
/// string in the permissions file.
fn check_name(name: &str) -> Result<()> {
    if !Joining::can_name(name) {
        bail!(
            "{name:?} cannot be a connector's name: it becomes a file's name, so it must be up to 63 letters, digits, -, _ or ., and not start with a dot. Nothing was changed."
        );
    }
    Ok(())
}

/// The first address in `network` a connector may hold that none in `used`
/// does.
fn lowest_free_address(network: OverlayNetwork, used: &[OverlayAddress]) -> Option<OverlayAddress> {
    network
        .range()
        .hosts()
        .map(OverlayAddress::new)
        .find(|address| network.can_assign(*address) && !used.contains(address))
}

/// `text` with one connector appended, and `ssh` with the destination that
/// reaches its machine, if there is one. Appending is the only edit `add`
/// makes, so every line a person wrote stays where it was; TOML allows a
/// `[[connectors]]` block after a `[[permissions]]` one.
fn with_connector(
    text: &str,
    name: &str,
    id: ConnectorId,
    address: OverlayAddress,
    relay: &HttpsUrl,
    ssh: Option<&str>,
) -> String {
    let line_end = if text.ends_with('\n') { "" } else { "\n" };
    let ssh = ssh.map_or_else(String::new, |destination| {
        format!("ssh = {}\n", toml_string(destination))
    });
    format!(
        "{text}{line_end}\n[[connectors]]\nname = \"{name}\"\nid = \"{id}\"\naddress = \"{address}\"\nrelays = [\"{relay}\"]\n{ssh}",
        address = address.as_ipv4(),
    )
}

/// `text` as a TOML string, quoted and escaped, so nothing typed on the
/// command line can end the string and start a line of its own.
fn toml_string(text: &str) -> String {
    toml::Value::String(text.to_owned()).to_string()
}

/// `["5432", "8000-8099"]`.
fn ports_array(ports: &[String]) -> String {
    let quoted: Vec<String> = ports.iter().map(|port| toml_string(port)).collect();
    format!("[{}]", quoted.join(", "))
}

/// `text` with one permission appended. No `ports` is every port, as the
/// file means.
fn with_permission(
    text: &str,
    from: &str,
    to: &str,
    protocol: GrantProtocol,
    ports: &[String],
    behind: Option<&str>,
) -> String {
    let line_end = if text.ends_with('\n') { "" } else { "\n" };
    let mut lines = vec![
        "[[permissions]]".to_owned(),
        format!("from = {}", toml_string(from)),
        format!("to = {}", toml_string(to)),
        format!("protocol = {}", toml_string(&protocol.to_string())),
    ];
    if !ports.is_empty() {
        lines.push(format!("ports = {}", ports_array(ports)));
    }
    if let Some(range) = behind {
        lines.push(format!("behind = {}", toml_string(range)));
    }
    format!("{text}{line_end}\n{}\n", lines.join("\n"))
}

/// `text` with one port appended, its values as typed: the `ca` crate reads
/// them as it compiles the file.
fn with_port(text: &str, connector: &str, local: &str, to: &str) -> String {
    let line_end = if text.ends_with('\n') { "" } else { "\n" };
    format!(
        "{text}{line_end}\n[[ports]]\nconnector = {}\nlocal = {}\nto = {}\n",
        toml_string(connector),
        toml_string(local),
        toml_string(to)
    )
}

/// Where each permission's `ports` value is written in the text, and
/// nothing else. It checks nothing: the `ca` crate does, reading the same
/// text before and after.
#[derive(Deserialize)]
struct LocatedFile {
    #[serde(default)]
    permissions: Vec<LocatedPermission>,
}

#[derive(Deserialize)]
struct LocatedPermission {
    from: String,
    to: String,
    protocol: String,
    ports: Option<toml::Spanned<Vec<String>>>,
    behind: Option<String>,
}

/// The `ports` value of the one permission of `protocol` from `from` to
/// `to`, or to `behind` through it, with where it is written; `None` when
/// that permission names no ports.
fn ports_line(
    text: &str,
    from: &str,
    to: &str,
    protocol: GrantProtocol,
    behind: Option<Ipv4Net>,
) -> Option<toml::Spanned<Vec<String>>> {
    let file: LocatedFile = toml::from_str(text).ok()?;
    let protocol = protocol.to_string();
    let range = |text: &str| text.parse::<Ipv4Net>().ok().map(|range| range.trunc());
    file.permissions
        .into_iter()
        .find(|permission| {
            permission.from == from
                && permission.to == to
                && permission.protocol == protocol
                && permission.behind.as_deref().and_then(range) == behind
        })
        .and_then(|permission| permission.ports)
}

/// `text` with the value of `line` replaced by `ports`. Only that value
/// changes, so every other line and comment stays where it was; a comment
/// inside the value's own brackets is lost.
fn with_ports(text: &str, line: &toml::Spanned<Vec<String>>, ports: &[String]) -> Option<String> {
    let span = line.span();
    let before = text.get(..span.start)?;
    let after = text.get(span.end..)?;
    Some(format!("{before}{}{after}", ports_array(ports)))
}

/// The relay's certificate, in the folder.
pub fn relay_certificate(dir: &Path) -> Result<PathBuf> {
    Ok(dir.join(pki_files::relay_cert(&RelayName::parse(RELAY_NAME)?)))
}

/// The names and addresses connectors dial the relay at: those its
/// certificate holds, which is exactly what `init --address` was given.
fn relay_address(dir: &Path) -> Result<(Vec<String>, Vec<IpAddr>)> {
    let path = relay_certificate(dir)?;
    let pem = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    // The file holds the relay's certificate first, then the relay CA's.
    let certificate = X509::from_pem(&pem)
        .with_context(|| format!("read the certificate in {}", path.display()))?;

    let mut dns_names = Vec::new();
    let mut addresses = Vec::new();
    if let Some(names) = certificate.subject_alt_names() {
        for name in &names {
            dns_names.extend(name.dnsname().map(str::to_owned));
            addresses.extend(name.ipaddress().and_then(ip_address));
        }
    }
    Ok((dns_names, addresses))
}

/// The address a certificate writes as these bytes: four for IPv4, sixteen
/// for IPv6.
fn ip_address(bytes: &[u8]) -> Option<IpAddr> {
    <[u8; 4]>::try_from(bytes)
        .map(IpAddr::from)
        .or_else(|_| <[u8; 16]>::try_from(bytes).map(IpAddr::from))
        .ok()
}

/// The URL connectors dial the relay at. The relay listens on port 443, as
/// `init` assumes.
fn relay_url(dir: &Path) -> Result<HttpsUrl> {
    let path = relay_certificate(dir)?;
    let (dns_names, addresses) = relay_address(dir)?;
    let ipv4 = addresses.iter().find(|address| address.is_ipv4());
    let Some(host) = dns_names
        .into_iter()
        .next()
        .or_else(|| ipv4.map(ToString::to_string))
    else {
        bail!(
            "{} names no address connectors dial the relay at",
            path.display()
        );
    };
    HttpsUrl::parse(&format!("https://{host}"))
        .with_context(|| format!("the relay's address in {}", path.display()))
}

/// `chord relay run`'s five paths, from the folder. Every other flag keeps
/// its default and its `CHORD_RELAY_…` variable, so the relay listens where
/// it always does.
fn relay_args(dir: &Path) -> Result<Vec<OsString>> {
    let relay = RelayName::parse(RELAY_NAME)?;
    let path = |file: &str| dir.join(file).into_os_string();
    Ok(vec![
        "run".into(),
        "--cert".into(),
        path(&pki_files::relay_cert(&relay)),
        "--key".into(),
        path(&pki_files::relay_key(&relay)),
        "--connector-ca".into(),
        path(pki_files::CONNECTOR_CA_CERT),
        "--ca".into(),
        path(pki_files::ROOT_CERT),
        "--configuration".into(),
        path(SIGNED_FILE),
    ])
}

/// Set up means it can sign, or has a permissions file to lose. A
/// connector's identity alone does not count, nor does `connectors/`.
pub fn is_set_up(dir: &Path) -> bool {
    dir.join(pki_files::ROOT_CERT).exists() || dir.join(PERMISSIONS_FILE).exists()
}

fn not_set_up(dir: &Path) -> anyhow::Error {
    anyhow!(
        "{} is not set up to host Chord yet. Set it up with: {}",
        dir.display(),
        with_dir(
            "chord server init --address <the name your connectors dial>",
            dir
        )
    )
}

/// `command`, with `--dir` when the folder is not the default, so it can be
/// copied as it is printed.
pub fn with_dir(command: &str, dir: &Path) -> String {
    if dir == Path::new(DEFAULT_DIR) {
        command.to_owned()
    } else {
        format!("{command} --dir {}", dir.display())
    }
}

/// A network's or a connector's id is never reused, so each is random.
fn random_uuid(what: &str) -> Result<Uuid> {
    let mut bytes = [0_u8; 16];
    boring::rand::rand_bytes(&mut bytes).with_context(|| format!("generate {what}"))?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

/// The permissions file `init` writes: the network and no connectors, with
/// comments saying how to add one and a permission, in this folder's own
/// paths.
fn permissions_template(dir: &Path, network: OverlayNetworkId) -> String {
    let add = with_dir("chord server add <its name>", dir);
    let allow = with_dir("chord server allow web-1 db-1 --tcp 5432", dir);
    let port = with_dir("chord server port app-1 15432 10.0.5.20:5432", dir);
    let joined = Path::new(DEFAULT_IDENTITY_DIR)
        .join(identity_files::SIGNED_PERMISSIONS)
        .display()
        .to_string();
    let dir = dir.display();
    format!(
        r#"# What may reach what.
#
# Add a connector with
#   {add}
# which gives it an identity and an address, adds it at the end of this
# file and signs the file again. It writes one file to copy to the
# connector's machine, and says what to run there. A connector's ssh is how
# chord server reaches its machine to put files in place, and is in nothing
# signed.
#
# Let one connector reach another, one way, with
#   {allow}
# which adds a permission at the end of this file, or more ports to one
# already here, and signs the file again. It says which connectors'
# machines need the new signed file and what to restart. It also takes
# --udp, --icmp, --any, and --behind <range> for machines behind the
# destination connector.
#
# Give a connector a port that stands for a host in another network, with
#   {port}
# which adds a [[ports]] block at the end of this file and signs the file
# again. The port carries nothing until a permission from that connector
# covers the host.
#
# To take a permission away, delete its block here, sign this file again:
#   chord ca sign --dir {dir} {dir}/{PERMISSIONS_FILE} --out {dir}/{SIGNED_FILE} --lifetime 365d
# copy {dir}/{SIGNED_FILE} to {joined} on each
# connector's machine, and restart the connectors.

[network]
id = "{network}"
range = "{NETWORK_RANGE}"
"#
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use chord_ca::permissions::Compiled;
    use chord_relay::config::RelayConfig;

    use super::*;
    use crate::ssh::stand_in::{Call, StandIn, UPLOADS};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chord-server-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Every file under `dir`, by its path inside it, with its contents.
    fn files_in(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut files = BTreeMap::new();
        let mut folders = vec![dir.to_owned()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    folders.push(path);
                } else {
                    let contents = std::fs::read(&path).unwrap();
                    files.insert(path.strip_prefix(dir).unwrap().to_owned(), contents);
                }
            }
        }
        files
    }

    fn compile(text: &str) -> Compiled {
        PermissionsFile::parse(text).unwrap().compile().unwrap()
    }

    fn permissions_in(dir: &Path) -> String {
        std::fs::read_to_string(dir.join(PERMISSIONS_FILE)).unwrap()
    }

    fn address(last: u8) -> OverlayAddress {
        OverlayAddress::new(Ipv4Addr::new(100, 96, 0, last))
    }

    #[test]
    fn init_sets_up_a_folder_the_relay_can_run_from() {
        let dir = scratch("init");
        init(&dir, "relay.example.com").unwrap();

        let relay = RelayName::parse(RELAY_NAME).unwrap();
        for file in [
            pki_files::ROOT_CERT.to_owned(),
            pki_files::ROOT_KEY.to_owned(),
            pki_files::CONNECTOR_CA_CERT.to_owned(),
            pki_files::relay_cert(&relay),
            pki_files::relay_key(&relay),
            PERMISSIONS_FILE.to_owned(),
            SIGNED_FILE.to_owned(),
        ] {
            assert!(dir.join(&file).is_file(), "{file} is missing");
        }
        #[cfg(unix)]
        for key in [pki_files::ROOT_KEY.to_owned(), pki_files::relay_key(&relay)] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(&key))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{key} is readable by others");
        }

        let compiled = compile(&permissions_in(&dir));
        assert_eq!(compiled.network.range(), NETWORK_RANGE.parse().unwrap());
        assert_eq!(compiled.connectors, []);
        let signed = std::fs::read(dir.join(SIGNED_FILE)).unwrap();
        assert_eq!(chord_proto::signed_file::decode(&signed).unwrap(), []);
    }

    #[test]
    fn init_says_how_to_add_a_connector() {
        let dir = scratch("comments");
        let said = init(&dir, "relay.example.com").unwrap();
        assert!(
            said.contains("so this machine can sign (lasts ten years)\n"),
            "{said}"
        );
        let text = permissions_in(&dir);
        assert!(text.contains("chord server add <its name>"), "{text}");
        assert!(text.contains("chord server allow web-1 db-1"), "{text}");
        assert!(!text.contains("chord ca issue connector"), "{text}");
        assert!(
            text.contains("to /var/lib/chord/identity/permissions.signed on each"),
            "{text}"
        );
        compile(&text);
    }

    #[test]
    fn a_second_init_changes_nothing() {
        let dir = scratch("twice");
        init(&dir, "192.0.2.10").unwrap();
        let before = files_in(&dir);

        let refusal = init(&dir, "relay.example.com").unwrap_err().to_string();
        assert!(refusal.contains("already set up"), "{refusal}");
        assert_eq!(files_in(&dir), before);
    }

    #[test]
    fn an_address_connectors_cannot_dial_writes_nothing() {
        let dir = scratch("refused");
        for address in ["::1", "relay example"] {
            assert!(init(&dir, address).is_err(), "{address} was accepted");
            assert!(!dir.exists(), "{address} left a folder behind");
        }
    }

    #[test]
    fn a_connectors_folder_does_not_count_as_set_up() {
        let dir = scratch("connectors-only");
        std::fs::create_dir_all(dir.join(CONNECTORS_DIR).join("web-1")).unwrap();
        init(&dir, "relay.example.com").unwrap();
    }

    #[test]
    fn the_relay_runs_from_what_init_and_add_wrote() {
        #[derive(Parser)]
        struct Relay {
            #[command(flatten)]
            config: RelayConfig,
        }

        let dir = scratch("run");
        init(&dir, "relay.example.com").unwrap();
        add(&dir, "web-1").unwrap();
        add(&dir, "db-1").unwrap();
        allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Icmp, &[]),
            &Remote::new,
        )
        .unwrap();
        let args = relay_args(&dir).unwrap();
        assert_eq!(args[0], "run");
        let relay = Relay::try_parse_from(
            std::iter::once(OsString::from("chord relay run")).chain(args.into_iter().skip(1)),
        )
        .unwrap();

        let loaded = relay.config.load().unwrap();
        assert!(loaded.signed_file.is_some());
        assert!(loaded.control.is_none());
    }

    #[test]
    fn a_command_names_the_folder_only_when_it_is_not_the_default() {
        assert_eq!(
            with_dir("chord server run", Path::new(DEFAULT_DIR)),
            "chord server run"
        );
        assert_eq!(
            with_dir("chord server run", Path::new("/srv/chord")),
            "chord server run --dir /srv/chord"
        );
    }

    #[test]
    fn a_connector_added_after_a_permission_compiles() {
        let dir = scratch("append");
        init(&dir, "relay.example.com").unwrap();
        let mut text = permissions_in(&dir);
        text.push_str(
            r#"
[[connectors]]
name = "web-1"
id = "00000000-0000-4000-8000-000000000001"
address = "100.96.0.2"
relays = ["https://relay.example.com:443"]

[[connectors]]
name = "db-1"
id = "00000000-0000-4000-8000-000000000002"
address = "100.96.0.3"
relays = ["https://relay.example.com:443"]

[[permissions]]
from = "web-1"
to = "db-1"
protocol = "icmp""#,
        );

        let relay = HttpsUrl::parse("https://relay.example.com").unwrap();
        let id = ConnectorId::parse("00000000-0000-4000-8000-000000000003").unwrap();
        let added = with_connector(&text, "app-1", id, address(4), &relay, None);
        assert!(added.starts_with(&text));
        assert!(!added.contains("\nssh = "), "{added}");

        let compiled = compile(&added);
        let names: Vec<&str> = compiled
            .connectors
            .iter()
            .map(|connector| connector.name.as_str())
            .collect();
        assert_eq!(names, ["web-1", "db-1", "app-1"]);
        let app = &compiled.connectors[2];
        assert_eq!(app.id, id);
        assert_eq!(app.address, address(4));
        assert_eq!(app.relays, [relay]);
        assert_eq!(compiled.connectors[0].policy.may_reach().len(), 1);
    }

    #[test]
    fn a_connector_reached_by_ssh_keeps_its_destination() {
        let dir = scratch("with-ssh");
        init(&dir, "relay.example.com").unwrap();
        let text = permissions_in(&dir);
        let relay = HttpsUrl::parse("https://relay.example.com").unwrap();
        let id = ConnectorId::parse("00000000-0000-4000-8000-000000000003").unwrap();
        let added = with_connector(&text, "web-1", id, address(2), &relay, Some("admin@web-1"));
        // After `relays`, as the last line of the block.
        assert!(added.ends_with("\"]\nssh = \"admin@web-1\"\n"), "{added}");
        assert_eq!(
            compile(&added).connectors[0].ssh.as_deref(),
            Some("admin@web-1")
        );
    }

    #[test]
    fn the_relay_url_is_what_init_was_given() {
        let named = scratch("url-name");
        init(&named, "relay.example.com").unwrap();
        assert_eq!(
            relay_url(&named).unwrap(),
            HttpsUrl::parse("https://relay.example.com").unwrap()
        );

        let numbered = scratch("url-ip");
        init(&numbered, "192.0.2.10").unwrap();
        assert_eq!(
            relay_url(&numbered).unwrap(),
            HttpsUrl::parse("https://192.0.2.10").unwrap()
        );
    }

    #[test]
    fn a_name_that_cannot_be_a_folder_is_refused() {
        for name in ["", ".", "..", "a/b", "a\\b", "a\"b", "a\nb"] {
            assert!(check_name(name).is_err(), "{name:?} was accepted");
        }
        check_name("web-1").unwrap();
    }

    #[test]
    fn the_lowest_free_address_is_taken() {
        let network =
            OverlayNetwork::parse("5f0c2c8e-5d4b-4f7e-9a51-3b2f6f1d9e20", NETWORK_RANGE).unwrap();
        assert_eq!(lowest_free_address(network, &[]), Some(address(2)));
        assert_eq!(
            lowest_free_address(network, &[address(2), address(4)]),
            Some(address(3))
        );

        let every: Vec<OverlayAddress> = network
            .range()
            .hosts()
            .map(OverlayAddress::new)
            .filter(|address| network.can_assign(*address))
            .collect();
        assert_eq!(every.len(), 253);
        assert_eq!(lowest_free_address(network, &every), None);
    }

    #[test]
    fn a_refused_add_changes_nothing() {
        let not_set_up = scratch("add-not-set-up");
        let refusal = add(&not_set_up, "web-1").unwrap_err().to_string();
        assert!(refusal.contains("not set up"), "{refusal}");
        assert!(!not_set_up.exists());

        let dir = scratch("add-refused");
        init(&dir, "relay.example.com").unwrap();
        add(&dir, "web-1").unwrap();
        std::fs::write(join_file(&dir, "db-1"), "left by an add that stopped").unwrap();
        let before = files_in(&dir);
        for (name, says) in [
            ("a/b", "cannot be a connector's name"),
            ("web 1", "cannot be a connector's name"),
            (".hidden", "cannot be a connector's name"),
            ("web-1", "already exists"),
            ("db-1", "already exists"),
        ] {
            let refusal = add(&dir, name).unwrap_err().to_string();
            assert!(refusal.contains(says), "{name}: {refusal}");
            assert!(refusal.contains("othing was changed"), "{name}: {refusal}");
            assert_eq!(files_in(&dir), before, "{name}");
        }

        let mut broken = permissions_in(&dir);
        broken.push_str("\nnot toml\n");
        std::fs::write(dir.join(PERMISSIONS_FILE), &broken).unwrap();
        let before = files_in(&dir);
        let refusal = add(&dir, "app-1").unwrap_err().to_string();
        assert!(refusal.contains("does not check as it stands"), "{refusal}");
        assert_eq!(files_in(&dir), before);
    }

    #[test]
    fn two_adds_take_the_next_addresses() {
        let dir = scratch("add-two");
        init(&dir, "relay.example.com").unwrap();
        let initial = permissions_in(&dir);

        let said = add(&dir, "web-1").unwrap();
        let web_before = compile(&permissions_in(&dir)).connectors[0].clone();
        add(&dir, "db-1").unwrap();

        let text = permissions_in(&dir);
        assert!(text.starts_with(&initial), "{text}");
        let compiled = compile(&text);
        let addresses: Vec<OverlayAddress> = compiled
            .connectors
            .iter()
            .map(|connector| connector.address)
            .collect();
        assert_eq!(addresses, [address(2), address(3)]);
        assert_eq!(
            web_before.relays,
            [HttpsUrl::parse("https://relay.example.com").unwrap()]
        );
        assert_eq!(
            compiled.connectors[0], web_before,
            "web-1 needs nothing new"
        );

        let signed = std::fs::read(dir.join(SIGNED_FILE)).unwrap();
        assert_eq!(chord_proto::signed_file::decode(&signed).unwrap().len(), 2);

        let file = join_file(&dir, "web-1");
        let joining = Joining::from_text(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(joining.name, "web-1");
        assert_eq!(joining.check().unwrap(), web_before.id);
        let documents = chord_proto::signed_file::decode(&joining.signed).unwrap();
        assert_eq!(documents.len(), 1);
        assert_eq!(documents[0].connector_id, web_before.id.to_string());
        let connectors: Vec<PathBuf> = files_in(&dir.join(CONNECTORS_DIR)).into_keys().collect();
        assert_eq!(
            connectors,
            ["db-1.crt", "db-1.join", "web-1.crt", "web-1.join"].map(PathBuf::from)
        );
        assert_eq!(
            std::fs::read_to_string(connector_certificate(&dir, "web-1")).unwrap(),
            joining.certificate_pem
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the file holds the private key");
        }

        assert!(said.contains(&file.display().to_string()), "{said}");
        assert!(
            said.contains("sudo chord connector join web-1.join"),
            "{said}"
        );
        assert!(said.contains("private key"), "{said}");
        assert!(said.contains("delete the file on both machines"), "{said}");
        assert!(
            said.contains("The relay admits web-1 as soon as the file is signed"),
            "{said}"
        );
        assert!(!said.to_lowercase().contains("restart the relay"), "{said}");
        assert!(said.contains("100.96.0.2"), "{said}");
    }

    fn permission(from: &str, to: &str, protocol: GrantProtocol, ports: &[&str]) -> NewPermission {
        NewPermission {
            from: from.to_owned(),
            to: to.to_owned(),
            protocol,
            ports: ports.iter().map(|&port| port.to_owned()).collect(),
            behind: None,
        }
    }

    /// A folder `init` set up, with `names` added.
    fn with_connectors(scratch_name: &str, names: &[&str]) -> PathBuf {
        let dir = scratch(scratch_name);
        init(&dir, "relay.example.com").unwrap();
        for name in names {
            add(&dir, name).unwrap();
        }
        dir
    }

    fn connector<'a>(
        compiled: &'a Compiled,
        name: &str,
    ) -> &'a chord_ca::permissions::CompiledConnector {
        compiled
            .connectors
            .iter()
            .find(|connector| connector.name == name)
            .unwrap()
    }

    #[test]
    fn a_permission_appended_compiles() {
        let dir = with_connectors("allow-append", &["web-1", "db-1"]);
        let text = permissions_in(&dir);
        let tcp = with_permission(
            &text,
            "web-1",
            "db-1",
            GrantProtocol::Tcp,
            &["5432".to_owned()],
            None,
        );
        let both = with_permission(
            &tcp,
            "web-1",
            "db-1",
            GrantProtocol::Any,
            &[],
            Some("10.0.5.0/24"),
        );
        assert!(both.starts_with(&text));

        let compiled = compile(&both);
        let reaches = connector(&compiled, "web-1").policy.may_reach();
        assert_eq!(reaches.len(), 2, "{both}");
        assert_eq!(connector(&compiled, "db-1").policy.reachable_by().len(), 2);
    }

    #[test]
    fn a_name_cannot_add_a_line() {
        let dir = with_connectors("allow-quoted", &["web-1", "db-1"]);
        let text = permissions_in(&dir);
        let sneaky = "web-1\"\nprotocol = \"any";
        let written = with_permission(&text, sneaky, "db-1", GrantProtocol::Icmp, &[], None);
        let refusal = PermissionsFile::parse(&written)
            .unwrap()
            .compile()
            .unwrap_err()
            .to_string();
        assert!(refusal.contains("no connector called"), "{refusal}");
    }

    #[test]
    fn a_second_port_changes_only_that_ports_line() {
        let dir = with_connectors("allow-ports-line", &["web-1", "db-1"]);
        let mut text = permissions_in(&dir);
        text.push_str(
            "\n# Postgres, for the web tier.\n[[permissions]]\nfrom = \"web-1\"\nto = \"db-1\"\nprotocol = \"tcp\"\nports = [\"5432\"] # the primary\n# The replica comes later.\n",
        );
        let line = ports_line(&text, "web-1", "db-1", GrantProtocol::Tcp, None).unwrap();
        assert_eq!(line.get_ref(), &["5432"]);
        let changed = with_ports(&text, &line, &["5432".to_owned(), "6432".to_owned()]).unwrap();
        assert_eq!(changed, text.replace("[\"5432\"]", "[\"5432\", \"6432\"]"));

        let compiled = compile(&changed);
        let grant = &connector(&compiled, "web-1").policy.may_reach()[0];
        assert_eq!(
            grant.ports(),
            [
                PortRange::new(5432, 5432).unwrap(),
                PortRange::new(6432, 6432).unwrap()
            ]
        );
        assert!(ports_line(&text, "web-1", "db-1", GrantProtocol::Udp, None).is_none());
    }

    #[test]
    fn the_flags_say_one_protocol() {
        let parse = |words: &[&str]| {
            ServerCommand::try_parse_from(
                ["chord server", "allow", "web-1", "db-1"]
                    .iter()
                    .chain(words),
            )
        };
        let requested = |words: &[&str]| {
            let allowed = match parse(words).unwrap().action {
                Action::Allow {
                    protocol, behind, ..
                } => {
                    let (protocol, ports) = protocol.requested();
                    Some((protocol, ports.map(split_ports), behind))
                }
                _ => None,
            };
            allowed.unwrap()
        };

        assert_eq!(
            requested(&["--tcp", "5432,8000-8099"]),
            (
                GrantProtocol::Tcp,
                Some(vec!["5432".to_owned(), "8000-8099".to_owned()]),
                None
            )
        );
        assert_eq!(requested(&["--tcp"]), (GrantProtocol::Tcp, None, None));
        assert_eq!(requested(&["--udp", "53"]).0, GrantProtocol::Udp);
        assert_eq!(requested(&["--icmp"]), (GrantProtocol::Icmp, None, None));
        assert_eq!(
            requested(&["--any", "--behind", "10.0.5.0/24"]),
            (GrantProtocol::Any, None, Some("10.0.5.0/24".to_owned()))
        );
        for refused in [&[][..], &["--tcp", "5432", "--icmp"], &["--icmp", "7"]] {
            assert!(parse(refused).is_err(), "{refused:?} was accepted");
        }
    }

    #[test]
    fn a_refused_allow_changes_nothing() {
        let not_set_up = scratch("allow-not-set-up");
        let refusal = allow(
            &not_set_up,
            &permission("web-1", "db-1", GrantProtocol::Icmp, &[]),
            &Remote::new,
        )
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("not set up"), "{refusal}");
        assert!(!not_set_up.exists());

        let dir = with_connectors("allow-refused", &["web-1", "db-1"]);
        let before = files_in(&dir);
        let behind_in_the_network = NewPermission {
            behind: Some("100.96.0.128/25".to_owned()),
            ..permission("web-1", "db-1", GrantProtocol::Any, &[])
        };
        for (new, says) in [
            (
                permission("web-1", "db-2", GrantProtocol::Icmp, &[]),
                "chord server add db-2",
            ),
            (
                permission("web-1", "db-1", GrantProtocol::Tcp, &["99999"]),
                "is not a port",
            ),
            (
                permission("web-1", "web-1", GrantProtocol::Icmp, &[]),
                "reach itself",
            ),
            (behind_in_the_network, "overlaps"),
        ] {
            let refusal = allow(&dir, &new, &Remote::new).unwrap_err().to_string();
            assert!(refusal.contains(says), "{says}: {refusal}");
            assert!(refusal.contains("othing was changed"), "{says}: {refusal}");
            assert_eq!(files_in(&dir), before, "{says}");
        }

        let mut broken = permissions_in(&dir);
        broken.push_str("\nnot toml\n");
        std::fs::write(dir.join(PERMISSIONS_FILE), &broken).unwrap();
        let before = files_in(&dir);
        let refusal = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Icmp, &[]),
            &Remote::new,
        )
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("does not check as it stands"), "{refusal}");
        assert!(refusal.contains("chord server allow"), "{refusal}");
        assert_eq!(files_in(&dir), before);
    }

    #[test]
    fn in_words_says_what_was_signed() {
        let range = |first, last| PortRange::new(first, last).unwrap();
        for (protocol, ports, said) in [
            (
                GrantProtocol::Tcp,
                vec![range(5432, 5432)],
                "on TCP port 5432",
            ),
            (
                GrantProtocol::Tcp,
                vec![range(5432, 5432), range(8000, 8099)],
                "on TCP ports 5432 and 8000 to 8099",
            ),
            (
                GrantProtocol::Udp,
                vec![range(53, 53), range(123, 123), range(8000, 8099)],
                "on UDP ports 53, 123 and 8000 to 8099",
            ),
            (
                GrantProtocol::Tcp,
                vec![range(8000, 8099)],
                "on TCP ports 8000 to 8099",
            ),
            (GrantProtocol::Tcp, vec![], "on every TCP port"),
            (GrantProtocol::Icmp, vec![], "by ping (ICMP)"),
            (GrantProtocol::Any, vec![], "on every protocol and port"),
        ] {
            assert_eq!(in_words(protocol, &ports), said);
        }
        assert_eq!(
            in_reach("db-1", Some("10.0.5.0/24".parse().unwrap())),
            "10.0.5.0/24 behind db-1"
        );
    }

    #[test]
    fn allow_signs_both_ends() {
        let dir = with_connectors("allow-signs", &["web-1", "db-1", "app-1"]);
        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["5432"]),
            &Remote::new,
        )
        .unwrap();

        let compiled = compile(&permissions_in(&dir));
        let db = connector(&compiled, "db-1").address;
        let web = connector(&compiled, "web-1").address;
        let reaching = connector(&compiled, "web-1").policy.may_reach();
        assert_eq!(reaching.len(), 1);
        assert_eq!(reaching[0].address(), db);
        assert_eq!(reaching[0].ports(), [PortRange::new(5432, 5432).unwrap()]);
        assert_eq!(
            connector(&compiled, "db-1").policy.reachable_by()[0].address(),
            web
        );
        assert_eq!(connector(&compiled, "app-1").policy.may_reach(), []);

        let files = std::fs::read_dir(dir.join(CONNECTORS_DIR)).unwrap().count();
        assert_eq!(
            files, 6,
            "allow writes nothing for the connectors' machines"
        );

        assert!(
            said.starts_with("web-1 may now reach db-1 on TCP port 5432.\n"),
            "{said}"
        );
        assert!(said.contains("one way: db-1 cannot reach web-1"), "{said}");
        assert!(
            said.contains(&dir.join(SIGNED_FILE).display().to_string()),
            "{said}"
        );
        assert!(
            said.contains("/var/lib/chord/identity/permissions.signed"),
            "{said}"
        );
        assert!(!said.contains("app-1"), "{said}");
        assert!(said.contains("Then restart web-1 and db-1.\n"), "{said}");
        assert!(!said.contains("relay"), "{said}");
    }

    #[test]
    fn a_second_port_joins_the_permission() {
        let dir = with_connectors("allow-second-port", &["web-1", "db-1"]);
        allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["5432"]),
            &Remote::new,
        )
        .unwrap();

        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["6432"]),
            &Remote::new,
        )
        .unwrap();
        assert!(said.contains("on TCP ports 5432 and 6432"), "{said}");
        let text = permissions_in(&dir);
        assert_eq!(text.matches("[[permissions]]").count(), 1, "{text}");
        assert!(text.contains("ports = [\"5432\", \"6432\"]"), "{text}");

        let before = files_in(&dir);
        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["6432"]),
            &Remote::new,
        )
        .unwrap();
        assert!(said.contains("already"), "{said}");
        assert_eq!(files_in(&dir), before);

        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &[]),
            &Remote::new,
        )
        .unwrap();
        assert!(said.contains("on every TCP port"), "{said}");
        assert!(permissions_in(&dir).contains("ports = []"));

        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["5432"]),
            &Remote::new,
        )
        .unwrap();
        assert!(said.contains("already"), "{said}");

        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Icmp, &[]),
            &Remote::new,
        )
        .unwrap();
        assert!(said.contains("by ping (ICMP)"), "{said}");
        assert_eq!(permissions_in(&dir).matches("[[permissions]]").count(), 2);
    }

    #[test]
    fn a_port_is_appended_and_its_connector_holds_it() {
        let dir = with_connectors("port-append", &["app-1", "db-1"]);
        let before = permissions_in(&dir);
        let said = port(&dir, "app-1", "15432", "10.0.5.21:5432", &Remote::new).unwrap();

        let text = permissions_in(&dir);
        assert!(text.starts_with(&before), "{text}");
        let compiled = compile(&text);
        let held = Port::new(
            PortRange::new(15432, 15432).unwrap(),
            Ipv4Addr::new(10, 0, 5, 21),
            5432,
        )
        .unwrap();
        assert_eq!(connector(&compiled, "app-1").ports, [held]);
        assert_eq!(connector(&compiled, "db-1").ports, []);

        assert!(
            said.starts_with("app-1 has the port 15432, which stands for 10.0.5.21:5432.\n"),
            "{said}"
        );
        assert!(
            said.contains(&dir.join(SIGNED_FILE).display().to_string()),
            "{said}"
        );
        assert!(said.contains("Then restart app-1."), "{said}");
        assert!(
            said.contains("carries nothing until a permission from app-1 covers 10.0.5.21:5432"),
            "{said}"
        );

        allow(
            &dir,
            &NewPermission {
                behind: Some("10.0.5.0/24".to_owned()),
                ..permission("app-1", "db-1", GrantProtocol::Tcp, &["5432"])
            },
            &Remote::new,
        )
        .unwrap();
        let said = port(&dir, "app-1", "9000-9009", "10.0.5.30", &Remote::new).unwrap();
        assert!(said.contains("10.0.5.30 on ports 9000 to 9009"), "{said}");
        assert!(said.contains("carries nothing until"), "{said}");
        let said = port(&dir, "app-1", "25432", "10.0.5.22:5432", &Remote::new).unwrap();
        assert!(
            said.contains("A permission from app-1 covers 10.0.5.22:5432"),
            "{said}"
        );
    }

    #[test]
    fn the_same_port_twice_says_already() {
        let dir = with_connectors("port-twice", &["app-1"]);
        port(&dir, "app-1", "15432", "10.0.5.21:5432", &Remote::new).unwrap();
        let before = files_in(&dir);

        let said = port(&dir, "app-1", "15432", "10.0.5.21:5432", &Remote::new).unwrap();
        assert!(said.contains("already"), "{said}");
        assert_eq!(files_in(&dir), before);
    }

    #[test]
    fn a_refused_port_changes_nothing() {
        let not_set_up = scratch("port-not-set-up");
        let refusal = port(
            &not_set_up,
            "app-1",
            "15432",
            "10.0.5.21:5432",
            &Remote::new,
        )
        .unwrap_err()
        .to_string();
        assert!(refusal.contains("not set up"), "{refusal}");
        assert!(!not_set_up.exists());

        let dir = with_connectors("port-refused", &["app-1"]);
        port(&dir, "app-1", "15432", "10.0.5.21:5432", &Remote::new).unwrap();
        let before = files_in(&dir);
        for (local, to, says) in [
            ("15432", "10.0.5.21:5432", "chord server add db-1"),
            ("99999", "10.0.5.21:5432", "is not a port"),
            ("9000-9009", "10.0.5.30:80", "cannot all go to port 80"),
            ("15432", "10.0.5.22:5432", "already a port on"),
            ("16432", "somewhere:5432", "IPv4 address"),
        ] {
            let connector = if says.contains("db-1") {
                "db-1"
            } else {
                "app-1"
            };
            let refusal = port(&dir, connector, local, to, &Remote::new)
                .unwrap_err()
                .to_string();
            assert!(refusal.contains(says), "{says}: {refusal}");
            assert!(refusal.contains("othing was changed"), "{says}: {refusal}");
            assert_eq!(files_in(&dir), before, "{says}");
        }
    }

    /// A wait that gives up quickly, for tests.
    const QUICK: Wait = Wait {
        tries: 3,
        every: Duration::from_millis(10),
    };

    /// How the stand-in answers as a machine with `chord` installed, whose
    /// connector is up as soon as it starts.
    const A_MACHINE: &str = "  'chord version') echo 'chord 1.0' ;;\n  \
         'command -v chord') echo /usr/local/bin/chord ;;\n  \
         'systemctl is-active chord-connector') echo active ;;\n  \
         journalctl*) echo 'tunnel established; forwarding packets; press Ctrl-C to disconnect' ;;";

    const UPLOAD: &str = r#"sh -c 'umask 077; f=$(mktemp) && cat > "$f" && echo "$f"'"#;

    /// A stand-in in `scratch_name`'s folder answering `first`, then as
    /// [`A_MACHINE`], and each upload with a new temporary file's path.
    fn stand_in(scratch_name: &str, first: &str) -> StandIn {
        StandIn::new(
            &scratch(scratch_name),
            &format!("{first}\n{A_MACHINE}\n{UPLOADS}"),
        )
    }

    fn add_through(dir: &Path, ssh: &StandIn, name: &str, wait: Wait) -> Result<String> {
        add_over_ssh(
            dir,
            name,
            &Remote::with_program(name, &ssh.program),
            None,
            wait,
        )
    }

    /// The calls made on the person's terminal: the ones that run `sudo`.
    fn on_the_terminal(ssh: &StandIn) -> Vec<Call> {
        ssh.calls()
            .into_iter()
            .filter(|call| call.terminal == "-t")
            .collect()
    }

    #[test]
    fn add_over_ssh_joins_the_machine_from_memory() {
        let dir = with_connectors("ssh-add", &[]);
        let ssh = stand_in("ssh-add-stand-in", "");
        let said = add_through(&dir, &ssh, "web-1", QUICK).unwrap();

        let compiled = compile(&permissions_in(&dir));
        assert_eq!(connector(&compiled, "web-1").ssh.as_deref(), Some("web-1"));
        assert!(permissions_in(&dir).contains("\nssh = \"web-1\"\n"));
        assert!(
            !join_file(&dir, "web-1").exists(),
            "no file on this machine"
        );

        let calls = ssh.calls();
        let sent = String::from_utf8(calls[2].stdin.clone().unwrap()).unwrap();
        let joining = Joining::from_text(&sent).unwrap();
        assert_eq!(joining.name, "web-1");
        assert_eq!(joining.check().unwrap(), connector(&compiled, "web-1").id);
        assert_eq!(
            std::fs::read_to_string(connector_certificate(&dir, "web-1")).unwrap(),
            joining.certificate_pem
        );

        assert!(said.starts_with("web-1 is added"), "{said}");
        assert!(said.ends_with("web-1 is connected.\n"), "{said}");
    }

    /// Two uploads as the login, then one `sudo` for all the root work,
    /// which is given the two files and removes them.
    #[test]
    fn the_connector_joins_and_becomes_a_service_under_one_sudo() {
        let dir = with_connectors("ssh-service", &[]);
        let ssh = stand_in("ssh-service-stand-in", "");
        add_through(&dir, &ssh, "web-1", QUICK).unwrap();

        let calls = ssh.calls();
        let shapes: Vec<(&str, &str)> = calls[..5]
            .iter()
            .map(|call| (call.terminal.as_str(), call.command.as_str()))
            .collect();
        assert_eq!(
            shapes[..4],
            [
                ("-T", "chord version"),
                ("-T", "command -v chord"),
                ("-T", UPLOAD),
                ("-T", UPLOAD),
            ]
        );
        assert_eq!(
            calls[3].stdin.as_deref(),
            Some(service_unit("/usr/local/bin/chord").as_bytes())
        );

        let root = &calls[4];
        assert_eq!(root.terminal, "-t");
        assert!(
            root.command
                .starts_with("sh -c 'script=$1; shift; sudo sh -c"),
            "{}",
            root.command
        );
        assert!(
            root.command.ends_with(" '/tmp/tmp.2' '/tmp/tmp.3'"),
            "{}",
            root.command
        );
        let work = [
            "connector join - --no-start < \"$1\"",
            "install -m 644 \"$2\" /etc/systemd/system/chord-connector.service",
            "systemctl daemon-reload",
            "systemctl enable --now chord-connector",
        ];
        let at: Vec<usize> = work
            .iter()
            .map(|step| root.command.find(step).unwrap())
            .collect();
        assert!(at.is_sorted(), "{}", root.command);
        assert_eq!(on_the_terminal(&ssh).len(), 1, "sudo asks once");
    }

    #[test]
    fn a_machine_without_chord_changes_nothing() {
        let dir = with_connectors("ssh-no-chord", &[]);
        let before = files_in(&dir);
        let ssh = stand_in(
            "ssh-no-chord-stand-in",
            "  'chord version') echo 'sh: chord: not found'; exit 127 ;;",
        );
        let error = add_through(&dir, &ssh, "web-1", QUICK)
            .unwrap_err()
            .to_string();
        assert!(error.contains("check chord is installed failed"), "{error}");
        assert!(
            error.contains("chord must be installed on web-1 before web-1 can join there"),
            "{error}"
        );
        assert!(
            error.contains("chord server add web-1 --ssh web-1"),
            "{error}"
        );
        assert_eq!(files_in(&dir), before);
        assert_eq!(ssh.commands(), ["chord version"]);
    }

    #[test]
    fn a_failed_join_puts_both_files_back() {
        let dir = with_connectors("ssh-join-fails", &["db-1"]);
        let before = files_in(&dir);
        let ssh = stand_in(
            "ssh-join-fails-stand-in",
            "  *'connector join'*) echo 'this machine has already joined as db-1'; exit 1 ;;",
        );
        let error = add_through(&dir, &ssh, "web-1", QUICK)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(
                "web-1: join as web-1, and start it as the chord-connector service failed"
            ),
            "{error}"
        );
        assert!(error.contains("already joined as db-1"), "{error}");
        assert!(
            error.contains("What was sent to web-1 for it was removed again."),
            "{error}"
        );
        assert!(error.contains("are as they were before"), "{error}");
        assert_eq!(files_in(&dir), before);
        assert_eq!(ssh.calls().len(), 5, "nothing after the failed step");
    }

    #[test]
    fn a_failed_upload_puts_both_files_back_and_removes_what_was_sent() {
        let dir = with_connectors("ssh-upload-fails", &[]);
        let before = files_in(&dir);
        let ssh = stand_in(
            "ssh-upload-fails-stand-in",
            "  *mktemp*) [ \"$(seen mktemp)\" -eq 2 ] && exit 1; echo \"/tmp/tmp.$n\" ;;",
        );
        let error = add_through(&dir, &ssh, "web-1", QUICK)
            .unwrap_err()
            .to_string();
        assert!(error.contains("send the service's unit failed"), "{error}");
        assert!(error.contains("Nothing was changed on web-1"), "{error}");
        assert_eq!(files_in(&dir), before);
        assert_eq!(ssh.commands().last().unwrap(), "rm -f '/tmp/tmp.2'");
        assert_eq!(on_the_terminal(&ssh), []);
    }

    #[test]
    fn add_over_ssh_waits_for_the_connector_to_connect() {
        let dir = with_connectors("ssh-wait", &[]);
        let ssh = stand_in(
            "ssh-wait-stand-in",
            "  journalctl*) [ \"$(seen journalctl)\" -ge 2 ] && echo 'forwarding packets' ;;",
        );
        let said = add_through(&dir, &ssh, "web-1", QUICK).unwrap();
        assert!(said.ends_with("web-1 is connected.\n"), "{said}");
        let looked = ssh
            .commands()
            .iter()
            .filter(|command| command.starts_with("journalctl"))
            .count();
        assert_eq!(looked, 2);
    }

    /// A login that may not read the system's log waits under one `sudo`.
    #[test]
    fn a_log_only_root_may_read_is_waited_on_under_one_sudo() {
        let dir = with_connectors("ssh-wait-root", &[]);
        let ssh = stand_in(
            "ssh-wait-root-stand-in",
            "  journalctl*) echo 'No journal files were opened due to insufficient permissions.' ;;",
        );
        let said = add_through(&dir, &ssh, "web-1", QUICK).unwrap();
        assert!(said.ends_with("web-1 is connected.\n"), "{said}");

        let terminal = on_the_terminal(&ssh);
        assert_eq!(terminal.len(), 2, "the set-up, then the wait");
        assert!(
            terminal[1]
                .command
                .contains("journalctl -u chord-connector -o cat --since -5min | grep -q -F")
        );
        assert!(
            terminal[1].command.contains("-lt 3 ]"),
            "{}",
            terminal[1].command
        );
        let as_login = ssh
            .commands()
            .iter()
            .filter(|command| command.starts_with("journalctl"))
            .count();
        assert_eq!(as_login, 1);
    }

    #[test]
    fn a_connector_that_never_connects_is_left_as_it_is() {
        let dir = with_connectors("ssh-never", &[]);
        let ssh = stand_in(
            "ssh-never-stand-in",
            "  journalctl*) echo 'reaching the relay' ;;",
        );
        let said = add_through(&dir, &ssh, "web-1", QUICK).unwrap();
        assert!(
            said.ends_with(
                "web-1 is set up and started, but has not connected yet. On web-1: journalctl -u chord-connector\n"
            ),
            "{said}"
        );
        assert!(
            connector(&compile(&permissions_in(&dir)), "web-1")
                .ssh
                .is_some()
        );
    }

    /// web-1 and db-1, each added with `--ssh`, and `others` added without.
    fn reached_by_ssh(scratch_name: &str, others: &[&str]) -> PathBuf {
        let dir = with_connectors(scratch_name, others);
        let ssh = stand_in(&format!("{scratch_name}-adding"), "");
        for name in ["web-1", "db-1"] {
            add_through(&dir, &ssh, name, QUICK).unwrap();
        }
        dir
    }

    /// Whether `call` is the one `sudo` that puts a signed file in place
    /// and restarts the connector.
    fn puts_in_place(call: &Call) -> bool {
        call.terminal == "-t"
            && call.command.contains("install -m 600 \"$1\" ")
            && call
                .command
                .contains("/var/lib/chord/identity/permissions.signed")
            && call
                .command
                .contains("&& systemctl restart chord-connector")
    }

    #[test]
    fn allow_puts_the_file_on_each_end_reached_by_ssh() {
        let dir = reached_by_ssh("ssh-allow-both", &[]);
        let ssh = stand_in("ssh-allow-both-stand-in", "");
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["5432"]),
            &reach,
        )
        .unwrap();

        let signed = std::fs::read(dir.join(SIGNED_FILE)).unwrap();
        let calls = ssh.calls();
        let destinations: Vec<&str> = calls.iter().map(|call| call.destination.as_str()).collect();
        assert_eq!(destinations, ["web-1", "web-1", "db-1", "db-1"]);
        for pair in calls.chunks(2) {
            assert_eq!(pair[0].command, UPLOAD);
            assert_eq!(pair[0].stdin.as_deref(), Some(&signed[..]));
            assert!(puts_in_place(&pair[1]), "{}", pair[1].command);
        }
        assert!(
            calls[1].command.ends_with(" '/tmp/tmp.0'"),
            "{}",
            calls[1].command
        );
        assert!(
            said.contains("web-1: the new file is in place and it has restarted.\n"),
            "{said}"
        );
        assert!(
            said.contains("db-1: the new file is in place and it has restarted.\n"),
            "{said}"
        );
        assert!(!said.contains("Copy"), "{said}");
    }

    #[test]
    fn an_end_without_ssh_is_told_what_to_copy() {
        let dir = reached_by_ssh("ssh-allow-one", &["batch-1"]);
        let ssh = stand_in("ssh-allow-one-stand-in", "");
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = allow(
            &dir,
            &permission("batch-1", "db-1", GrantProtocol::Icmp, &[]),
            &reach,
        )
        .unwrap();

        assert!(ssh.calls().iter().all(|call| call.destination == "db-1"));
        assert!(
            said.contains("db-1: the new file is in place and it has restarted.\n"),
            "{said}"
        );
        assert!(
            said.contains("batch-1 needs the new signed file. Copy\n"),
            "{said}"
        );
        assert!(said.contains("Then restart batch-1.\n"), "{said}");
        assert!(!said.contains("Then restart db-1"), "{said}");
    }

    #[test]
    fn a_failed_copy_names_the_machine_and_the_way_by_hand() {
        let dir = reached_by_ssh("ssh-allow-fails", &[]);
        let ssh = StandIn::new(
            &scratch("ssh-allow-fails-stand-in"),
            "  *mktemp*) [ \"$(seen mktemp)\" -eq 1 ] && exit 1; echo \"/tmp/tmp.$n\" ;;",
        );
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Icmp, &[]),
            &reach,
        )
        .unwrap();

        assert!(
            said.contains("web-1: send the new signed file failed"),
            "{said}"
        );
        assert!(
            said.contains("web-1: the new file is signed all the same, so copy "),
            "{said}"
        );
        assert!(
            said.contains("db-1: the new file is in place and it has restarted.\n"),
            "{said}"
        );
        let web_restarted = ssh
            .calls()
            .iter()
            .any(|call| call.destination == "web-1" && call.terminal == "-t");
        assert!(!web_restarted);
    }

    #[test]
    fn port_puts_the_file_on_its_connector() {
        let dir = reached_by_ssh("ssh-port", &[]);
        let ssh = stand_in("ssh-port-stand-in", "");
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = port(&dir, "web-1", "15432", "10.0.5.21:5432", &reach).unwrap();

        let calls = ssh.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].command, UPLOAD);
        assert!(puts_in_place(&calls[1]), "{}", calls[1].command);
        assert!(
            said.contains("web-1: the new file is in place and it has restarted.\n"),
            "{said}"
        );
        assert!(!said.contains("Copy"), "{said}");
    }

    const AN_HOUR: Duration = Duration::from_secs(60 * 60);

    fn development() -> TrustDomain {
        TrustDomain::parse(TrustDomain::DEVELOPMENT).unwrap()
    }

    /// Leaves the relay's certificate an hour to live.
    fn relay_expires_soon(dir: &Path) {
        let (dns_names, addresses) = relay_address(dir).unwrap();
        DevPki::open(dir, development())
            .unwrap()
            .issue_relay_certificate_lasting(
                &RelayName::parse(RELAY_NAME).unwrap(),
                &dns_names,
                &addresses,
                AN_HOUR,
            )
            .unwrap();
    }

    /// Leaves `name`'s certificate, as the folder knows it, an hour to live.
    fn connector_expires_soon(dir: &Path, name: &str) {
        let id = connector(&compile(&permissions_in(dir)), name).id;
        let identity = DevPki::open(dir, development())
            .unwrap()
            .identity_lasting(id, AN_HOUR)
            .unwrap();
        std::fs::write(connector_certificate(dir, name), identity.certificate_pem).unwrap();
    }

    /// Leaves the signed file an hour to live.
    fn signed_file_expires_soon(dir: &Path) {
        let compiled = compile(&permissions_in(dir));
        let signed = chord_ca::sign::sign(dir, development(), &compiled, AN_HOUR).unwrap();
        std::fs::write(dir.join(SIGNED_FILE), signed).unwrap();
    }

    fn status_of(dir: &Path) -> String {
        crate::status::describe(dir, &dir.join("no-identity")).unwrap()
    }

    /// web-1 added with `--ssh`; db-1 by hand, and its join file deleted
    /// since, as `add` says to.
    fn web_by_ssh_and_db_by_hand(scratch_name: &str) -> PathBuf {
        let dir = with_connectors(scratch_name, &["db-1"]);
        std::fs::remove_file(join_file(&dir, "db-1")).unwrap();
        let ssh = stand_in(&format!("{scratch_name}-adding"), "");
        add_through(&dir, &ssh, "web-1", QUICK).unwrap();
        dir
    }

    #[test]
    fn renewing_a_fresh_folder_changes_nothing() {
        let dir = with_connectors("renew-fresh", &["web-1"]);
        let before = files_in(&dir);
        assert_eq!(
            renew(&dir, &Remote::new).unwrap(),
            "Nothing expires within 30 days, so nothing was changed.\n"
        );
        assert_eq!(files_in(&dir), before);

        let empty = scratch("renew-empty");
        init(&empty, "relay.example.com").unwrap();
        let said = renew(&empty, &Remote::new).unwrap();
        assert!(said.starts_with("Nothing expires"), "{said}");
    }

    #[test]
    fn everything_about_to_expire_is_renewed() {
        let dir = web_by_ssh_and_db_by_hand("renew-all");
        relay_expires_soon(&dir);
        connector_expires_soon(&dir, "web-1");
        signed_file_expires_soon(&dir);
        // A certificate the folder does not hold counts as about to expire.
        std::fs::remove_file(connector_certificate(&dir, "db-1")).unwrap();
        assert!(status_of(&dir).contains("chord server renew"));

        let permissions = permissions_in(&dir);
        let ssh = stand_in("renew-all-stand-in", "");
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = renew(&dir, &reach).unwrap();

        assert!(
            said.contains(&format!(
                "the relay has a new certificate; stop `chord server run --dir {}` and start it again\n",
                dir.display()
            )),
            "{said}"
        );
        assert_eq!(
            relay_address(&dir).unwrap(),
            (vec!["relay.example.com".to_owned()], Vec::new())
        );
        assert_eq!(permissions_in(&dir), permissions);

        // Over SSH: the new identity, then the restart, under one sudo.
        let signed = std::fs::read(dir.join(SIGNED_FILE)).unwrap();
        let calls = ssh.calls();
        let shapes: Vec<(&str, &str)> = calls
            .iter()
            .map(|call| (call.terminal.as_str(), call.destination.as_str()))
            .collect();
        assert_eq!(shapes, [("-T", "web-1"), ("-T", "web-1"), ("-t", "web-1")]);
        let sent = String::from_utf8(calls[1].stdin.clone().unwrap()).unwrap();
        let joining = Joining::from_text(&sent).unwrap();
        let compiled = compile(&permissions);
        assert_eq!(joining.check().unwrap(), connector(&compiled, "web-1").id);
        assert_eq!(joining.signed, signed, "it carries the newest signed file");
        assert_eq!(
            std::fs::read_to_string(connector_certificate(&dir, "web-1")).unwrap(),
            joining.certificate_pem
        );
        let root = &calls[2].command;
        let join = root.find(" connector join \"$1\" --no-start").unwrap();
        let restart = root.find("&& systemctl restart chord-connector").unwrap();
        assert!(root.contains("/usr/local/bin/chord"), "{root}");
        assert!(join < restart, "{root}");
        assert!(
            said.contains("web-1: its new certificate is in place and it has restarted.\n"),
            "{said}"
        );

        // By hand: one file, which carries the newest signed file too.
        let text = std::fs::read_to_string(join_file(&dir, "db-1")).unwrap();
        let joining = Joining::from_text(&text).unwrap();
        assert_eq!(joining.check().unwrap(), connector(&compiled, "db-1").id);
        assert_eq!(joining.signed, signed);
        for line in [
            "On db-1, stop its connector and run `sudo chord connector join db-1.join`",
            "which starts it again with the new certificate",
            "delete the file on both machines",
        ] {
            assert!(said.contains(line), "{line}: {said}");
        }

        assert!(
            said.contains("permissions.signed is signed again (lasts a year).\n"),
            "{said}"
        );
        assert!(!said.contains("needs the new signed file"), "{said}");
        let (_, not_changed) = said.split_once("\nNot changed:\n").unwrap();
        assert!(
            not_changed.starts_with("  the authority expires "),
            "{said}"
        );
        assert_eq!(not_changed.lines().count(), 1, "{said}");
        assert!(!status_of(&dir).contains("renew"), "{}", status_of(&dir));
    }

    #[test]
    fn a_signed_file_renewed_alone_goes_to_every_connector() {
        let dir = web_by_ssh_and_db_by_hand("renew-signed");
        signed_file_expires_soon(&dir);
        let certificate = std::fs::read(connector_certificate(&dir, "web-1")).unwrap();
        let ssh = stand_in("renew-signed-stand-in", "");
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = renew(&dir, &reach).unwrap();

        let calls = ssh.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[0].stdin,
            Some(std::fs::read(dir.join(SIGNED_FILE)).unwrap())
        );
        assert!(puts_in_place(&calls[1]), "{}", calls[1].command);
        assert!(
            said.contains("db-1 needs the new signed file. Copy\n"),
            "{said}"
        );
        assert!(!said.contains("the relay has a new certificate"), "{said}");
        assert!(
            said.contains("Not changed:\n  the authority expires "),
            "{said}"
        );
        assert!(said.contains("  web-1's certificate expires "), "{said}");
        assert_eq!(
            std::fs::read(connector_certificate(&dir, "web-1")).unwrap(),
            certificate
        );
        assert!(!status_of(&dir).contains("renew"));
    }

    /// With the signed file good for months, a connector's file still
    /// carries it, as it stands.
    #[test]
    fn a_certificate_renewed_alone_leaves_the_signed_file() {
        let dir = web_by_ssh_and_db_by_hand("renew-certificate");
        connector_expires_soon(&dir, "db-1");
        let signed = std::fs::read(dir.join(SIGNED_FILE)).unwrap();
        renew(&dir, &Remote::new).unwrap();

        let text = std::fs::read_to_string(join_file(&dir, "db-1")).unwrap();
        assert_eq!(Joining::from_text(&text).unwrap().signed, signed);
        assert_eq!(std::fs::read(dir.join(SIGNED_FILE)).unwrap(), signed);
    }

    /// A machine that could not be reached still holds its old certificate,
    /// so the folder goes on saying so.
    #[test]
    fn a_machine_that_was_not_renewed_is_still_to_renew() {
        let dir = web_by_ssh_and_db_by_hand("renew-fails");
        connector_expires_soon(&dir, "web-1");
        let ssh = stand_in(
            "renew-fails-stand-in",
            "  *'connector join'*) echo 'it broke'; exit 1 ;;",
        );
        let reach = |destination: &str| Remote::with_program(destination, &ssh.program);
        let said = renew(&dir, &reach).unwrap();
        assert!(said.contains("it broke"), "{said}");
        assert!(
            said.contains(
                "web-1: its certificate is still the old one here, so run chord server renew"
            ),
            "{said}"
        );
        assert!(!said.contains("is in place"), "{said}");
        assert!(status_of(&dir).contains("(0 days), run `chord server renew"));
    }

    #[test]
    fn a_renewal_over_a_join_file_still_there_changes_nothing() {
        let dir = with_connectors("renew-refused", &["web-1"]);
        relay_expires_soon(&dir);
        connector_expires_soon(&dir, "web-1");
        let before = files_in(&dir);
        let refusal = renew(&dir, &Remote::new).unwrap_err().to_string();
        assert!(
            refusal.contains("web-1.join already exists, so nothing was changed"),
            "{refusal}"
        );
        assert_eq!(files_in(&dir), before);
    }

    /// The waiting for its log can need a second `sudo`, so the sentence
    /// before asking does not promise one.
    #[test]
    fn the_sentence_before_asking_says_sudo_may_ask_twice() {
        let said = what_will_happen("web-1", "web-1");
        assert!(
            said.ends_with(
                "sudo may ask for your password; twice if your login cannot read the machine's journal."
            ),
            "{said}"
        );
        assert!(!said.contains("at most once"), "{said}");
    }
}
