//! `chord server`: the one machine that signs and relays, for someone
//! hosting Chord themselves.
//!
//! ```text
//! chord server init --address relay.example.com
//! chord server run
//! chord server add web-1
//! chord server allow web-1 db-1 --tcp 5432
//! ```
//!
//! `init` makes, in one folder, everything a relay running from a signed
//! file needs: a certificate authority, the relay's certificate, a
//! permissions file naming the network and no connectors, and that file
//! signed. `run` is `chord relay run` with its paths filled in from the
//! folder. `add` gives a connector an identity and the lowest free address,
//! appends it to the permissions file and signs the file again. `allow`
//! appends a permission, or more ports to one already there, and signs the
//! file again. Each is a short sequence over `chord-ca` and `chord-relay`
//! and does nothing those cannot, so the folder is one that `chord ca …
//! --dir` and `chord relay run` read flag for flag, and every check of a
//! permission is the `ca` crate's.
//!
//! The folder is flat: `chord ca init`'s files as they always are, beside a
//! connector's `identity/` when the same machine runs one, and `connectors/`,
//! where `add` writes one file per connector, `<name>.join`, for the person
//! to copy to its machine and join with `chord connector join`. `permissions.toml` stays the one record of connectors and
//! permissions: `add` and `allow` append to it, and `allow` otherwise
//! changes only the value of one permission's `ports`, so every other line
//! a person wrote stays as it was.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use boring::x509::X509;
use chord_ca::permissions::{Compiled, PermissionsFile, port_range};
use chord_ca::{DEV_CA_LIFETIME, DevPki, DevPkiOptions, pki_files};
use chord_common::identity::identity_files;
use chord_common::{
    ConnectorId, Grant, GrantProtocol, HttpsUrl, OverlayAddress, OverlayNetwork, OverlayNetworkId,
    PortRange, RelayName, TrustDomain,
};
use chord_connector::config::DEFAULT_IDENTITY_DIR;
use chord_connector::join::Joining;
use clap::{Args, Parser, Subcommand};
use ipnet::Ipv4Net;
use serde::Deserialize;
use uuid::Uuid;

/// Beside the connector's default identity directory, `/var/lib/chord/identity`.
const DEFAULT_DIR: &str = "/var/lib/chord";

/// The relay's name in its certificate. Nothing checks it when the relay
/// runs from a signed file; it is the name the quickstart has always used.
const RELAY_NAME: &str = "file-1";

/// The quickstart's range, chosen by the owner for A29 with no flag to
/// change it: room for 253 connectors.
const NETWORK_RANGE: &str = "100.96.0.0/24";

const PERMISSIONS_FILE: &str = "permissions.toml";
const SIGNED_FILE: &str = "permissions.signed";

/// Where `add` writes each connector's file, inside the server's folder.
const CONNECTORS_DIR: &str = "connectors";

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
        Action::Add { name } => {
            print!("{}", add(&command.dir, &name)?);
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
            print!("{}", allow(&command.dir, &new)?);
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
fn init(dir: &Path, address: &str) -> Result<String> {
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
         a certificate authority, so this machine can sign (lasts a year)\n  \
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
fn add(dir: &Path, name: &str) -> Result<String> {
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
    let file = join_file(dir, name);
    if file.exists() {
        bail!(
            "{} already exists, so nothing was changed. If an earlier add stopped part way, remove it and run add again.",
            file.display()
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
    let added = with_connector(&text, name, id, address, &relay);
    let added_compiled = PermissionsFile::parse(&added)
        .and_then(|file| file.compile())
        .context("check the permissions file with the connector added")?;
    let trust_domain = TrustDomain::parse(TrustDomain::DEVELOPMENT)?;
    let signed = chord_ca::sign::sign(dir, trust_domain.clone(), &added_compiled, DEV_CA_LIFETIME)
        .context("sign the permissions file")?;

    // The connector's file first and the permissions file last, so a
    // failure part way leaves the permissions file as it was, and the file
    // left behind is refused above with what to do.
    write_join_file(dir, &file, name, id, trust_domain, &signed)?;
    replace(&dir.join(SIGNED_FILE), &signed)?;
    replace(&permissions_path, added.as_bytes())?;

    Ok(format!(
        "{name} is added: it has its own identity, and is at {address} inside Chord.\n\
         {PERMISSIONS_FILE} names it, and is signed again into {SIGNED_FILE} (lasts a year).\n\
         \n\
         Everything {name} needs to join is in this one file. It holds {name}'s private key, so copy it to {name} only by a way you trust:\n  \
         {file}\n\
         \n\
         Restart the relay, so it admits {name}. Then, on {name}, wherever you copied the file to:\n  \
         sudo chord connector join {name}.join\n\
         \n\
         Once {name} has joined, delete the file on both machines.\n\
         \n\
         {name} can reach nothing, and nothing can reach it, until a permission in {PERMISSIONS_FILE} says so.\n",
        file = file.display(),
    ))
}

/// Where `add` writes the one file a connector joins with.
fn join_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(CONNECTORS_DIR).join(format!("{name}.join"))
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
fn compile_as_it_stands(dir: &Path, command: &str) -> Result<(String, Compiled)> {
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
/// asked.
///
/// As in `add`, everything that can refuse is checked, and the new file
/// signed in memory, before anything is written, so a refusal changes
/// nothing. A permission already as wide as asked is said so, with nothing
/// written: what was asked for is already true.
fn allow(dir: &Path, new: &NewPermission) -> Result<String> {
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

    Ok(now_allowed(dir, new, &reached, &grant))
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
/// that it is one way, where each end's new signed file is, and what to
/// restart.
fn now_allowed(dir: &Path, new: &NewPermission, reached: &str, grant: &Grant) -> String {
    format!(
        "{from} may now reach {reached} {words}.\n\
         This is one way: {to} cannot reach {from} by it.\n\
         {PERMISSIONS_FILE} has it, and is signed again into {SIGNED_FILE} (lasts a year).\n\
         \n\
         {from} and {to} each need the new signed file. Copy\n  \
         {signed}\n\
         to this place on each of their machines:\n  \
         {joined}\n\
         \n\
         Then restart the relay, and then {from} and {to}.\n",
        from = new.from,
        to = new.to,
        words = in_words(new.protocol, grant.ports()),
        signed = dir.join(SIGNED_FILE).display(),
        joined = Path::new(DEFAULT_IDENTITY_DIR)
            .join(identity_files::SIGNED_PERMISSIONS)
            .display(),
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

/// What `chord connector join` reads, in one file only its owner can read:
/// the connector's identity, the root certificate, and the signed file. The
/// identity is issued straight into the file, so its private key is written
/// nowhere else on this machine.
fn write_join_file(
    dir: &Path,
    file: &Path,
    name: &str,
    connector: ConnectorId,
    trust_domain: TrustDomain,
    signed: &[u8],
) -> Result<()> {
    let connectors = dir.join(CONNECTORS_DIR);
    std::fs::create_dir_all(&connectors)
        .with_context(|| format!("make {}", connectors.display()))?;
    let identity = DevPki::open(dir, trust_domain)
        .with_context(|| format!("open the certificate authority in {}", dir.display()))?
        .identity_lasting(connector, DEV_CA_LIFETIME)
        .context("issue the connector's identity")?;
    let joining = Joining {
        name: name.to_owned(),
        private_key_pem: identity.private_key_pem,
        certificate_pem: identity.certificate_pem,
        trust_bundle_pem: identity.trust_bundle_pem,
        signed: signed.to_vec(),
    };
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

/// `text` with one connector appended. Appending is the only edit `add`
/// makes, so every line a person wrote stays where it was; TOML allows a
/// `[[connectors]]` block after a `[[permissions]]` one.
fn with_connector(
    text: &str,
    name: &str,
    id: ConnectorId,
    address: OverlayAddress,
    relay: &HttpsUrl,
) -> String {
    let line_end = if text.ends_with('\n') { "" } else { "\n" };
    format!(
        "{text}{line_end}\n[[connectors]]\nname = \"{name}\"\nid = \"{id}\"\naddress = \"{address}\"\nrelays = [\"{relay}\"]\n",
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
fn relay_certificate(dir: &Path) -> Result<PathBuf> {
    Ok(dir.join(pki_files::relay_cert(&RelayName::parse(RELAY_NAME)?)))
}

/// The URL connectors dial the relay at. The relay's certificate holds
/// exactly the name or address `init --address` was given, and the relay
/// listens on port 443, as `init` assumes.
fn relay_url(dir: &Path) -> Result<HttpsUrl> {
    let path = relay_certificate(dir)?;
    let pem = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    // The file holds the relay's certificate first, then the relay CA's.
    let certificate = X509::from_pem(&pem)
        .with_context(|| format!("read the certificate in {}", path.display()))?;

    let mut dns_name = None;
    let mut ipv4 = None;
    if let Some(names) = certificate.subject_alt_names() {
        for name in &names {
            if dns_name.is_none() {
                dns_name = name.dnsname().map(str::to_owned);
            }
            if ipv4.is_none() {
                ipv4 = name
                    .ipaddress()
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .map(Ipv4Addr::from);
            }
        }
    }
    let Some(host) = dns_name.or_else(|| ipv4.map(|address| address.to_string())) else {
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
fn is_set_up(dir: &Path) -> bool {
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
fn with_dir(command: &str, dir: &Path) -> String {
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
# connector's machine, and says what to run there.
#
# Let one connector reach another, one way, with
#   {allow}
# which adds a permission at the end of this file, or more ports to one
# already here, and signs the file again. It says which connectors'
# machines need the new signed file and what to restart. It also takes
# --udp, --icmp, --any, and --behind <range> for machines behind the
# destination connector.
#
# To take a permission away, delete its block here, sign this file again:
#   chord ca sign --dir {dir} {dir}/{PERMISSIONS_FILE} --out {dir}/{SIGNED_FILE} --lifetime 365d
# copy {dir}/{SIGNED_FILE} to {joined} on each
# connector's machine, and restart the relay and the connectors.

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

    use chord_ca::permissions::Compiled;
    use chord_relay::config::RelayConfig;

    use super::*;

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
        init(&dir, "relay.example.com").unwrap();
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
        allow(&dir, &permission("web-1", "db-1", GrantProtocol::Icmp, &[])).unwrap();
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
        let added = with_connector(&text, "app-1", id, address(4), &relay);
        assert!(added.starts_with(&text));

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
        assert!(
            !dir.join(CONNECTORS_DIR).join("web-1").exists(),
            "add writes the one file and no folder"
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
        assert!(said.contains("Restart the relay"), "{said}");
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
            let refusal = allow(&dir, &new).unwrap_err().to_string();
            assert!(refusal.contains(says), "{says}: {refusal}");
            assert!(refusal.contains("othing was changed"), "{says}: {refusal}");
            assert_eq!(files_in(&dir), before, "{says}");
        }

        let mut broken = permissions_in(&dir);
        broken.push_str("\nnot toml\n");
        std::fs::write(dir.join(PERMISSIONS_FILE), &broken).unwrap();
        let before = files_in(&dir);
        let refusal = allow(&dir, &permission("web-1", "db-1", GrantProtocol::Icmp, &[]))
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
            files, 3,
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
        assert!(
            said.contains("restart the relay, and then web-1 and db-1"),
            "{said}"
        );
    }

    #[test]
    fn a_second_port_joins_the_permission() {
        let dir = with_connectors("allow-second-port", &["web-1", "db-1"]);
        allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["5432"]),
        )
        .unwrap();

        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["6432"]),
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
        )
        .unwrap();
        assert!(said.contains("already"), "{said}");
        assert_eq!(files_in(&dir), before);

        let said = allow(&dir, &permission("web-1", "db-1", GrantProtocol::Tcp, &[])).unwrap();
        assert!(said.contains("on every TCP port"), "{said}");
        assert!(permissions_in(&dir).contains("ports = []"));

        let said = allow(
            &dir,
            &permission("web-1", "db-1", GrantProtocol::Tcp, &["5432"]),
        )
        .unwrap();
        assert!(said.contains("already"), "{said}");

        let said = allow(&dir, &permission("web-1", "db-1", GrantProtocol::Icmp, &[])).unwrap();
        assert!(said.contains("by ping (ICMP)"), "{said}");
        assert_eq!(permissions_in(&dir).matches("[[permissions]]").count(), 2);
    }
}
