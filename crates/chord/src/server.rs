//! `chord server`: the one machine that signs and relays, for someone
//! hosting Chord themselves.
//!
//! ```text
//! chord server init --address relay.example.com
//! chord server run
//! ```
//!
//! `init` makes, in one folder, everything a relay running from a signed
//! file needs: a certificate authority, the relay's certificate, a
//! permissions file naming the network and no connectors, and that file
//! signed. `run` is `chord relay run` with its paths filled in from the
//! folder. Both are short sequences over `chord-ca` and `chord-relay` and
//! do nothing those cannot, so the folder is one that `chord ca … --dir`
//! and `chord relay run` read flag for flag, and adding a connector is
//! still done with them.
//!
//! The folder is flat: `chord ca init`'s files as they always are, beside a
//! connector's `identity/` when the same machine runs one.

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chord_ca::permissions::PermissionsFile;
use chord_ca::{DEV_CA_LIFETIME, DevPki, DevPkiOptions, pki_files};
use chord_common::{HttpsUrl, OverlayNetworkId, RelayName, TrustDomain};
use clap::{Parser, Subcommand};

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

#[derive(Debug, Parser)]
#[command(
    name = "chord server",
    about = "Host Chord yourself: set up the machine that signs and relays, and run its relay"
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
    }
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
    let relay_url = HttpsUrl::parse(&format!("https://{address}")).with_context(|| {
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

    let permissions = permissions_template(dir, &relay_url, new_network_id()?);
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
        bail!(
            "{} is not set up to host Chord yet. Set it up with: {}",
            dir.display(),
            with_dir(
                "chord server init --address <the name your connectors dial>",
                dir
            )
        );
    }
    chord_relay::cli::run(relay_args(dir)?).await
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
/// connector's identity alone does not count.
fn is_set_up(dir: &Path) -> bool {
    dir.join(pki_files::ROOT_CERT).exists() || dir.join(PERMISSIONS_FILE).exists()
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

/// A network's id is never reused, so each folder gets a random one.
fn new_network_id() -> Result<OverlayNetworkId> {
    let mut bytes = [0_u8; 16];
    boring::rand::rand_bytes(&mut bytes).context("generate the network's id")?;
    Ok(OverlayNetworkId::from_uuid(
        uuid::Builder::from_random_bytes(bytes).into_uuid(),
    ))
}

/// The permissions file `init` writes: the network and no connectors, with
/// comments saying how to add one, in this folder's own paths.
fn permissions_template(dir: &Path, relay: &HttpsUrl, network: OverlayNetworkId) -> String {
    let dir = dir.display();
    format!(
        r#"# What may reach what. After any change, sign it again and restart
# the relay and connectors:
#   chord ca sign --dir {dir} {dir}/{PERMISSIONS_FILE} --out {dir}/{SIGNED_FILE} --lifetime 365d
#
# Give a connector its identity with
#   chord ca issue connector --dir {dir} --connector <its id> --identity-dir <folder>
# and add it below:
#
#   [[connectors]]
#   name = "web-1"
#   id = "<its id>"
#   address = "100.96.0.2"
#   relays = ["{relay}"]
#
# A permission is one way:
#
#   [[permissions]]
#   from = "web-1"
#   to = "db-1"
#   protocol = "tcp"
#   ports = ["5432"]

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

    use chord_relay::config::RelayConfig;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chord-server-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn files_in(dir: &Path) -> BTreeMap<OsString, Vec<u8>> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), std::fs::read(entry.path()).unwrap())
            })
            .collect()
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

        let compiled =
            PermissionsFile::parse(&std::fs::read_to_string(dir.join(PERMISSIONS_FILE)).unwrap())
                .unwrap()
                .compile()
                .unwrap();
        assert_eq!(compiled.network.range(), NETWORK_RANGE.parse().unwrap());
        assert_eq!(compiled.connectors, []);
        let signed = std::fs::read(dir.join(SIGNED_FILE)).unwrap();
        assert_eq!(chord_proto::signed_file::decode(&signed).unwrap(), []);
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
    fn the_relay_runs_from_what_init_wrote() {
        #[derive(Parser)]
        struct Relay {
            #[command(flatten)]
            config: RelayConfig,
        }

        let dir = scratch("run");
        init(&dir, "relay.example.com").unwrap();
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
}
