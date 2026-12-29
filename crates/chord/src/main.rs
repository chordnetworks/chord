//! `chord`: the one program Chord ships. Which part of Chord it is comes
//! from its first word:
//!
//! ```text
//! chord connector join <token or file> [--ssh <destination>] | run | uninstall
//! chord relay run
//! chord ca init | issue connector | issue relay | sign
//! chord server init | run | add <name> [--ssh <destination>] | allow | port
//! chord server renew
//! chord status
//! chord version
//! ```
//!
//! Each role is a library crate with its own `run(args)`; this file only
//! chooses one and hands it the rest of the command line, unparsed, so each
//! keeps its own flags and help. `server` is the exception: it is the
//! certificate tool and the relay together on one machine, for someone
//! hosting Chord themselves, so it lives here, the one crate with both.
//! `status` and `version` sit at the top level because they are about the
//! machine and the program, not one role.

mod server;
mod status;

// The connector's own stand-in for `ssh`, by its path: a crate's test code
// is not part of the library another crate links.
#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
#[path = "../../connector/src/ssh/stand_in.rs"]
mod stand_in;

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use chord_connector::config::DEFAULT_IDENTITY_DIR;
use chord_connector::control::AGENT_VERSION;
use clap::Parser;

/// What the list of commands does not say: which of them a person needs.
const TWO_MODES: &str = "\
There are two ways to use chord:

  Connector mode   puts a machine on Chord. It is the same for Chord Cloud
                   and for a server of your own; only what you give
                   `join` differs, a token from the Console or a file from
                   `chord server add`.

      chord connector join <token> --ssh ubuntu@web-1    a machine you can SSH to
      sudo chord connector join <token>                  this machine, on Linux

  Server mode      is only for hosting Chord yourself. If you use
                   Chord Cloud, you never need it.

      sudo chord server init --address relay.example.com
      sudo chord server run
      sudo chord server add web-1 --ssh ubuntu@web-1";

#[derive(Debug, Parser)]
#[command(
    name = "chord",
    version = AGENT_VERSION,
    about = "Connect machines on different private networks, each reaching the others by a private address",
    after_help = TWO_MODES
)]
enum Chord {
    /// Put a machine on Chord, as a connector: this one, or one you can SSH to.
    #[command(disable_help_flag = true)]
    Connector {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Relay packets between connectors.
    #[command(disable_help_flag = true)]
    Relay {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Make and issue certificates, and sign a permissions file, one step at a time.
    #[command(disable_help_flag = true)]
    Ca {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Host Chord yourself: set up its server on this machine, run it, add
    /// connectors and say what each may reach.
    #[command(disable_help_flag = true)]
    Server {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Say what this machine hosts and which connector it is, and when each
    /// thing that can expire does, from its folders alone; nothing is dialled.
    Status {
        /// The folder `chord server init` set up, if this machine hosts Chord.
        #[arg(long, env = "CHORD_DIR", default_value = server::DEFAULT_DIR)]
        dir: PathBuf,
        /// The connector's `--identity-dir`, if this machine runs one.
        #[arg(long, env = "CHORD_IDENTITY_DIR", default_value = DEFAULT_IDENTITY_DIR)]
        identity_dir: PathBuf,
    },
    /// Print this program's version and build.
    Version,
}

fn main() -> ExitCode {
    match Chord::parse() {
        Chord::Version => {
            println!("chord {AGENT_VERSION}");
            ExitCode::SUCCESS
        }
        Chord::Status { dir, identity_dir } => match status::describe(&dir, &identity_dir) {
            Ok(description) => {
                print!("{description}");
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("chord status: {reason:#}");
                ExitCode::FAILURE
            }
        },
        Chord::Connector { args } => run_role(chord_connector::cli::run(args)),
        Chord::Relay { args } => run_role(chord_relay::cli::run(args)),
        // `chord ca` only writes files, so it needs no runtime of its own;
        // it runs on the same one so it logs and fails like every role.
        Chord::Ca { args } => run_role(async { chord_ca::cli::run(args) }),
        Chord::Server { args } => run_role(server::run(args)),
    }
}

/// Runs one role to completion on a multi-threaded runtime, with logging,
/// and reports its error the way `main` returning one always has.
fn run_role(role: impl Future<Output = Result<()>>) -> ExitCode {
    chord_common::tracing::init();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Error: cannot start the runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(role) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// `--version` names the build as well as the version, so two builds of
    /// one version can be told apart on a machine.
    #[test]
    fn the_version_names_the_build() {
        let version = Chord::command().get_version().map(str::to_owned);
        assert_eq!(version.as_deref(), Some(AGENT_VERSION));
        let build = AGENT_VERSION
            .strip_prefix(concat!(env!("CARGO_PKG_VERSION"), "+"))
            .unwrap();
        assert_ne!(build, "");
    }

    /// A role's flags, help included, reach the role untouched.
    #[test]
    fn a_role_gets_the_rest_of_the_line() {
        let parsed = Chord::try_parse_from([
            "chord",
            "connector",
            "run",
            "--help",
            "--identity-dir",
            "/x",
        ])
        .unwrap();
        let Chord::Connector { args } = parsed else {
            unreachable!("parsed as {parsed:?}");
        };
        assert_eq!(args, ["run", "--help", "--identity-dir", "/x"]);
    }

    #[test]
    fn server_gets_the_rest_of_the_line() {
        let parsed = Chord::try_parse_from([
            "chord",
            "server",
            "init",
            "--address",
            "relay",
            "--dir",
            "/x",
        ])
        .unwrap();
        let Chord::Server { args } = parsed else {
            unreachable!("parsed as {parsed:?}");
        };
        assert_eq!(args, ["init", "--address", "relay", "--dir", "/x"]);
    }
}
