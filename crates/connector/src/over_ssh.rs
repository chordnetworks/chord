//! Setting up a connector on a machine the person can SSH to, from where
//! they sit: `chord connector join <token> --ssh <destination>`, and the
//! same work for `chord server add --ssh`.
//!
//! Both take the same steps: look for `chord` on the machine, say what will
//! happen and ask, install `chord` if it is missing, join, make the
//! connector a service, and wait for it to connect. They differ only in
//! what the connector joins with, a token or a file, so the join itself is
//! each command's own and the rest is here.
//!
//! The machine is a Linux one with `systemd`. The connector is one service
//! there, `chord-connector`, that starts on boot and again when it stops.

use std::io::{ErrorKind, Write as _};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::config::ConnectorMode;
use crate::ssh::{Remote, shell_word};

/// The service a connector set up over `ssh` runs as.
pub const SERVICE: &str = "chord-connector";

/// Where the service's unit is written on the machine.
pub const SERVICE_UNIT_PATH: &str = "/etc/systemd/system/chord-connector.service";

/// What the connector logs once its tunnel is up, in `node.rs`: the line a
/// person waits for in its log.
const TUNNEL_UP: &str = "forwarding packets";

/// Prints where `chord` is, or nothing if it is missing or does not run.
/// The install line puts it in `/usr/local/bin`, which some machines leave
/// out of the path a command over `ssh` gets. It succeeds either way, so a
/// failure is `ssh`'s own.
const FIND_CHORD: &str =
    "sh -c 'PATH=$PATH:/usr/local/bin; chord version >/dev/null 2>&1 && command -v chord; true'";

/// The install line, fetched whole before any of it runs: piped straight
/// into `sh`, a download that fails is an empty script, which succeeds.
const INSTALL_CHORD: &str = "url=https://raw.githubusercontent.com/chordnetworks/chord/main/install.sh; \
     if command -v curl >/dev/null; then script=$(curl -fsSL \"$url\"); \
     else script=$(wget -qO- \"$url\"); fi \
     && printf '%s\\n' \"$script\" | sh";

/// How long to wait for a connector to connect, and how often to look.
#[derive(Debug, Clone, Copy)]
pub struct Wait {
    pub tries: u32,
    pub every: Duration,
}

pub const CONNECT_WAIT: Wait = Wait {
    tries: 30,
    every: Duration::from_secs(2),
};

/// Asks the person whether to go on. `None` in its place is `--yes`.
pub type Ask = fn() -> Result<bool>;

/// Joins the machine `remote` reaches with the Console's `token`, as the
/// connector `name` it is for, and returns the last thing to say.
///
/// The token travels in the command itself, so it is in no file on either
/// machine. It is spent only when the connector joins, and joining again as
/// the same connector is not a mistake, so after any failure the same
/// command can be run again.
pub fn join_with_token(
    remote: &Remote,
    token: &str,
    name: &str,
    mode: ConnectorMode,
    ask: Option<Ask>,
    wait: Wait,
) -> Result<String> {
    let Some(chord) = prepare(remote, name, ask)? else {
        return Ok("Nothing was changed.\n".to_owned());
    };
    let mode = match mode {
        ConnectorMode::Tun => "",
        ConnectorMode::Proxy => " --mode proxy",
    };
    let join = format!(
        "{} connector join {}{mode} --no-start",
        shell_word(&chord),
        shell_word(token)
    );
    let unit = service_unit(&chord);
    remote
        .upload(&[(SERVICE_FILE, unit.as_bytes())])
        .and_then(|files| {
            remote.as_root(&joining_step(name), &join_and_start(&join), &files)
        })
        .map_err(|error| {
            anyhow!(
                "{error:#}\n{name} is not set up yet. Once that is fixed, run the same command again: it carries on from where it stopped."
            )
        })?;
    Ok(format!(
        "\n{}{}",
        runs_as_a_service(remote, name),
        connected_or_not(remote, name, wait)
    ))
}

/// What the unit is called to the person as it is sent.
pub const SERVICE_FILE: &str = "the service file";

/// What the root work is called to the person.
pub fn joining_step(name: &str) -> String {
    format!("join as {name}, and start it as a service")
}

/// Everything before the join: looks for `chord` on the machine, says what
/// will happen there and asks, and installs `chord` if it is missing.
/// Returns where `chord` is, or `None` if the person said no.
///
/// Until this returns, nothing on the machine has changed but `chord`
/// itself, and the install changes nothing when it fails.
pub fn prepare(remote: &Remote, name: &str, ask: Option<Ask>) -> Result<Option<String>> {
    let nothing_changed = |error: anyhow::Error| {
        anyhow!("{error:#}\nNothing was changed. Once that is fixed, run the same command again.")
    };
    let found = remote
        .run("look for chord", FIND_CHORD)
        .map_err(nothing_changed)?;
    let found = found.trim();

    println!(
        "\n{}",
        what_will_happen(remote.destination(), name, found.is_empty())
    );
    if let Some(ask) = ask
        && !ask()?
    {
        return Ok(None);
    }
    if !found.is_empty() {
        return Ok(Some(found.to_owned()));
    }

    remote
        .as_root("install chord", INSTALL_CHORD, &[])
        .map_err(nothing_changed)?;
    let installed = remote.ask("find chord", FIND_CHORD)?;
    let installed = installed.trim();
    if installed.is_empty() {
        bail!(
            "chord was installed on {destination}, but does not run there. To see why: ssh {destination} /usr/local/bin/chord version",
            destination = remote.destination()
        );
    }
    Ok(Some(installed.to_owned()))
}

/// What will be done on the machine, said before asking.
fn what_will_happen(destination: &str, name: &str, installs: bool) -> String {
    let join = format!("join Chord as {name}");
    let serve = format!("start {name} as a service, now and after every reboot");
    let steps = if installs {
        format!("On {destination} this will:\n  1. install chord\n  2. {join}\n  3. {serve}\n")
    } else {
        format!(
            "chord is already installed on {destination}, so this will:\n  1. {join}\n  2. {serve}\n"
        )
    };
    format!("{steps}It uses your own ssh. sudo there may ask for your password, more than once.")
}

/// "Continue? [y/N]", answered at the terminal.
pub fn confirmed() -> Result<bool> {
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

/// The root work, as one script: `join`, then the service, whose unit is
/// the script's first file. The service is restarted and not only started,
/// so a connector set up a second time runs what was just put in place.
pub fn join_and_start(join: &str) -> String {
    format!(
        "{join} \
         && install -m 644 \"$1\" {SERVICE_UNIT_PATH} \
         && systemctl daemon-reload \
         && systemctl enable {SERVICE} \
         && systemctl restart {SERVICE}"
    )
}

/// The unit's first setting, by which [`remove_service`] knows it.
const DESCRIPTION: &str = "Description=Chord connector";

/// The `systemd` unit that runs the connector joined on the machine, started
/// on boot once the network is up, and again two seconds after it stops.
///
/// Each new signed file restarts it, and by default `systemd` refuses a
/// sixth start within ten seconds and leaves the service stopped, which a few
/// `chord server allow`s in a row would reach. So it has no such limit.
pub fn service_unit(chord_path: &str) -> String {
    format!(
        "[Unit]\n\
         {DESCRIPTION}\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         StartLimitIntervalSec=0\n\
         \n\
         [Service]\n\
         ExecStart={chord_path} connector run\n\
         Restart=always\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

/// Stops the service on this machine and removes its `unit` file, for
/// `uninstall`, and returns the line that says so. `None` is a machine with
/// no such service, or with one somebody wrote themselves, which is left.
pub fn remove_service(unit: &Path, systemctl: &Path) -> Result<Option<String>> {
    let shown = unit.display();
    let text = match std::fs::read_to_string(unit) {
        Ok(text) => text,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {shown}")),
    };
    if !text.lines().any(|line| line == DESCRIPTION) {
        return Ok(None);
    }
    let run = |args: &[&str]| -> Result<()> {
        let status = Command::new(systemctl)
            .args(args)
            .status()
            .with_context(|| format!("run {}", systemctl.display()))?;
        if !status.success() {
            bail!(
                "could not remove the {SERVICE} service: systemctl {} failed. Uninstalling needs root: sudo chord connector uninstall",
                args.join(" ")
            );
        }
        Ok(())
    };
    run(&["--quiet", "disable", "--now", SERVICE])?;
    std::fs::remove_file(unit).with_context(|| format!("remove {shown}"))?;
    run(&["daemon-reload"])?;
    Ok(Some(format!("service: stopped and removed {SERVICE}")))
}

pub fn runs_as_a_service(remote: &Remote, name: &str) -> String {
    format!(
        "{name} runs on {} as the {SERVICE} service, and starts again after a reboot. There is nothing to delete.\n",
        remote.destination()
    )
}

/// Waits for the connector to connect, and says whether it has: the last
/// line of a set-up.
pub fn connected_or_not(remote: &Remote, name: &str, wait: Wait) -> String {
    if has_connected(remote, wait) {
        format!("{name} is connected.\n")
    } else {
        format!(
            "{name} is set up and started, but has not connected yet. To see why: ssh -t {} sudo journalctl -u {SERVICE}\n",
            remote.destination()
        )
    }
}

/// Whether the connector on the machine `remote` reaches logs its tunnel up
/// within `wait`. A question failing counts as not yet: the person is told
/// how to look, and nothing is undone.
///
/// The log is read as the login first. If the login may not read the
/// system's log, the whole wait runs on the machine under one `sudo`, so it
/// asks for a password once.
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

/// Whether the login may not read the system's log. Some machines say so in
/// one of these ways, and some say nothing at all. The log itself is never
/// empty here: `systemd` has written there that it started the service.
fn needs_root_to_read(log: &str) -> bool {
    log.trim().is_empty()
        || [
            "insufficient permissions",
            "No journal files",
            "not seeing messages from other users",
            "-- No entries --",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::stand_in::{Call, StandIn, UPLOADS};

    const QUICK: Wait = Wait {
        tries: 2,
        every: Duration::from_millis(10),
    };

    /// Any token would do: here it is only text to carry.
    const TOKEN: &str = "chord_join_eyJhIjoxfQ==";

    /// A machine that has `chord` from the start, or once it is installed,
    /// answering `first` before all else.
    fn machine(name: &str, has_chord: bool, first: &str) -> StandIn {
        let looks_before = i32::from(!has_chord);
        let dir =
            std::env::temp_dir().join(format!("chord-over-ssh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        StandIn::new(
            &dir,
            &format!(
                "{first}\n  \
                 *'command -v chord'*) [ \"$(seen 'command -v chord')\" -le {looks_before} ] || echo /usr/local/bin/chord ;;\n  \
                 'systemctl is-active chord-connector') echo active ;;\n  \
                 journalctl*) echo 'forwarding packets' ;;\n\
                 {UPLOADS}"
            ),
        )
    }

    fn join(ssh: &StandIn, mode: ConnectorMode, ask: Option<Ask>) -> Result<String> {
        let remote = Remote::with_program("ubuntu@web-1", &ssh.program);
        join_with_token(&remote, TOKEN, "web-1", mode, ask, QUICK)
    }

    fn as_root(ssh: &StandIn) -> Vec<Call> {
        let mut calls = ssh.calls();
        calls.retain(|call| call.terminal == "-t");
        calls
    }

    #[test]
    fn a_blank_machine_is_installed_joined_and_connected() {
        let ssh = machine("blank", false, "");
        let said = join(&ssh, ConnectorMode::Tun, None).unwrap();
        assert!(said.ends_with("\nweb-1 is connected.\n"), "{said}");

        let [install, set_up] = &as_root(&ssh)[..] else {
            unreachable!("the install, then the join: {:?}", ssh.commands());
        };
        assert!(install.command.contains("main/install.sh"));
        let work = [
            "chord_join_eyJhIjoxfQ==",
            " --no-start",
            "chord-connector.service",
            "systemctl enable chord-connector",
            "systemctl restart chord-connector",
        ];
        let at: Vec<usize> = work
            .iter()
            .map(|step| set_up.command.find(step).unwrap())
            .collect();
        assert!(at.is_sorted(), "{}", set_up.command);
        assert!(!set_up.command.contains("--mode"));

        // The one file sent is the service's: the token is in none.
        let sent: Vec<Vec<u8>> = ssh
            .calls()
            .into_iter()
            .filter_map(|call| call.stdin)
            .collect();
        assert_eq!(sent, [service_unit("/usr/local/bin/chord").into_bytes()]);
    }

    #[test]
    fn a_machine_with_chord_is_not_installed_on() {
        let ssh = machine("has-chord", true, "");
        join(&ssh, ConnectorMode::Proxy, None).unwrap();
        let root = as_root(&ssh);
        assert_eq!(root.len(), 1);
        assert!(root[0].command.contains(" --mode proxy --no-start"));
    }

    #[test]
    fn saying_no_changes_nothing() {
        let ssh = machine("no", false, "");
        let said = join(&ssh, ConnectorMode::Tun, Some(|| Ok(false))).unwrap();
        assert_eq!(said, "Nothing was changed.\n");
        assert_eq!(ssh.calls().len(), 1, "it only looked for chord");
    }

    #[test]
    fn a_failed_step_stops_there_and_can_be_run_again() {
        let ssh = machine("no-install", false, "  *install.sh*) exit 1 ;;");
        let error = join(&ssh, ConnectorMode::Tun, None)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "ubuntu@web-1: install chord failed: it exited with status 1\n\
             Nothing was changed. Once that is fixed, run the same command again."
        );
        assert_eq!(ssh.calls().len(), 2);

        let ssh = machine("no-join", true, "  *'connector join'*) exit 1 ;;");
        let error = join(&ssh, ConnectorMode::Tun, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("start it as a service failed"), "{error}");
        assert!(error.contains("run the same command again"), "{error}");
        assert_eq!(ssh.calls().len(), 3, "it does not wait to connect");
    }

    /// A folder with a `unit` file holding `text`, and a `systemctl` that
    /// records what it is asked.
    #[cfg(unix)]
    fn a_service(name: &str, text: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("chord-service-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let systemctl = dir.join("systemctl");
        let script = "#!/bin/sh\necho \"$@\" >>\"$(dirname \"$0\")/asked\"\n";
        std::fs::write(&systemctl, script).unwrap();
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let unit = dir.join("unit");
        std::fs::write(&unit, text).unwrap();
        (unit, systemctl)
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_stops_and_removes_the_service_it_installed() {
        let (unit, systemctl) = a_service("ours", &service_unit("/usr/local/bin/chord"));
        assert_eq!(
            remove_service(&unit, &systemctl).unwrap().as_deref(),
            Some("service: stopped and removed chord-connector")
        );
        assert!(!unit.exists());
        assert_eq!(
            std::fs::read_to_string(unit.with_file_name("asked")).unwrap(),
            "--quiet disable --now chord-connector\ndaemon-reload\n"
        );
        // Again, there is nothing to do.
        assert_eq!(remove_service(&unit, &systemctl).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_service_somebody_else_wrote_is_left() {
        let (unit, systemctl) = a_service("theirs", "[Unit]\nDescription=My own\n");
        assert_eq!(remove_service(&unit, &systemctl).unwrap(), None);
        assert!(unit.exists());
        assert!(!unit.with_file_name("asked").exists());
    }

    /// What two real machines gave a login that may not read the log.
    #[test]
    fn a_log_that_shows_nothing_is_read_as_root() {
        for shown in ["true", "echo '-- No entries --'"] {
            let ssh = machine("silent-log", true, &format!("  journalctl*) {shown} ;;"));
            let said = join(&ssh, ConnectorMode::Tun, None).unwrap();
            assert!(said.ends_with("\nweb-1 is connected.\n"), "{said}");
            let root = as_root(&ssh);
            assert_eq!(root.len(), 2, "the join, then the wait");
            assert!(root[1].command.contains("journalctl"));
        }
    }

    #[test]
    fn what_will_happen_names_the_install_only_when_there_is_one() {
        let blank = what_will_happen("ubuntu@web-1", "web-1", true);
        assert!(
            blank.contains("1. install chord\n  2. join Chord as web-1\n"),
            "{blank}"
        );
        let ready = what_will_happen("ubuntu@web-1", "web-1", false);
        assert!(
            ready.starts_with("chord is already installed on ubuntu@web-1"),
            "{ready}"
        );
        assert!(ready.contains("1. join Chord as web-1\n"), "{ready}");
    }

    /// The install line, run by a real `sh` with `curl` standing in: a
    /// download that fails is a failure, and a script runs as it was sent.
    #[test]
    fn the_install_fails_when_its_download_does() {
        for (curl, expected) in [
            ("exit 22", Some(22)),
            ("printf '%s' 'printf \"a\\n\"; exit 4'", Some(4)),
        ] {
            let dir =
                std::env::temp_dir().join(format!("chord-over-ssh-curl-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let program = dir.join("curl");
            std::fs::write(&program, format!("#!/bin/sh\n{curl}\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let status = std::process::Command::new("sh")
                .args(["-c", INSTALL_CHORD])
                .env(
                    "PATH",
                    format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
                )
                .status()
                .unwrap();
            assert_eq!(status.code(), expected, "{curl}");
        }
    }

    #[test]
    fn the_service_runs_the_connector_and_starts_on_boot() {
        let unit = service_unit("/usr/local/bin/chord");
        for line in [
            "ExecStart=/usr/local/bin/chord connector run",
            "Restart=always",
            "RestartSec=2",
            "After=network-online.target",
            "Wants=network-online.target",
            "StartLimitIntervalSec=0",
            "WantedBy=multi-user.target",
        ] {
            assert!(
                unit.lines().any(|written| written == line),
                "{line}\n{unit}"
            );
        }
        assert!(unit.starts_with("[Unit]\n"));
    }
}
