//! Running commands on another machine over the person's own `ssh`, for
//! `chord server` to put a connector's files in place there.
//!
//! It holds no credentials of its own: it runs the `ssh` on `PATH` with the
//! destination as given, so the person's keys, agent and SSH config decide
//! how the machine is reached, exactly as when they type `ssh` themselves.
//!
//! What needs root happens in two parts. First each file goes up as the
//! person's own login, with no terminal (`ssh -T`), into a temporary file
//! only that login can read. Then one `ssh -t` runs `sudo` once for all the
//! root work, so a password prompt reaches the person's terminal, and asks
//! at most once per command. The terminal cannot carry the file as well:
//! with bytes piped in, `ssh` gives `sudo` no terminal to ask on. The
//! temporary files are removed in that same command, whether `sudo` and
//! the work succeed or not, so nothing is left on the machine.
//!
//! Every command runs under `sh -c`, so a login shell that is not a POSIX
//! one reads it the same. The steps are Linux with `systemd`: the connector
//! is installed as one service, `chord-connector`, that starts on boot and
//! restarts when it stops.

use std::fmt::Write as _;
use std::io::Write as _;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};

/// The service `chord server add --ssh` installs on a connector's machine.
pub const SERVICE: &str = "chord-connector";

/// Where the service's unit is written on the machine.
pub const SERVICE_UNIT_PATH: &str = "/etc/systemd/system/chord-connector.service";

/// Writes standard input into a new file only the login can read, and
/// prints its path.
const UPLOAD: &str = r#"sh -c 'umask 077; f=$(mktemp) && cat > "$f" && echo "$f"'"#;

/// Runs its first argument as a script under `sudo`, with the rest as the
/// script's `$1`, `$2`…, then removes those files as the login, so they go
/// even when `sudo` refuses, and exits as the script did.
const AS_ROOT: &str =
    r#"script=$1; shift; sudo sh -c "$script" sh "$@"; status=$?; rm -f "$@"; exit $status"#;

/// How many of the remote's last lines a failure quotes.
const QUOTED_LINES: usize = 5;

/// `ssh`'s own exit status when it could not reach the machine at all.
const SSH_FAILED: i32 = 255;

/// One machine, reached as `ssh <destination>` reaches it.
#[derive(Debug)]
pub struct Remote {
    destination: String,
    program: PathBuf,
}

impl Remote {
    pub fn new(destination: &str) -> Self {
        Self {
            destination: destination.to_owned(),
            program: PathBuf::from("ssh"),
        }
    }

    /// The same, through another program in `ssh`'s place: a stand-in that
    /// records what it was asked, so tests need no machine.
    #[cfg(test)]
    pub fn with_program(destination: &str, program: &Path) -> Self {
        Self {
            destination: destination.to_owned(),
            program: program.to_owned(),
        }
    }

    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Says "<destination>: <step>…", runs `command` there as the login,
    /// and returns what it printed. Its standard error reaches the person as
    /// it is written.
    pub fn run(&self, step: &str, command: &str) -> Result<String> {
        println!("{}: {step}…", self.destination);
        self.output_of(step, command, false, None)
    }

    /// As [`Self::run`], saying nothing first: for a question asked again
    /// and again while waiting.
    pub fn ask(&self, step: &str, command: &str) -> Result<String> {
        self.output_of(step, command, false, None)
    }

    /// Puts each of `files`, named for the person by what it is, in a
    /// temporary file of its own on the machine, readable by the login
    /// only, and returns their paths in the same order. If one fails, those
    /// already sent are removed.
    pub fn upload(&self, files: &[(&str, &[u8])]) -> Result<Vec<String>> {
        let mut paths = Vec::with_capacity(files.len());
        for (what, bytes) in files {
            let step = format!("send {what}");
            println!("{}: {step}…", self.destination);
            let sent = self
                .output_of(&step, UPLOAD, false, Some(bytes))
                .and_then(|printed| {
                    let path = printed.trim();
                    if path.starts_with('/') {
                        Ok(path.to_owned())
                    } else {
                        bail!(
                            "{}: {step} did not say where it put it, printing {path:?}",
                            self.destination
                        )
                    }
                });
            match sent {
                Ok(path) => paths.push(path),
                Err(error) => {
                    if !paths.is_empty() {
                        let _ = self.output_of(
                            "remove what was sent",
                            &format!("rm -f {}", words(&paths)),
                            false,
                            None,
                        );
                    }
                    return Err(error);
                }
            }
        }
        Ok(paths)
    }

    /// Says "<destination>: <step>…" and runs `script` as root, through one
    /// `sudo` on the person's terminal, with `files` (paths [`Self::upload`]
    /// returned) as its `$1`, `$2`…; the files are removed afterwards,
    /// however it went.
    pub fn as_root(&self, step: &str, script: &str, files: &[String]) -> Result<String> {
        println!("{}: {step}…", self.destination);
        let command = format!(
            "sh -c {} sh {}{}{}",
            shell_word(AS_ROOT),
            shell_word(script),
            if files.is_empty() { "" } else { " " },
            words(files)
        );
        self.output_of(step, &command, true, None).map_err(|error| {
            if files.is_empty() {
                error
            } else {
                anyhow!(
                    "{error:#}\nWhat was sent to {} for it was removed again.",
                    self.destination
                )
            }
        })
    }

    /// Runs `command`, on the person's terminal when `terminal` (so `sudo`
    /// can ask there), with `stdin` as its standard input when given.
    fn output_of(
        &self,
        step: &str,
        command: &str,
        terminal: bool,
        stdin: Option<&[u8]>,
    ) -> Result<String> {
        let input = match (stdin, terminal) {
            (Some(_), _) => Stdio::piped(),
            (None, true) => Stdio::inherit(),
            // Kept from the terminal, so it cannot take what the person types.
            (None, false) => Stdio::null(),
        };
        let mut child = Command::new(&self.program)
            .args([
                if terminal { "-t" } else { "-T" },
                &self.destination,
                command,
            ])
            .stdin(input)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("cannot run {}", self.program.display()))?;

        // Written while the output is read, so a command that prints as it
        // reads cannot fill its pipe and stop both sides.
        let output = std::thread::scope(|scope| {
            let writer = child.stdin.take().map(|mut pipe| {
                scope.spawn(move || -> std::io::Result<()> {
                    pipe.write_all(stdin.unwrap_or_default())
                    // Dropping the pipe ends the remote's standard input.
                })
            });
            let output = child.wait_with_output();
            let written = writer.map_or(Ok(()), |writer| {
                writer
                    .join()
                    .unwrap_or_else(|_| Err(std::io::Error::other("the writer stopped")))
            });
            output.and_then(|output| written.map(|()| output))
        })
        .with_context(|| format!("{}: {step}", self.destination))?;

        let printed = String::from_utf8_lossy(&output.stdout).into_owned();
        if output.status.success() {
            return Ok(printed);
        }
        let status = match output.status.code() {
            Some(SSH_FAILED) => format!("ssh could not reach {}", self.destination),
            Some(code) => format!("it exited with status {code}"),
            None => "it was stopped by a signal".to_owned(),
        };
        let last: Vec<&str> = printed.lines().rev().take(QUOTED_LINES).collect();
        let quoted = last.iter().rev().fold(String::new(), |mut quoted, line| {
            let _ = write!(quoted, "\n  {}", line.trim_end());
            quoted
        });
        Err(anyhow!(
            "{}: {step} failed: {status}{quoted}",
            self.destination
        ))
    }
}

/// Each of `texts` as one word for the remote's shell, separated by spaces.
fn words(texts: &[String]) -> String {
    texts
        .iter()
        .map(|text| shell_word(text))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `text` as one word for the remote's shell.
pub fn shell_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The `systemd` unit that runs the connector joined on the machine, started
/// on boot once the network is up, and again two seconds after it stops.
pub fn service_unit(chord_path: &str) -> String {
    format!(
        "[Unit]\n\
         Description=Chord connector\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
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

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
pub mod stand_in {
    //! A program in `ssh`'s place for tests: a shell script that records
    //! each call's arguments, and its standard input when the command takes
    //! one, and answers as each test says.

    use std::path::{Path, PathBuf};

    /// How the stand-in answers an upload, as a machine would: the path of
    /// a new temporary file, numbered by the call.
    pub const UPLOADS: &str = "  *mktemp*) echo \"/tmp/tmp.$n\" ;;";

    /// One call the stand-in received.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Call {
        pub terminal: String,
        pub destination: String,
        pub command: String,
        /// What arrived on standard input, for a command that reads it.
        pub stdin: Option<Vec<u8>>,
    }

    /// The stand-in, in its folder.
    pub struct StandIn {
        pub program: PathBuf,
        dir: PathBuf,
    }

    impl StandIn {
        /// A stand-in answering with `answers`: the arms of a shell `case
        /// "$command" in … esac`, each printing and exiting as the test
        /// needs. A command no arm matches prints nothing and succeeds. In
        /// an arm, `$(seen TEXT)` is how many calls so far, this one
        /// included, had a command containing `TEXT`.
        pub fn new(dir: &Path, answers: &str) -> Self {
            std::fs::create_dir_all(dir).unwrap();
            let program = dir.join("ssh");
            let script = format!(
                r#"#!/bin/sh
dir='{dir}'
n=$(ls "$dir"/call-*.args 2>/dev/null | wc -l | tr -d ' ')
printf '%s\n%s\n%s' "$1" "$2" "$3" > "$dir/call-$n.args"
command="$3"
case "$command" in
  *mktemp*) cat > "$dir/call-$n.stdin" ;;
esac
seen() {{ cat "$dir"/call-*.args | grep -c -F -- "$1"; }}
case "$command" in
{answers}
esac
exit 0
"#,
                dir = dir.display()
            );
            std::fs::write(&program, script).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            Self {
                program,
                dir: dir.to_owned(),
            }
        }

        /// Every call so far, in the order they came.
        pub fn calls(&self) -> Vec<Call> {
            let mut calls = Vec::new();
            for n in 0.. {
                let Ok(args) = std::fs::read_to_string(self.dir.join(format!("call-{n}.args")))
                else {
                    break;
                };
                let mut parts = args.splitn(3, '\n');
                let mut next = || parts.next().unwrap_or_default().to_owned();
                calls.push(Call {
                    terminal: next(),
                    destination: next(),
                    command: next(),
                    stdin: std::fs::read(self.dir.join(format!("call-{n}.stdin"))).ok(),
                });
            }
            calls
        }

        pub fn commands(&self) -> Vec<String> {
            self.calls().into_iter().map(|call| call.command).collect()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
mod tests {
    use super::stand_in::{StandIn, UPLOADS};
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("chord-ssh-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_command_goes_to_the_destination_with_no_terminal() {
        let ssh = StandIn::new(
            &scratch("arguments"),
            "  'chord version') echo 'chord 1.0' ;;",
        );
        let remote = Remote::with_program("web-1", &ssh.program);
        assert_eq!(
            remote.run("check chord", "chord version").unwrap(),
            "chord 1.0\n"
        );

        let call = &ssh.calls()[0];
        assert_eq!(
            [&call.terminal, &call.destination, &call.command],
            ["-T", "web-1", "chord version"]
        );
    }

    #[test]
    fn an_upload_arrives_whole_and_says_where() {
        let ssh = StandIn::new(&scratch("upload"), UPLOADS);
        let remote = Remote::with_program("web-1", &ssh.program);
        // More than a pipe holds, so writing and reading must overlap.
        let big: Vec<u8> = (0..200_000_u32)
            .map(|n| u8::try_from(n % 251).unwrap())
            .collect();
        let paths = remote
            .upload(&[("the join file", &big), ("the unit", b"[Unit]")])
            .unwrap();
        assert_eq!(paths, ["/tmp/tmp.0", "/tmp/tmp.1"]);

        let calls = ssh.calls();
        assert_eq!(calls[0].terminal, "-T");
        assert_eq!(
            calls[0].command,
            r#"sh -c 'umask 077; f=$(mktemp) && cat > "$f" && echo "$f"'"#
        );
        assert_eq!(calls[0].stdin.as_deref(), Some(&big[..]));
        assert_eq!(calls[1].stdin.as_deref(), Some(&b"[Unit]"[..]));
    }

    #[test]
    fn a_failed_upload_removes_what_went_before() {
        let ssh = StandIn::new(
            &scratch("upload-fails"),
            "  *mktemp*) [ \"$(seen mktemp)\" -eq 2 ] && exit 1; echo \"/tmp/tmp.$n\" ;;",
        );
        let remote = Remote::with_program("web-1", &ssh.program);
        let error = remote
            .upload(&[("one", b"1"), ("two", b"2")])
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("web-1: send two failed"), "{error}");
        assert_eq!(ssh.commands()[2], "rm -f '/tmp/tmp.0'");
    }

    #[test]
    fn root_work_is_one_sudo_on_the_terminal_that_removes_its_files() {
        let ssh = StandIn::new(&scratch("as-root"), "");
        let remote = Remote::with_program("web-1", &ssh.program);
        let files = ["/tmp/tmp.0".to_owned(), "/tmp/tmp.1".to_owned()];
        remote
            .as_root("install", r#"install -m 644 "$1" /x && cat "$2""#, &files)
            .unwrap();

        let call = &ssh.calls()[0];
        assert_eq!(call.terminal, "-t");
        assert_eq!(
            call.command,
            r#"sh -c 'script=$1; shift; sudo sh -c "$script" sh "$@"; status=$?; rm -f "$@"; exit $status' sh 'install -m 644 "$1" /x && cat "$2"' '/tmp/tmp.0' '/tmp/tmp.1'"#
        );
    }

    /// The command `as_root` sends, run by a real `sh` with `sudo` standing
    /// in, removes its files when the work fails too.
    #[test]
    fn the_files_go_even_when_the_root_work_fails() {
        let dir = scratch("as-root-sh");
        std::fs::create_dir_all(&dir).unwrap();
        let sudo = dir.join("sudo");
        std::fs::write(&sudo, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sent = dir.join("sent");
        std::fs::write(&sent, "x").unwrap();
        let status = Command::new("sh")
            .args([
                "-c",
                AS_ROOT,
                "sh",
                "test -f \"$1\" && exit 3",
                sent.to_str().unwrap(),
            ])
            .env(
                "PATH",
                format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
            )
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(3),
            "the script saw its file, then failed"
        );
        assert!(!sent.exists());
    }

    #[test]
    fn a_failing_step_is_named_with_the_remotes_last_lines() {
        let ssh = StandIn::new(
            &scratch("fails"),
            "  *join*) echo 'reading the file'; echo 'already joined as db-1'; exit 1 ;;\n  \
             *version*) exit 255 ;;",
        );
        let remote = Remote::with_program("web-1", &ssh.program);
        let error = remote
            .as_root(
                "join",
                "chord connector join - < \"$1\"",
                &["/tmp/f".to_owned()],
            )
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "web-1: join failed: it exited with status 1\n  reading the file\n  already joined as db-1\n\
             What was sent to web-1 for it was removed again."
        );

        let error = remote
            .run("check chord", "chord version")
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "web-1: check chord failed: ssh could not reach web-1"
        );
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
            "WantedBy=multi-user.target",
        ] {
            assert!(
                unit.lines().any(|written| written == line),
                "{line}\n{unit}"
            );
        }
        assert!(unit.starts_with("[Unit]\n"));
    }

    #[test]
    fn a_shell_word_keeps_its_quotes() {
        assert_eq!(shell_word("/usr/bin/chord"), "'/usr/bin/chord'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
    }
}
