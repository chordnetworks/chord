//! Running commands on another machine over the person's own `ssh`, to set
//! up a connector there from where they sit.
//!
//! It holds no credentials of its own: it runs the `ssh` on `PATH` with the
//! destination as given, so the person's keys, agent and SSH config decide
//! how the machine is reached, exactly as when they type `ssh` themselves.
//! `chord server` often runs under `sudo`, for its folder; it is still the
//! `ssh` of the person who typed `sudo`, not root's (see [`YourSsh`]).
//!
//! What needs root happens in two parts. First each file goes up as the
//! person's own login, with no terminal (`ssh -T`), into a temporary file
//! only that login can read. Then one `ssh -t` runs `sudo` once for all the
//! root work, on the person's own terminal, so they see its password prompt
//! and answer it there. The terminal cannot carry the file as well: with
//! bytes piped in, `ssh` gives `sudo` no terminal to ask on. The temporary
//! files are removed in that same command, whether `sudo` and the work
//! succeed or not, so nothing is left on the machine.
//!
//! Every command runs under `sh -c`, so a login shell that is not a POSIX
//! one reads it the same.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};

/// Writes standard input into a new file only the login can read, and
/// prints its path.
const UPLOAD: &str = r#"sh -c 'umask 077; f=$(mktemp) && cat > "$f" && echo "$f"'"#;

/// Runs its first argument as a script under `sudo`, with the rest as the
/// script's `$1`, `$2`…, then removes those files as the login, so they go
/// even when `sudo` refuses, and exits as the script did. A login that is
/// root already needs no `sudo`, and its machine may have none.
///
/// What the script prints is kept back, and shown only if it fails. What
/// `sudo` itself prints is not: its password prompt must reach the person.
const AS_ROOT: &str = r#"script=$1; shift; [ "$(id -u)" -ne 0 ] || sudo() { "$@"; }; sudo sh -c 'said=$(sh -c "$0" sh "$@" 2>&1) || { status=$?; printf "%s\n" "$said"; exit $status; }' "$script" "$@"; status=$?; rm -f "$@"; exit $status"#;

/// How many of the remote's last lines a failure quotes.
const QUOTED_LINES: usize = 5;

/// `ssh`'s own exit status when it could not reach the machine at all.
const SSH_FAILED: i32 = 255;

/// One machine, reached as `ssh <destination>` reaches it.
#[derive(Debug)]
pub struct Remote {
    destination: String,
    ssh: YourSsh,
}

impl Remote {
    pub fn new(destination: &str) -> Self {
        Self {
            destination: destination.to_owned(),
            ssh: YourSsh::found_by(|name| std::env::var(name).ok()),
        }
    }

    /// The same, through another program in `ssh`'s place: a stand-in that
    /// records what it was asked, so tests need no machine.
    pub fn with_program(destination: &str, program: &Path) -> Self {
        Self {
            destination: destination.to_owned(),
            ssh: YourSsh {
                words: vec![program.display().to_string()],
                agent_lost_by: None,
            },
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
    /// however it went. If it fails, what the script printed is on the
    /// person's terminal, just above the error.
    pub fn as_root(&self, step: &str, script: &str, files: &[String]) -> Result<()> {
        println!("{}: {step}…", self.destination);
        let command = format!(
            "sh -c {} sh {}{}{}",
            shell_word(AS_ROOT),
            shell_word(script),
            if files.is_empty() { "" } else { " " },
            words(files)
        );
        self.output_of(step, &command, true, None)
            .map(drop)
            .map_err(|error| {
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

    /// Runs `command`, on the person's terminal when `terminal`, with
    /// `stdin` as its standard input when given, and returns what it
    /// printed.
    ///
    /// On the terminal it returns nothing. There `sudo`'s password prompt
    /// arrives on `ssh`'s standard output with everything else, so reading
    /// that output here would hide the prompt and leave the person waiting
    /// on a silent screen.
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
        let output = if terminal {
            Stdio::inherit()
        } else {
            Stdio::piped()
        };
        let mut child = Command::new(&self.ssh.words[0])
            .args(&self.ssh.words[1..])
            .args([
                if terminal { "-t" } else { "-T" },
                // Without it every step on the terminal ends by saying
                // "Connection to … closed.", as if something had failed.
                "-oLogLevel=ERROR",
                &self.destination,
                command,
            ])
            .stdin(input)
            .stdout(output)
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("cannot run {}", self.ssh.words.join(" ")))?;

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
            Some(SSH_FAILED) => format!(
                "ssh could not reach {}{}",
                self.destination,
                self.ssh.what_to_try()
            ),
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

/// How to run `ssh` as the person at the keyboard.
///
/// When `sudo` made this program root, root's `ssh` would have neither their
/// keys nor their config, so theirs is run as them. Someone who logged in as
/// root is that person, and keeps root's.
#[derive(Debug, PartialEq, Eq)]
struct YourSsh {
    /// The program to run, and the words before `ssh`'s own arguments.
    words: Vec<String>,
    /// Who the person is, when `sudo` kept their SSH agent from this
    /// program: a key held only there cannot be used.
    agent_lost_by: Option<String>,
}

impl YourSsh {
    /// `environment` looks up a variable.
    fn found_by(environment: impl Fn(&str) -> Option<String>) -> Self {
        let person = match (environment("LOGNAME"), environment("SUDO_USER")) {
            (Some(login), Some(person)) if login == "root" && person != "root" => person,
            _ => {
                return Self {
                    words: vec!["ssh".to_owned()],
                    agent_lost_by: None,
                };
            }
        };
        let mut words = ["sudo", "-H", "-u", &person].map(str::to_owned).to_vec();
        let agent = environment("SSH_AUTH_SOCK");
        // This second `sudo` drops the variable too, so `env` sets it again
        // on the far side.
        if let Some(socket) = &agent {
            words.extend(["env".to_owned(), format!("SSH_AUTH_SOCK={socket}")]);
        }
        words.push("ssh".to_owned());
        Self {
            words,
            agent_lost_by: agent.is_none().then_some(person),
        }
    }

    /// What to add when `ssh` fails: nothing, unless the reason may be the
    /// agent `sudo` dropped.
    fn what_to_try(&self) -> String {
        let Some(person) = &self.agent_lost_by else {
            return String::new();
        };
        let typed: Vec<String> = std::env::args().skip(1).map(|word| typed(&word)).collect();
        format!(
            ".\nsudo keeps {person}'s ssh agent from chord. If your key is in the agent, run:\n  \
             sudo --preserve-env=SSH_AUTH_SOCK chord {}",
            typed.join(" ")
        )
    }
}

/// `word` as a person would type it: quoted only if it must be.
fn typed(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:@=,+".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        shell_word(word)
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

#[cfg(test)]
pub mod stand_in;

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test that fails may stop")]
mod tests {
    use super::stand_in::{StandIn, UPLOADS};
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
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
            format!(
                r#"sh -c {} sh 'install -m 644 "$1" /x && cat "$2"' '/tmp/tmp.0' '/tmp/tmp.1'"#,
                shell_word(AS_ROOT)
            )
        );
    }

    /// Runs what `as_root` sends in a real `sh`, with a stand-in for `sudo`
    /// that asks for a password as `sudo` does without a terminal, on
    /// standard error. Returns its exit status, and what a person would see.
    fn root_work(name: &str, script: &str) -> (Option<i32>, String, bool) {
        let dir = scratch(name);
        std::fs::create_dir_all(&dir).unwrap();
        let sudo = dir.join("sudo");
        std::fs::write(&sudo, "#!/bin/sh\necho 'Password:' >&2\nexec \"$@\"\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sent = dir.join("sent");
        std::fs::write(&sent, "x").unwrap();
        let output = Command::new("sh")
            .args(["-c", AS_ROOT, "sh", script, sent.to_str().unwrap()])
            .env(
                "PATH",
                format!("{}:{}", dir.display(), std::env::var("PATH").unwrap()),
            )
            .output()
            .unwrap();
        let seen = [output.stderr, output.stdout].concat();
        (
            output.status.code(),
            String::from_utf8(seen).unwrap(),
            sent.exists(),
        )
    }

    /// The person sees `sudo` ask, and nothing of the work, which says how
    /// to do by hand what is being done for them.
    #[test]
    fn root_work_that_succeeds_shows_only_the_password_prompt() {
        let (status, seen, file_is_left) =
            root_work("as-root-works", "test -f \"$1\" && echo chatter");
        assert_eq!(status, Some(0));
        assert_eq!(seen, "Password:\n");
        assert!(!file_is_left);
    }

    #[test]
    fn root_work_that_fails_says_why_and_still_removes_its_files() {
        let (status, seen, file_is_left) = root_work(
            "as-root-fails",
            "test -f \"$1\" && echo 'already joined as db-1' >&2; exit 3",
        );
        assert_eq!(status, Some(3));
        assert_eq!(seen, "Password:\nalready joined as db-1\n");
        assert!(!file_is_left);
    }

    #[test]
    fn a_failing_step_is_named_with_the_remotes_last_lines() {
        let ssh = StandIn::new(
            &scratch("fails"),
            "  *join*) exit 1 ;;\n  \
             *log*) echo 'one'; echo 'two'; exit 1 ;;\n  \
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
            "web-1: join failed: it exited with status 1\n\
             What was sent to web-1 for it was removed again."
        );

        let error = remote.run("read", "log").unwrap_err().to_string();
        assert_eq!(
            error,
            "web-1: read failed: it exited with status 1\n  one\n  two"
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

    fn found(environment: &[(&str, &str)]) -> YourSsh {
        YourSsh::found_by(|name| {
            environment
                .iter()
                .find(|(named, _)| *named == name)
                .map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn without_sudo_it_is_plain_ssh() {
        for environment in [
            &[("LOGNAME", "ana")][..],
            &[("LOGNAME", "root")],
            &[("LOGNAME", "root"), ("SUDO_USER", "root")],
        ] {
            let ssh = found(environment);
            assert_eq!(ssh.words, ["ssh"], "{environment:?}");
            assert_eq!(ssh.what_to_try(), "", "{environment:?}");
        }
    }

    #[test]
    fn under_sudo_it_is_the_persons_own_ssh_with_their_agent() {
        let sudo = [("LOGNAME", "root"), ("SUDO_USER", "ana")];
        let ssh = found(&[&sudo[..], &[("SSH_AUTH_SOCK", "/tmp/agent.1")]].concat());
        assert_eq!(
            ssh.words,
            [
                "sudo",
                "-H",
                "-u",
                "ana",
                "env",
                "SSH_AUTH_SOCK=/tmp/agent.1",
                "ssh"
            ]
        );
        assert_eq!(ssh.what_to_try(), "");

        let ssh = found(&sudo);
        assert_eq!(ssh.words, ["sudo", "-H", "-u", "ana", "ssh"]);
        let hint = ssh.what_to_try();
        assert!(
            hint.contains("sudo keeps ana's ssh agent from chord."),
            "{hint}"
        );
        assert!(
            hint.contains("\n  sudo --preserve-env=SSH_AUTH_SOCK chord "),
            "{hint}"
        );
    }

    #[test]
    fn a_shell_word_keeps_its_quotes() {
        assert_eq!(shell_word("/usr/bin/chord"), "'/usr/bin/chord'");
        assert_eq!(shell_word("it's"), r"'it'\''s'");
    }
}
