//! A program in `ssh`'s place for tests: a shell script that records each
//! call's arguments, and its standard input when the command takes one, and
//! answers as each test says.
//!
//! The `chord` crate's tests use this same file, by its path, so it uses
//! nothing from the crate it is in.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Writes `script` to `path` as a program, ready to run.
///
/// A shell writes it, not this process. Linux will not run a file that
/// anything holds open for writing ("text file busy"), and tests run side by
/// side: when another test starts a program, the new process briefly holds a
/// copy of every file this one has open.
///
/// # Panics
///
/// If it cannot be written.
pub fn write_program(path: &Path, script: &str) {
    let mut shell = Command::new("sh")
        .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = shell.stdin.take().unwrap();
    input.write_all(script.as_bytes()).unwrap();
    drop(input);
    assert!(
        shell.wait().unwrap().success(),
        "cannot write {}",
        path.display()
    );
}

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
#[derive(Debug)]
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
    ///
    /// # Panics
    ///
    /// If the script cannot be written.
    pub fn new(dir: &Path, answers: &str) -> Self {
        std::fs::create_dir_all(dir).unwrap();
        let program = dir.join("ssh");
        // `$2` is the option every call passes, which no test asks about.
        let script = format!(
            r#"#!/bin/sh
dir='{dir}'
n=$(ls "$dir"/call-*.args 2>/dev/null | wc -l | tr -d ' ')
printf '%s\n%s\n%s' "$1" "$3" "$4" > "$dir/call-$n.args"
command="$4"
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
        write_program(&program, &script);
        Self {
            program,
            dir: dir.to_owned(),
        }
    }

    /// Every call so far, in the order they came.
    pub fn calls(&self) -> Vec<Call> {
        let mut calls = Vec::new();
        for n in 0.. {
            let Ok(args) = std::fs::read_to_string(self.dir.join(format!("call-{n}.args"))) else {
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
