//! Names the version and build this connector is, so `--version` and the
//! hello to the control plane can say it: `0.1.0+3f9c2ab1c4de`.
//!
//! A release passes `CHORD_BUILD_VERSION`, because its images are built without
//! `.git` and nothing here could ask for it. A public release takes its number
//! from its tag, so it passes the whole version: number, `+` and build. A
//! release into an environment passes the build alone, and the number is the
//! workspace's. A build from a checkout asks `git` for the commit instead, and
//! one with neither says `unknown`. Nothing is looked up once the connector
//! runs.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=CHORD_BUILD_VERSION");
    let build = match std::env::var("CHORD_BUILD_VERSION") {
        Ok(version) if !version.is_empty() => version,
        _ => commit_from_git().unwrap_or_else(|| "unknown".to_owned()),
    };
    let version = if build.contains('+') {
        build
    } else {
        format!("{}+{build}", env!("CARGO_PKG_VERSION"))
    };
    println!("cargo:rustc-env=CHORD_CONNECTOR_VERSION={version}");
}

/// This checkout's commit, as twelve characters, as a release names it.
/// Also asks to be run again whenever `HEAD` moves, so a new commit is
/// stamped without a clean build.
fn commit_from_git() -> Option<String> {
    let commit = git(&["rev-parse", "--short=12", "HEAD"])?;
    if let Some(head_log) = git(&[
        "rev-parse",
        "--path-format=absolute",
        "--git-path",
        "logs/HEAD",
    ]) {
        println!("cargo:rerun-if-changed={head_log}");
    }
    Some(commit)
}

fn git(arguments: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(arguments)
        .current_dir(std::env::var_os("CARGO_MANIFEST_DIR")?)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}
