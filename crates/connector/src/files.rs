//! Writing the agent's files so that a crash never leaves a damaged one.
//!
//! The identity and the agent's state are both read back on every start, so
//! a file that is half written is worse than one that is missing: it fails
//! mysteriously ever after. Every write here goes to a temporary name beside
//! the target and is renamed over it, which the filesystem does atomically —
//! a reader sees the old file or the new one, never a mixture.

use std::fs;
use std::io::Write;
use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
#[error("cannot write {path}: {source}")]
pub struct WriteError {
    path: String,
    source: std::io::Error,
}

impl WriteError {
    fn at(path: &Path) -> impl FnOnce(std::io::Error) -> Self {
        let path = path.display().to_string();
        move |source| Self { path, source }
    }
}

/// Who may read a file once written.
#[derive(Debug, Clone, Copy)]
pub enum Secrecy {
    /// A private key: created readable by its owner only, rather than created
    /// and then restricted, so there is no moment when it is readable by
    /// others.
    OwnerOnly,
    Public,
}

/// Replaces `target` with `contents`, atomically.
pub fn write_atomically(
    target: &Path,
    contents: &[u8],
    secrecy: Secrecy,
) -> Result<(), WriteError> {
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(target.file_name().unwrap_or_default());
    temporary_name.push(".new");
    let temporary = target.with_file_name(temporary_name);

    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(match secrecy {
            Secrecy::OwnerOnly => 0o600,
            Secrecy::Public => 0o644,
        });
    }
    let mut handle = options
        .open(&temporary)
        .map_err(WriteError::at(&temporary))?;
    handle
        .write_all(contents)
        .and_then(|()| handle.sync_all())
        .map_err(WriteError::at(&temporary))?;
    fs::rename(&temporary, target).map_err(WriteError::at(target))
}

/// Creates `dir` readable by its owner only, if it does not exist yet. An
/// existing directory is left as the operator made it, which on Kubernetes is
/// a mounted volume.
pub fn create_private_dir(dir: &Path) -> Result<(), WriteError> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(WriteError::at(dir))
}
