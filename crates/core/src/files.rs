//! Where things are, and writing them so that a crash leaves no half file.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

/// `KINKO_HOME`, else the usual folder of the system.
pub fn home() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("KINKO_HOME") {
        return Ok(dir.into());
    }
    let user = PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?);
    if cfg!(target_os = "macos") {
        return Ok(user.join("Library/Application Support/Kinko"));
    }
    Ok(match std::env::var_os("XDG_DATA_HOME") {
        Some(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
        _ => user.join(".local/share"),
    }
    .join("kinko"))
}

/// The agent's socket: in the user's runtime folder if there is one.
pub fn socket(home: &Path) -> PathBuf {
    if std::env::var_os("KINKO_HOME").is_none()
        && let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR").filter(|d| Path::new(d).is_absolute())
    {
        return PathBuf::from(dir).join("kinko/agent.sock");
    }
    home.join("agent.sock")
}

/// A folder only its owner can enter.
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    if fs::metadata(dir)?.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("no folder")?;
    private_dir(dir)?;
    let name = path.file_name().context("no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.{}.tmp", crate::random_hex::<6>()));
    let done = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done.with_context(|| format!("cannot write {}", path.display()))
}

/// The file, or None if there is none. Anything else is an error: a vault that
/// cannot be read must never be taken for an empty one.
pub fn read(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(data) => Ok(Some(data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => bail!("cannot read {}: {e}", path.display()),
    }
}
