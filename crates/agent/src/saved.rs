//! Keeps the isolation ruleset on disk so that a restart does not end the isolation.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};

/// Returns None when nothing is saved. These rules are loaded as root, so a file that anyone else
/// could have written is refused.
pub fn load(path: &Path) -> Result<Option<String>> {
    let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path);
    let mut file = match file {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        f => f.with_context(|| format!("opening {}", path.display()))?,
    };
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    ensure!(
        meta.is_file() && meta.uid() == me && meta.mode() & 0o022 == 0,
        "{} is not a file that only the agent's user can write; not loading it",
        path.display()
    );
    let mut rules = String::new();
    file.read_to_string(&mut rules)?;
    Ok(Some(rules))
}

pub fn save(path: &Path, rules: &str) -> Result<()> {
    let dir = path.parent().context("no parent folder")?;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(rules.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.with_context(|| format!("saving {}", path.display()))
}

pub fn remove(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}, which would isolate the host again at boot", path.display()))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn saved_rules_others_could_have_written_are_not_loaded() {
        let dir = std::env::temp_dir().join(format!("nj-saved-{}", uuid::Uuid::new_v4()));
        let path = dir.join("rules");
        assert_eq!(load(&path).unwrap(), None);
        save(&path, "first").unwrap();
        save(&path, "second").unwrap();
        assert_eq!(load(&path).unwrap().as_deref(), Some("second"));
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary files are left");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(format!("{:#}", load(&path).unwrap_err()).contains("not loading"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&path, dir.join("link")).unwrap();
        assert!(load(&dir.join("link")).is_err());
        remove(&path).unwrap();
        remove(&path).unwrap();
        assert_eq!(load(&path).unwrap(), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
