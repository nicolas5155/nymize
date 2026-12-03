//! Vault files: `<data>/vaults/<name>.vault`, guarded by an exclusive lock
//! on `<name>.lock` from open until save (hooks run in parallel), written
//! atomically with mode 0600.

use std::fs::File;
use std::path::PathBuf;

use fs4::fs_std::FileExt;
use nymize_core::PlaceholderStore;
use nymize_vault::{Key, Vault, VaultError};

use crate::dirs::Dirs;
use crate::fsutil::{create_private_dir, write_private_atomic};
use crate::keys::random_bytes;

/// Name of the vault used outside any project.
pub const GLOBAL: &str = "global";

#[derive(Debug, thiserror::Error)]
pub enum VaultIoError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}: {source}", path.display())]
    Vault { path: PathBuf, source: VaultError },
    #[error("invalid vault name {0:?} (use a-z, 0-9, '-', '_')")]
    BadName(String),
}

/// Valid vault names: `[a-z0-9][a-z0-9_-]{0,63}`.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
}

pub fn vault_dir(dirs: &Dirs) -> PathBuf {
    dirs.data.join("vaults")
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An open, locked vault. Call [`VaultHandle::save`] to persist changes;
/// dropping it releases the lock without writing.
pub struct VaultHandle {
    lock: File,
    path: PathBuf,
    key: Key,
    vault: Vault,
}

impl std::fmt::Debug for VaultHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultHandle")
            .field("path", &self.path)
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

impl VaultHandle {
    /// Opens (or starts) vault `name`, blocking until the lock is free.
    /// Entries unused for longer than `ttl` seconds are dropped.
    pub fn open(dirs: &Dirs, name: &str, key: Key, ttl: u64) -> Result<VaultHandle, VaultIoError> {
        if !valid_name(name) {
            return Err(VaultIoError::BadName(name.into()));
        }
        let dir = vault_dir(dirs);
        let io = |path: &PathBuf| {
            let path = path.clone();
            move |source| VaultIoError::Io { path, source }
        };
        create_private_dir(&dir).map_err(io(&dir))?;
        let lock_path = dir.join(format!("{name}.lock"));
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let lock = opts.open(&lock_path).map_err(io(&lock_path))?;
        lock.lock_exclusive().map_err(io(&lock_path))?;
        let path = dir.join(format!("{name}.vault"));
        let now = now();
        let vault = match std::fs::read(&path) {
            Ok(blob) => {
                Vault::open(&blob, &key, now, ttl).map_err(|source| VaultIoError::Vault {
                    path: path.clone(),
                    source,
                })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vault::empty(now),
            Err(e) => return Err(io(&path)(e)),
        };
        Ok(VaultHandle {
            lock,
            path,
            key,
            vault,
        })
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Writes the vault if it changed (an empty vault deletes the file),
    /// then releases the lock.
    pub fn save(self) -> Result<(), VaultIoError> {
        let io = |source| VaultIoError::Io {
            path: self.path.clone(),
            source,
        };
        if self.vault.is_dirty() {
            if self.vault.is_empty() {
                match std::fs::remove_file(&self.path) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(e)),
                    _ => {}
                }
            } else {
                let blob = self.vault.seal(&self.key, random_bytes());
                write_private_atomic(&self.path, &blob).map_err(io)?;
            }
        }
        FileExt::unlock(&self.lock).map_err(io)?;
        Ok(())
    }
}

/// Names of the vault files that exist, sorted.
pub fn list(dirs: &Dirs) -> Result<Vec<String>, VaultIoError> {
    let dir = vault_dir(dirs);
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(VaultIoError::Io { path: dir, source }),
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let stem = name.strip_suffix(".vault")?;
            valid_name(stem).then(|| stem.to_owned())
        })
        .collect();
    names.sort();
    Ok(names)
}

/// Deletes vault `name` under its lock, without needing the key (so a
/// vault whose key is lost can still be cleared). Returns whether it existed.
pub fn remove(dirs: &Dirs, name: &str) -> Result<bool, VaultIoError> {
    if !valid_name(name) {
        return Err(VaultIoError::BadName(name.into()));
    }
    let dir = vault_dir(dirs);
    let path = dir.join(format!("{name}.vault"));
    if !path.exists() {
        return Ok(false);
    }
    let io = |path: &PathBuf| {
        let path = path.clone();
        move |source| VaultIoError::Io { path, source }
    };
    let lock_path = dir.join(format!("{name}.lock"));
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(io(&lock_path))?;
    lock.lock_exclusive().map_err(io(&lock_path))?;
    let existed = match std::fs::remove_file(&path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(io(&path)(e)),
    };
    FileExt::unlock(&lock).map_err(io(&lock_path))?;
    Ok(existed)
}

impl PlaceholderStore for VaultHandle {
    fn get_or_assign(&mut self, label: &str, value: &[u8]) -> String {
        self.vault.get_or_assign(label, value)
    }

    fn resolve(&self, placeholder: &str) -> Option<Vec<u8>> {
        self.vault.resolve(placeholder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Key {
        Key::from_bytes([5; 32])
    }

    #[test]
    fn persist_and_reopen() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        let mut h = VaultHandle::open(&dirs, "proj1", key(), 0).unwrap();
        let p = h.get_or_assign("TOKEN", b"abc-123");
        h.save().unwrap();
        let h = VaultHandle::open(&dirs, "proj1", key(), 0).unwrap();
        assert_eq!(h.resolve(&p).unwrap(), b"abc-123");
        let path = h.path().to_path_buf();
        drop(h);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"abc-123"));

        // Wrong key: error, and the file is left untouched.
        let e = VaultHandle::open(&dirs, "proj1", Key::from_bytes([6; 32]), 0).unwrap_err();
        assert!(matches!(
            e,
            VaultIoError::Vault {
                source: VaultError::Decrypt,
                ..
            }
        ));
        assert_eq!(std::fs::read(&path).unwrap(), raw);

        // Clearing deletes the file.
        let mut h = VaultHandle::open(&dirs, "proj1", key(), 0).unwrap();
        h.vault_mut().clear();
        h.save().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn list_and_remove() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        assert!(list(&dirs).unwrap().is_empty());
        for name in ["b", "a"] {
            let mut h = VaultHandle::open(&dirs, name, key(), 0).unwrap();
            h.get_or_assign("T", b"v");
            h.save().unwrap();
        }
        assert_eq!(list(&dirs).unwrap(), ["a", "b"]);
        // No key needed.
        assert!(remove(&dirs, "a").unwrap());
        assert!(!remove(&dirs, "a").unwrap());
        assert_eq!(list(&dirs).unwrap(), ["b"]);
        assert!(remove(&dirs, "../x").is_err());
    }

    #[test]
    fn names_are_validated() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        for bad in ["", "../x", "A", "-x", "a/b"] {
            assert!(matches!(
                VaultHandle::open(&dirs, bad, key(), 0),
                Err(VaultIoError::BadName(_))
            ));
        }
        assert!(valid_name(GLOBAL) && valid_name("0123abcd_x-y"));
    }

    #[test]
    fn concurrent_writers_do_not_lose_entries() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let dirs = dirs.clone();
                std::thread::spawn(move || {
                    let mut h = VaultHandle::open(&dirs, GLOBAL, key(), 0).unwrap();
                    h.get_or_assign("T", format!("value-{i}").as_bytes());
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    h.save().unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let h = VaultHandle::open(&dirs, GLOBAL, key(), 0).unwrap();
        assert_eq!(h.vault().len(), 8);
        let mut nums: Vec<String> = (1..=8).map(|n| format!("<T_{n}>")).collect();
        nums.retain(|p| h.resolve(p).is_some());
        assert_eq!(nums.len(), 8, "numbering stays unique across processes");
    }
}
