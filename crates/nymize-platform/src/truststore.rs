//! Trusted project files: `{canonical path, sha256 of contents}`. Any change
//! to a file makes it untrusted again.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::dirs::Dirs;
use crate::fsutil::write_private_atomic;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    pub path: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    #[serde(default)]
    trusted: Vec<TrustEntry>,
}

#[derive(Debug)]
pub struct TrustStore {
    path: PathBuf,
    entries: Vec<TrustEntry>,
}

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: invalid trust store: {message}")]
    Invalid { path: PathBuf, message: String },
}

impl TrustStore {
    /// Opens the store (a missing file is an empty store).
    pub fn open(dirs: &Dirs) -> Result<TrustStore, TrustError> {
        let path = dirs.trust_store();
        let entries = match std::fs::read_to_string(&path) {
            Ok(s) => {
                toml::from_str::<StoreFile>(&s)
                    .map_err(|e| TrustError::Invalid {
                        path: path.clone(),
                        message: e.message().to_owned(),
                    })?
                    .trusted
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(source) => return Err(TrustError::Io { path, source }),
        };
        Ok(TrustStore { path, entries })
    }

    pub fn is_trusted(&self, file: &Path, sha256: &str) -> bool {
        self.entries
            .iter()
            .any(|e| e.path == file && e.sha256 == sha256)
    }

    /// The trusted hash for `file`, if any (it may be outdated).
    pub fn entry(&self, file: &Path) -> Option<&TrustEntry> {
        self.entries.iter().find(|e| e.path == file)
    }

    /// Trusts `file` with contents hash `sha256` (replacing an older entry).
    pub fn trust(&mut self, file: &Path, sha256: &str) {
        self.entries.retain(|e| e.path != file);
        self.entries.push(TrustEntry {
            path: file.to_path_buf(),
            sha256: sha256.to_owned(),
        });
    }

    /// Removes `file`; returns whether it was present.
    pub fn revoke(&mut self, file: &Path) -> bool {
        let n = self.entries.len();
        self.entries.retain(|e| e.path != file);
        n != self.entries.len()
    }

    pub fn save(&self) -> Result<(), TrustError> {
        let body = toml::to_string(&StoreFile {
            trusted: self.entries.clone(),
        })
        .map_err(|e| TrustError::Invalid {
            path: self.path.clone(),
            message: e.to_string(),
        })?;
        let text = format!("# Managed by `nymize trust`. Do not edit.\n{body}");
        write_private_atomic(&self.path, text.as_bytes()).map_err(|source| TrustError::Io {
            path: self.path.clone(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_revoke() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        let f = Path::new("/p/.nymize.toml");
        let mut s = TrustStore::open(&dirs).unwrap();
        assert!(!s.is_trusted(f, "aa"));
        s.trust(f, "aa");
        s.save().unwrap();
        let mut s = TrustStore::open(&dirs).unwrap();
        assert!(s.is_trusted(f, "aa"));
        assert!(!s.is_trusted(f, "bb"), "changed contents are not trusted");
        s.trust(f, "bb");
        assert!(s.is_trusted(f, "bb") && !s.is_trusted(f, "aa"));
        assert!(s.revoke(f));
        assert!(!s.revoke(f));
    }
}
