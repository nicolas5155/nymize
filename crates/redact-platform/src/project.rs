//! Project discovery: the nearest ancestor with `.redact.toml` or `.git`.

use std::path::{Path, PathBuf};

use crate::fsutil::sha256_hex;

pub const PROJECT_FILE: &str = ".redact.toml";

/// A project root and its stable id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    /// Canonical root directory.
    pub root: PathBuf,
    /// First 32 hex chars of SHA-256 of the canonical root path. Names the
    /// project's vault; reveals nothing about the path.
    pub id: String,
    /// `<root>/.redact.toml`, if it exists.
    pub config: Option<PathBuf>,
}

impl Project {
    /// Walks up from `start` to the first directory containing
    /// `.redact.toml` or `.git`.
    pub fn discover(start: &Path) -> Option<Project> {
        let start = std::fs::canonicalize(start).ok()?;
        for dir in start.ancestors() {
            let cfg = dir.join(PROJECT_FILE);
            let has_cfg = cfg.is_file();
            if has_cfg || dir.join(".git").exists() {
                return Some(Project::at(dir, has_cfg.then_some(cfg)));
            }
        }
        None
    }

    fn at(root: &Path, config: Option<PathBuf>) -> Project {
        let id = sha256_hex(root.as_os_str().as_encoded_bytes())[..32].to_owned();
        Project {
            root: root.to_path_buf(),
            id,
            config,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_nearest_marker() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("repo");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        let p = Project::discover(&root.join("a/b")).unwrap();
        assert_eq!(p.root, std::fs::canonicalize(&root).unwrap());
        assert_eq!(p.config, None);
        assert_eq!(p.id.len(), 32);

        std::fs::write(root.join("a/.redact.toml"), "version = 1\n").unwrap();
        let p2 = Project::discover(&root.join("a/b")).unwrap();
        assert!(p2.root.ends_with("repo/a"));
        assert!(p2.config.is_some());
        assert_ne!(p.id, p2.id);
    }
}
