//! Where nymize keeps its files (XDG base directories).

use std::path::{Path, PathBuf};

/// Config and data directories. Passed around explicitly so tests (and
/// `--config-dir`-style overrides) never touch the real home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirs {
    /// `$XDG_CONFIG_HOME/nymize` (default `~/.config/nymize`): `config.toml`.
    pub config: PathBuf,
    /// `$XDG_DATA_HOME/nymize` (default `~/.local/share/nymize`): trust
    /// store, vaults, key file.
    pub data: PathBuf,
}

/// The user's home directory.
pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .or_else(std::env::home_dir)
}

fn xdg(var: &str, fallback: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| home().map(|h| h.join(fallback)))
}

impl Dirs {
    /// Directories from the environment. `NYMIZE_CONFIG_DIR` and
    /// `NYMIZE_DATA_DIR` override the XDG locations.
    pub fn from_env() -> Option<Dirs> {
        let config = std::env::var_os("NYMIZE_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| xdg("XDG_CONFIG_HOME", ".config").map(|p| p.join("nymize")))?;
        let data = std::env::var_os("NYMIZE_DATA_DIR")
            .map(PathBuf::from)
            .or_else(|| xdg("XDG_DATA_HOME", ".local/share").map(|p| p.join("nymize")))?;
        Some(Dirs { config, data })
    }

    /// Both directories under one root (tests).
    pub fn under(root: &Path) -> Dirs {
        Dirs {
            config: root.join("config"),
            data: root.join("data"),
        }
    }

    pub fn user_config(&self) -> PathBuf {
        self.config.join("config.toml")
    }

    pub fn trust_store(&self) -> PathBuf {
        self.data.join("trust.toml")
    }
}

/// Expands a leading `~/` to the home directory.
pub fn expand_tilde(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), home()) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => PathBuf::from(p),
    }
}
