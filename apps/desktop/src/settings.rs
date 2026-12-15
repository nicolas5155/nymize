//! App preferences (not nymize configuration, which stays in
//! `~/.config/nymize`): level override, project folder, shortcuts.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const LEVELS: [&str; 3] = ["strict", "balanced", "relaxed"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None`: the level from nymize's own configuration.
    pub level: Option<String>,
    /// Commands run here, so its `.nymize.toml` and vault apply. `None`:
    /// the home directory (the global vault).
    pub project: Option<PathBuf>,
    /// Global shortcuts for the clipboard actions.
    pub shortcuts: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            level: None,
            project: None,
            shortcuts: true,
        }
    }
}

impl Settings {
    /// Missing or unreadable settings fall back to the defaults.
    pub fn load(path: &Path) -> Settings {
        let mut s: Settings = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if s.level.as_deref().is_some_and(|l| !LEVELS.contains(&l)) {
            s.level = None;
        }
        s
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let dir = path.parent().ok_or("no settings directory")?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let tmp = path.with_extension("json.tmp");
        let body = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, body).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Working directory for nymize: the project folder if it still
    /// exists, else `home`.
    pub fn cwd(&self, home: &Path) -> PathBuf {
        match &self.project {
            Some(p) if p.is_dir() => p.clone(),
            _ => home.to_path_buf(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("sub/settings.json");
        assert_eq!(Settings::load(&path), Settings::default());
        let s = Settings {
            level: Some("strict".into()),
            project: Some(d.path().into()),
            shortcuts: false,
        };
        s.save(&path).unwrap();
        assert_eq!(Settings::load(&path), s);
        assert_eq!(s.cwd(Path::new("/home/x")), d.path());

        // Unknown level and a vanished project folder are ignored.
        std::fs::write(&path, r#"{"level":"paranoid","project":"/nonexistent/p"}"#).unwrap();
        let s = Settings::load(&path);
        assert_eq!(s.level, None);
        assert!(s.shortcuts);
        assert_eq!(s.cwd(Path::new("/home/x")), Path::new("/home/x"));
        std::fs::write(&path, "not json").unwrap();
        assert_eq!(Settings::load(&path), Settings::default());
    }
}
