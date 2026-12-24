//! Everything a command needs: dirs, loaded config, engine, vault choice.

use std::io::Write;
use std::path::{Path, PathBuf};

use nymize_core::{Client, Engine, ScanContext};
use nymize_platform::keys::{KeyError, random_bytes};
use nymize_platform::{
    Dirs, GLOBAL, KeySource, Keychain, LoadOptions, Loaded, MacKeychain, NoKeychain, SecretTool,
    hash_key, load, vault_key,
};
use nymize_vault::Key;

use crate::args::{ClientArg, Global};
use crate::error::{CliError, Result};

/// Where placeholders go.
#[derive(Debug, Clone)]
pub enum VaultChoice {
    /// Run-local store (`--no-vault` or `[vault] enabled = false`).
    Off,
    On {
        name: String,
        key: Key,
        ttl: u64,
    },
}

/// What every command needs: directories and the loaded config layers.
pub struct Base {
    pub global: Global,
    pub dirs: Dirs,
    pub cwd: PathBuf,
    pub loaded: Loaded,
}

/// A [`Base`] plus the engine and vault choice (commands that scan).
pub struct Session {
    pub global: Global,
    pub dirs: Dirs,
    pub cwd: PathBuf,
    pub loaded: Loaded,
    pub engine: Engine,
    pub vault: VaultChoice,
}

pub fn dirs() -> Result<Dirs> {
    Dirs::from_env().ok_or_else(|| {
        CliError::io(
            "cannot find the home directory (set HOME or NYMIZE_CONFIG_DIR/NYMIZE_DATA_DIR)",
        )
    })
}

pub fn keychain(global: &Global) -> Box<dyn Keychain> {
    if global.no_keychain {
        Box::new(NoKeychain)
    } else if cfg!(target_os = "macos") {
        Box::new(MacKeychain::default())
    } else {
        Box::new(SecretTool)
    }
}

impl Base {
    pub fn open(global: Global) -> Result<Base> {
        let cwd = std::env::current_dir().map_err(|e| CliError::io_on("current directory", e))?;
        Base::open_in(global, cwd)
    }

    /// Like [`Base::open`], for work on behalf of another directory (a
    /// hook's session directory).
    pub fn open_in(global: Global, cwd: PathBuf) -> Result<Base> {
        let dirs = dirs()?;
        let loaded = load(
            &dirs,
            &LoadOptions {
                cwd: cwd.clone(),
                config: global.config.clone(),
                no_user_config: global.no_user_config,
                no_project: false,
            },
        )?;
        Ok(Base {
            global,
            dirs,
            cwd,
            loaded,
        })
    }

    /// `path` relative to the working directory when it is below it.
    pub fn display_path(&self, path: &Path) -> String {
        display_path(&self.cwd, path)
    }

    /// Vault for this run: `--vault`, else the project's, else "global".
    pub fn vault_name(&self) -> Result<String> {
        let name = match &self.global.vault {
            Some(n) => n.clone(),
            None => self
                .loaded
                .project
                .as_ref()
                .map_or_else(|| GLOBAL.to_owned(), |p| p.id.clone()),
        };
        if !nymize_platform::vault::valid_name(&name) {
            return Err(CliError::usage(format!(
                "invalid vault name {name:?} (use a-z, 0-9, '-', '_')"
            )));
        }
        Ok(name)
    }

    /// Loads (or creates) the vault key, noting a key-file fallback with -v.
    pub fn vault_key(&self) -> Result<(Key, KeySource), KeyError> {
        let r = vault_key(&self.dirs, keychain(&self.global).as_ref());
        if self.global.verbose
            && let Ok((_, KeySource::File(p))) = &r
        {
            note(&format!(
                "vault key from {} (no OS keychain available)",
                p.display()
            ));
        }
        r
    }
}

/// `path` relative to `cwd` when it is below it. Compares canonical paths
/// if the plain ones differ, as when one went through a symlink (macOS
/// `/var` → `/private/var`) or `cwd` came from a hook payload.
pub fn display_path(cwd: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(cwd) {
        return rel.display().to_string();
    }
    if let (Ok(c), Ok(p)) = (std::fs::canonicalize(cwd), std::fs::canonicalize(path))
        && let Ok(rel) = p.strip_prefix(&c)
    {
        return rel.display().to_string();
    }
    path.display().to_string()
}

impl Session {
    pub fn from_base(base: Base) -> Result<Session> {
        let key = base.vault_key();
        Session::with_key(base, key)
    }

    /// A session that only detects: it neither reads nor creates the vault
    /// or its key.
    pub fn without_vault(mut base: Base) -> Result<Session> {
        base.global.no_vault = true;
        Session::with_key(base, Err(KeyError::Keychain("not used".into())))
    }

    /// [`Session::from_base`] with the vault key already looked up.
    pub fn with_key(base: Base, key: Result<(Key, KeySource), KeyError>) -> Result<Session> {
        let (enabled, ttl) = base.loaded.vault_settings();
        let use_vault = enabled && !base.global.no_vault;
        let key = match key {
            Ok((key, _)) => Some(key),
            // Without a vault the key only keys finding hashes, so a
            // throwaway key is fine.
            Err(_) if !use_vault => None,
            Err(e) => return Err(e.into()),
        };
        let hash = key.as_ref().map_or_else(random_bytes::<32>, hash_key);
        let engine = base.loaded.engine(hash)?;
        let vault = match key {
            Some(key) if use_vault => VaultChoice::On {
                name: base.vault_name()?,
                key,
                ttl,
            },
            _ => VaultChoice::Off,
        };
        let Base {
            global,
            dirs,
            cwd,
            loaded,
        } = base;
        let s = Session {
            global,
            dirs,
            cwd,
            loaded,
            engine,
            vault,
        };
        s.warn_untrusted();
        Ok(s)
    }

    fn warn_untrusted(&self) {
        if self.global.quiet {
            return;
        }
        if let Some(pc) = &self.loaded.project_config {
            let ignored = pc.ignored();
            if !ignored.is_empty() {
                note(&format!(
                    "{} has {} setting(s) that weaken protection; they are ignored until you run `nymize trust`",
                    self.display_path(&pc.path),
                    ignored.len()
                ));
                if self.global.verbose {
                    for w in ignored {
                        note(&format!("  ignored: {w}"));
                    }
                }
            }
        }
        if self.global.verbose {
            for p in &self.loaded.paths {
                note(&format!("config: {}", self.display_path(p)));
            }
            note(&format!("packs: {}", self.loaded.packs.join(", ")));
            match &self.vault {
                VaultChoice::Off => note("vault: off (placeholders last for this run only)"),
                VaultChoice::On { name, .. } => note(&format!("vault: {name}")),
            }
        }
    }

    /// `path` relative to the working directory when it is below it.
    pub fn display_path(&self, path: &Path) -> String {
        display_path(&self.cwd, path)
    }

    /// Scan context for an input. `file` is the input path (`None`: stdin);
    /// `--path-hint` takes precedence. Paths are made relative to the
    /// project root (or the working directory) for path rules.
    pub fn context(&self, file: Option<&Path>) -> ScanContext {
        let path = self.global.path_hint.clone().or_else(|| {
            let f = file?;
            let abs = std::fs::canonicalize(f).unwrap_or_else(|_| self.cwd.join(f));
            let base = self
                .loaded
                .project
                .as_ref()
                .map_or(self.cwd.as_path(), |p| p.root.as_path());
            let rel = abs.strip_prefix(base).unwrap_or(&abs);
            Some(
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/"),
            )
        });
        ScanContext {
            path,
            client: match self.global.client {
                ClientArg::Cli => Client::Cli,
                ClientArg::Agent => Client::Agent("cli"),
            },
            level: self.global.level,
            format: self.global.format,
        }
    }
}

/// A note on stderr (`nymize: …`).
pub fn note(msg: &str) {
    let _ = writeln!(std::io::stderr().lock(), "nymize: {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_path_is_relative_through_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(real.join("proj")).unwrap();
        std::fs::write(real.join("proj/.nymize.toml"), "").unwrap();
        let file = real.join("proj/.nymize.toml");
        assert_eq!(display_path(&real.join("proj"), &file), ".nymize.toml");
        #[cfg(unix)]
        {
            // The working directory reached through a symlink, as with
            // macOS's /var → /private/var.
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert_eq!(display_path(&link.join("proj"), &file), ".nymize.toml");
            assert_eq!(
                display_path(&real.join("proj"), &link.join("proj/.nymize.toml")),
                ".nymize.toml"
            );
        }
        // Outside the working directory: unchanged.
        assert_eq!(
            display_path(&real.join("other"), &file),
            file.display().to_string()
        );
    }
}
