//! Everything a command needs: dirs, loaded config, engine, vault choice.

use std::io::Write;
use std::path::{Path, PathBuf};

use redact_core::{Client, Engine, ScanContext};
use redact_platform::keys::random_bytes;
use redact_platform::{
    Dirs, GLOBAL, KeySource, Keychain, LoadOptions, Loaded, NoKeychain, SecretTool, hash_key, load,
    vault_key,
};
use redact_vault::Key;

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
            "cannot find the home directory (set HOME or REDACT_CONFIG_DIR/REDACT_DATA_DIR)",
        )
    })
}

pub fn keychain(global: &Global) -> Box<dyn Keychain> {
    if global.no_keychain {
        Box::new(NoKeychain)
    } else {
        Box::new(SecretTool)
    }
}

impl Session {
    pub fn open(global: Global) -> Result<Session> {
        let dirs = dirs()?;
        let cwd = std::env::current_dir().map_err(|e| CliError::io_on("current directory", e))?;
        let loaded = load(
            &dirs,
            &LoadOptions {
                cwd: cwd.clone(),
                config: global.config.clone(),
                no_user_config: global.no_user_config,
                no_project: false,
            },
        )?;
        let (enabled, ttl) = loaded.vault_settings();
        let use_vault = enabled && !global.no_vault;
        let key = match vault_key(&dirs, keychain(&global).as_ref()) {
            Ok((key, source)) => {
                if global.verbose
                    && let KeySource::File(p) = &source
                {
                    note(&format!(
                        "vault key from {} (no OS keychain available)",
                        p.display()
                    ));
                }
                Some(key)
            }
            // Without a vault the key only keys finding hashes, so a
            // throwaway key is fine.
            Err(_) if !use_vault => None,
            Err(e) => return Err(e.into()),
        };
        let hash = key.as_ref().map_or_else(random_bytes::<32>, hash_key);
        let engine = loaded.engine(hash)?;
        let vault = match key {
            Some(key) if use_vault => {
                let name = match &global.vault {
                    Some(n) => n.clone(),
                    None => loaded
                        .project
                        .as_ref()
                        .map_or_else(|| GLOBAL.to_owned(), |p| p.id.clone()),
                };
                if !redact_platform::vault::valid_name(&name) {
                    return Err(CliError::usage(format!(
                        "invalid vault name {name:?} (use a-z, 0-9, '-', '_')"
                    )));
                }
                VaultChoice::On { name, key, ttl }
            }
            _ => VaultChoice::Off,
        };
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
                    "{} has {} setting(s) that weaken protection; they are ignored until you run `redact trust`",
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
        path.strip_prefix(&self.cwd)
            .unwrap_or(path)
            .display()
            .to_string()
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

/// A note on stderr (`redact: …`).
pub fn note(msg: &str) {
    let _ = writeln!(std::io::stderr().lock(), "redact: {msg}");
}
