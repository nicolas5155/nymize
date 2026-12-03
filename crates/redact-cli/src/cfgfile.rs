//! Writing to the user config or the project's `.redact.toml`.

use std::path::PathBuf;

use redact_core::{Origin, ParsedFile};
use redact_platform::TrustStore;
use redact_platform::fsutil::{sha256_hex, write_atomic};
use redact_platform::project::PROJECT_FILE;

use crate::args::Scope;
use crate::error::{CliError, Result};
use crate::session::{Base, note};

/// Start of a config file created by a command.
pub const NEW_FILE: &str = "# redact config. Editor completion: `redact config schema > redact.schema.json`\n\
                        # and add `#:schema ./redact.schema.json` as the first line.\nversion = 1\n";

/// A config file to change.
pub struct Target {
    pub path: PathBuf,
    pub project: bool,
}

impl Target {
    /// `--project` / `--user`, else `default_project` decides (project only
    /// if we are inside one).
    pub fn choose(base: &Base, scope: &Scope, default_project: bool) -> Result<Target> {
        let project =
            scope.project || (!scope.user && default_project && base.loaded.project.is_some());
        if project {
            let Some(p) = &base.loaded.project else {
                return Err(CliError::usage(
                    "not inside a project (no .git or .redact.toml above this directory); use --user",
                ));
            };
            Ok(Target {
                path: p.root.join(PROJECT_FILE),
                project: true,
            })
        } else {
            Ok(Target {
                path: base.dirs.user_config(),
                project: false,
            })
        }
    }

    /// Current contents (a new file starts with `version = 1`).
    pub fn read(&self) -> Result<String> {
        match std::fs::read_to_string(&self.path) {
            Ok(s) => Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NEW_FILE.into()),
            Err(e) => Err(CliError::io_on(self.path.display(), e)),
        }
    }

    fn origin(&self, base: &Base) -> Origin {
        let shown = base.display_path(&self.path);
        if self.project {
            Origin::Project(shown)
        } else {
            Origin::User(shown)
        }
    }

    /// Checks that `text` is a valid config file.
    pub fn validate(&self, base: &Base, text: &str) -> Result<ParsedFile> {
        Ok(ParsedFile::parse(self.origin(base), text)?)
    }

    /// Validates and writes `text`. If the project file was trusted and has
    /// not changed since it was loaded, the new contents stay trusted: the
    /// change is ours and does not weaken anything.
    pub fn write(&self, base: &Base, text: &str) -> Result<()> {
        self.validate(base, text)?;
        let retrust = self.project
            && base.loaded.project_config.as_ref().is_some_and(|pc| {
                pc.trusted
                    && !pc.weakenings.is_empty()
                    && std::fs::read(&pc.path).is_ok_and(|b| sha256_hex(&b) == pc.sha256)
            });
        write_atomic(&self.path, text.as_bytes())
            .map_err(|e| CliError::io_on(self.path.display(), e))?;
        if retrust {
            let path = std::fs::canonicalize(&self.path)
                .map_err(|e| CliError::io_on(self.path.display(), e))?;
            let mut ts = TrustStore::open(&base.dirs).map_err(CliError::config)?;
            ts.trust(&path, &sha256_hex(text.as_bytes()));
            ts.save().map_err(CliError::config)?;
            note("the file was trusted; it stays trusted with this change");
        }
        Ok(())
    }
}
