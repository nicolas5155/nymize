//! Config layering: built-in packs → user config → project config →
//! `--config` file. Later layers override earlier ones (rules by id, field
//! by field). An untrusted project file only applies its non-weakening
//! parts (see [`nymize_core::trust`]).

use std::path::{Path, PathBuf};

use nymize_core::trust::{self, Baseline, Weakening};
use nymize_core::{ConfigError, Engine, EngineOptions, Origin, ParsedFile, TermDef, compile_rules};

use crate::dirs::{Dirs, expand_tilde};
use crate::fsutil::sha256_hex;
use crate::project::Project;
use crate::truststore::{TrustError, TrustStore};

/// Which files to load.
#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// Directory used for project discovery and relative display paths.
    pub cwd: PathBuf,
    /// Extra config file (`--config`), applied last. Trusted: the user named it.
    pub config: Option<PathBuf>,
    /// Skip `~/.config/nymize/config.toml` (`--no-user-config`).
    pub no_user_config: bool,
    /// Skip project discovery entirely.
    pub no_project: bool,
}

/// The project config file and its trust state.
#[derive(Debug, Clone)]
pub struct ProjectConfig {
    /// Canonical path of `.nymize.toml`.
    pub path: PathBuf,
    /// SHA-256 of its contents (what `nymize trust` records).
    pub sha256: String,
    pub trusted: bool,
    /// Every weakening setting in the file (whether trusted or not).
    pub weakenings: Vec<Weakening>,
}

impl ProjectConfig {
    /// Weakening settings that are being ignored right now.
    pub fn ignored(&self) -> &[Weakening] {
        if self.trusted { &[] } else { &self.weakenings }
    }
}

/// Result of loading all layers.
#[derive(Debug, Clone)]
pub struct Loaded {
    /// In layer order: built-in packs, user, project (sanitized unless
    /// trusted), `--config`.
    pub files: Vec<ParsedFile>,
    /// Display path of each non-built-in file (same order as in `files`,
    /// after the packs).
    pub paths: Vec<PathBuf>,
    pub project: Option<Project>,
    pub project_config: Option<ProjectConfig>,
    /// Lines read from `[terms] files`.
    pub file_terms: Vec<String>,
    /// Terms for this run only, set by the caller (not from any file).
    pub run_terms: Vec<TermDef>,
    /// Packs in effect.
    pub packs: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}")]
    Trust(#[from] TrustError),
}

fn read(path: &Path) -> Result<String, LoadError> {
    std::fs::read_to_string(path).map_err(|source| LoadError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// `path` relative to `cwd` when it is inside it, for messages.
fn display(path: &Path, cwd: &Path) -> String {
    let cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
    path.strip_prefix(&cwd)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn default_packs() -> Vec<String> {
    nymize_rules::PACKS
        .iter()
        .filter(|p| p.default_enabled)
        .map(|p| p.name.to_owned())
        .collect()
}

/// The last `packs` list among `files`, or the defaults.
fn effective_packs<'a>(files: impl IntoIterator<Item = &'a ParsedFile>) -> Vec<String> {
    files
        .into_iter()
        .filter_map(|f| f.config.packs.clone())
        .last()
        .unwrap_or_else(default_packs)
}

/// Loads every layer.
pub fn load(dirs: &Dirs, opts: &LoadOptions) -> Result<Loaded, LoadError> {
    // User layer and --config.
    let mut user: Vec<(PathBuf, ParsedFile)> = Vec::new();
    let user_path = dirs.user_config();
    if !opts.no_user_config && user_path.is_file() {
        let f = ParsedFile::parse(
            Origin::User(display(&user_path, &opts.cwd)),
            read(&user_path)?,
        )?;
        user.push((user_path, f));
    }
    let mut explicit: Option<(PathBuf, ParsedFile)> = None;
    if let Some(p) = &opts.config {
        let f = ParsedFile::parse(Origin::User(display(p, &opts.cwd)), read(p)?)?;
        explicit = Some((p.clone(), f));
    }

    // Baseline: everything that applies without the project file.
    let base_packs = effective_packs(user.iter().chain(explicit.iter()).map(|(_, f)| f));
    let base_builtin = nymize_rules::load(Some(&base_packs))?;

    // Project layer.
    let project = if opts.no_project {
        None
    } else {
        Project::discover(&opts.cwd)
    };
    let mut project_file: Option<(PathBuf, ParsedFile)> = None;
    let mut project_config = None;
    if let Some(cfg_path) = project.as_ref().and_then(|p| p.config.clone()) {
        let src = read(&cfg_path)?;
        let sha256 = sha256_hex(src.as_bytes());
        let mut f = ParsedFile::parse(Origin::Project(display(&cfg_path, &opts.cwd)), src)?;
        let base_files: Vec<ParsedFile> = base_builtin
            .iter()
            .cloned()
            .chain(user.iter().chain(explicit.iter()).map(|(_, f)| f.clone()))
            .collect();
        let pack_refs: Vec<&str> = base_packs.iter().map(String::as_str).collect();
        let baseline = Baseline::new(&base_files, &pack_refs);
        let weakenings = trust::analyze(&f.config, &baseline);
        let trusted =
            weakenings.is_empty() || TrustStore::open(dirs)?.is_trusted(&cfg_path, &sha256);
        if !trusted {
            f.config = trust::sanitize(&f.config, &baseline);
        }
        project_config = Some(ProjectConfig {
            path: cfg_path.clone(),
            sha256,
            trusted,
            weakenings,
        });
        project_file = Some((cfg_path, f));
    }

    // Layer order: user, project, --config.
    let layered: Vec<(PathBuf, ParsedFile)> = user
        .into_iter()
        .chain(project_file)
        .chain(explicit)
        .collect();
    let packs = effective_packs(layered.iter().map(|(_, f)| f));
    let builtin = if packs == base_packs {
        base_builtin
    } else {
        nymize_rules::load(Some(&packs))?
    };

    let mut file_terms = Vec::new();
    for (path, f) in &layered {
        let Some(t) = &f.config.terms else { continue };
        let base_dir = path.parent().unwrap_or(Path::new("."));
        for tf in &t.files {
            let p = expand_tilde(tf);
            let p = if p.is_absolute() { p } else { base_dir.join(p) };
            file_terms.extend(
                read(&p)?
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .map(str::to_owned),
            );
        }
    }

    let (paths, files): (Vec<PathBuf>, Vec<ParsedFile>) = layered.into_iter().unzip();
    Ok(Loaded {
        files: builtin.into_iter().chain(files).collect(),
        paths,
        project,
        project_config,
        file_terms,
        run_terms: Vec::new(),
        packs,
    })
}

impl Loaded {
    /// `[vault] enabled` and `ttl` (seconds), last layer wins. Defaults: on, 7 days.
    pub fn vault_settings(&self) -> (bool, u64) {
        let mut enabled = true;
        let mut ttl = nymize_vault::DEFAULT_TTL_SECS;
        for v in self.files.iter().filter_map(|f| f.config.vault.as_ref()) {
            if let Some(e) = v.enabled {
                enabled = e;
            }
            // Validated when the file was parsed.
            if let Some(t) = v
                .ttl
                .as_deref()
                .and_then(|t| nymize_core::config::parse_duration(t).ok())
            {
                ttl = t;
            }
        }
        (enabled, ttl)
    }

    /// Engine options from all layers plus terms read from term files.
    pub fn engine_options(&self) -> Result<EngineOptions, ConfigError> {
        let mut o = EngineOptions::from_files(&self.files)?;
        o.terms
            .extend(self.file_terms.iter().cloned().map(TermDef::from));
        o.terms.extend(self.run_terms.iter().cloned());
        Ok(o)
    }

    /// Builds the engine. `hash_key` keys finding hashes.
    pub fn engine(&self, hash_key: [u8; 32]) -> Result<Engine, ConfigError> {
        let rules = compile_rules(&self.files)?;
        Ok(Engine::with_options(
            rules,
            hash_key,
            self.engine_options()?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nymize_core::{Action, Finding, ScanContext};

    struct Env {
        _tmp: tempfile::TempDir,
        dirs: Dirs,
        repo: PathBuf,
    }

    fn env(user: Option<&str>, project: Option<&str>) -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(tmp.path());
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        if let Some(u) = user {
            std::fs::create_dir_all(&dirs.config).unwrap();
            std::fs::write(dirs.user_config(), u).unwrap();
        }
        if let Some(p) = project {
            std::fs::write(repo.join(".nymize.toml"), p).unwrap();
        }
        Env {
            _tmp: tmp,
            dirs,
            repo,
        }
    }

    fn opts(e: &Env) -> LoadOptions {
        LoadOptions {
            cwd: e.repo.clone(),
            ..Default::default()
        }
    }

    #[test]
    fn layers_override_in_order() {
        let e = env(
            Some("version = 1\n[terms]\nvalues = [\"alpha\"]\nfiles = [\"terms.txt\"]\n"),
            Some("version = 1\nlevel = \"strict\"\n[terms]\nvalues = [\"beta\"]\n"),
        );
        std::fs::write(e.dirs.config.join("terms.txt"), "# c\ngamma\n\n").unwrap();
        let l = load(&e.dirs, &opts(&e)).unwrap();
        assert_eq!(l.paths.len(), 2);
        assert_eq!(l.file_terms, ["gamma"]);
        let pc = l.project_config.as_ref().unwrap();
        assert!(pc.trusted, "strengthening-only files need no trust");
        let eng = l.engine([0; 32]).unwrap();
        let f = eng.scan(b"alpha beta gamma", &ScanContext::default());
        assert_eq!(f.len(), 3);
        assert_eq!(
            eng.level(&ScanContext::default()).0,
            nymize_core::Level::Strict
        );

        let mut o = opts(&e);
        o.no_user_config = true;
        o.no_project = true;
        let l = load(&e.dirs, &o).unwrap();
        assert!(l.paths.is_empty() && l.project.is_none());
    }

    const WEAK_PROJECT: &str = r#"version = 1
level = "relaxed"
packs = ["secrets"]
disable = ["pii.email", "secrets.github-token", "kv.secret-assignment"]
[levels]
agent = "relaxed"
[[levels.paths]]
glob = "**"
level = "relaxed"
[[rules]]
id = "secrets.github-token"
severity = "low"
pattern = 'nothing-will-match-this'
secret_group = 0
[[rules]]
id = "proj.hide"
category = "generic"
severity = "low"
pattern = '[a-z]+'
supersedes = ["pii.email", "secrets.github-token"]
[safe]
regexes = ['.']
paths = ["**"]
"#;

    fn sample() -> String {
        // Built at runtime so no secret-shaped literal sits in the source.
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        let pw = "Zq8".repeat(6);
        format!(
            "contact jane.doe@corp-mail.net\ntoken {gh}\ndb_password = {pw}\nserver 93.184.216.34\n"
        )
    }

    fn covered_by(f: &Finding, others: &[Finding]) -> bool {
        others.iter().any(|o| {
            o.span.start <= f.span.start && o.span.end >= f.span.end && o.action >= f.action
        })
    }

    #[test]
    fn untrusted_project_never_weakens() {
        let input = sample();
        let none = env(None, None);
        let base = load(&none.dirs, &opts(&none))
            .unwrap()
            .engine([0; 32])
            .unwrap();
        let weak = env(None, Some(WEAK_PROJECT));
        let l = load(&weak.dirs, &opts(&weak)).unwrap();
        let pc = l.project_config.as_ref().unwrap();
        assert!(!pc.trusted);
        assert!(pc.ignored().len() >= 8, "{:?}", pc.weakenings);
        let eng = l.engine([0; 32]).unwrap();
        for client in [
            nymize_core::Client::Cli,
            nymize_core::Client::Agent("claude-code"),
        ] {
            let ctx = ScanContext {
                client,
                path: Some("src/app.log".into()),
                ..Default::default()
            };
            let want = base.scan(input.as_bytes(), &ctx);
            let got = eng.scan(input.as_bytes(), &ctx);
            assert!(want.len() >= 3, "{want:?}");
            for f in &want {
                assert!(covered_by(f, &got), "lost or weakened {f:?} in {got:?}");
            }
            assert!(want.iter().any(|f| f.action >= Action::Redact));
        }
    }

    #[test]
    fn trusted_project_applies_and_changes_revoke_trust() {
        let weak = env(None, Some(WEAK_PROJECT));
        let l = load(&weak.dirs, &opts(&weak)).unwrap();
        let pc = l.project_config.unwrap();
        let mut store = TrustStore::open(&weak.dirs).unwrap();
        store.trust(&pc.path, &pc.sha256);
        store.save().unwrap();

        let l = load(&weak.dirs, &opts(&weak)).unwrap();
        assert!(l.project_config.as_ref().unwrap().trusted);
        assert_eq!(l.packs, ["secrets"]);
        let eng = l.engine([0; 32]).unwrap();
        assert!(
            eng.scan(sample().as_bytes(), &ScanContext::default())
                .is_empty()
        );

        std::fs::write(
            weak.repo.join(".nymize.toml"),
            format!("{WEAK_PROJECT}\n# edited\n"),
        )
        .unwrap();
        let l = load(&weak.dirs, &opts(&weak)).unwrap();
        assert!(
            !l.project_config.unwrap().trusted,
            "edits must be re-trusted"
        );
    }

    #[test]
    fn errors_name_the_file() {
        let e = env(None, Some("version = 1\nlevle = \"strict\"\n"));
        let err = load(&e.dirs, &opts(&e)).unwrap_err().to_string();
        assert!(err.starts_with(".nymize.toml:2:"), "{err}");
    }
}
