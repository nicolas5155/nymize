//! `nymize config show|schema`.

use std::fmt::Write as _;
use std::process::ExitCode;

use nymize_core::{Origin, RuleSource, compile_rules};
use serde::Serialize;

use crate::args::ConfigCommand;
use crate::error::Result;
use crate::io::{print, print_json};
use crate::session::Base;

/// The checked-in schema (CI keeps it in sync with the config model).
const SCHEMA: &str = include_str!("../../../schema/nymize-config.v1.json");

pub fn run(base: &Base, cmd: &ConfigCommand) -> Result<ExitCode> {
    match cmd {
        ConfigCommand::Show => show(base),
        ConfigCommand::Schema => {
            print(SCHEMA)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// A value and the file it comes from (`None`: built-in default).
#[derive(Serialize)]
struct Sourced<T> {
    value: T,
    from: Option<String>,
}

impl<T: std::fmt::Display> Sourced<T> {
    fn text(&self) -> String {
        match &self.from {
            Some(f) => format!("{}  (from {f})", self.value),
            None => format!("{}  (default)", self.value),
        }
    }
}

#[derive(Serialize)]
struct FileInfo {
    kind: &'static str,
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted: Option<bool>,
    /// Weakening settings ignored because the file is not trusted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ignored: Vec<String>,
}

#[derive(Serialize)]
struct PathLevelInfo {
    glob: String,
    level: String,
    from: String,
}

#[derive(Serialize, Default)]
struct RuleCounts {
    total: usize,
    builtin: usize,
    user: usize,
    project: usize,
    disabled: Vec<String>,
}

#[derive(Serialize, Default)]
struct SafeCounts {
    hashes: usize,
    regexes: usize,
    paths: usize,
    rule_entries: usize,
}

#[derive(Serialize)]
struct Effective {
    version: u32,
    files: Vec<FileInfo>,
    packs: Sourced<String>,
    level: Sourced<String>,
    level_cli: Option<Sourced<String>>,
    level_agent: Option<Sourced<String>>,
    level_paths: Vec<PathLevelInfo>,
    vault_enabled: Sourced<bool>,
    vault_ttl: Sourced<String>,
    rules: RuleCounts,
    /// Counts only: terms are sensitive.
    terms: usize,
    term_files: usize,
    keys: Vec<String>,
    /// User and project entries only.
    safe: SafeCounts,
}

/// `604800` → `7d`.
pub fn fmt_ttl(secs: u64) -> String {
    match secs {
        0 => "0 (never expire)".into(),
        s if s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s % 3_600 == 0 => format!("{}h", s / 3_600),
        s if s % 60 == 0 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

fn effective(base: &Base) -> Result<Effective> {
    let files = &base.loaded.files;
    let label = |o: &Origin| Some(o.label());
    let mut packs_from = None;
    let mut level = Sourced {
        value: "balanced".to_owned(),
        from: None,
    };
    let (mut cli, mut agent) = (None, None);
    let mut paths = Vec::new();
    let mut enabled = Sourced {
        value: true,
        from: None,
    };
    let mut ttl = Sourced {
        value: fmt_ttl(nymize_vault::DEFAULT_TTL_SECS),
        from: None,
    };
    let mut keys = Vec::new();
    let mut safe = SafeCounts::default();
    let mut terms = 0;
    let mut term_files = 0;
    for f in files {
        let c = &f.config;
        if c.packs.is_some() {
            packs_from = label(&f.origin);
        }
        if let Some(l) = c.level {
            level = Sourced {
                value: l.to_string(),
                from: label(&f.origin),
            };
        }
        if let Some(ls) = &c.levels {
            if let Some(l) = ls.cli {
                cli = Some(Sourced {
                    value: l.to_string(),
                    from: label(&f.origin),
                });
            }
            if let Some(l) = ls.agent {
                agent = Some(Sourced {
                    value: l.to_string(),
                    from: label(&f.origin),
                });
            }
            for p in &ls.paths {
                paths.push(PathLevelInfo {
                    glob: p.glob.clone(),
                    level: p.level.to_string(),
                    from: f.origin.label(),
                });
            }
        }
        if let Some(v) = &c.vault {
            if let Some(e) = v.enabled {
                enabled = Sourced {
                    value: e,
                    from: label(&f.origin),
                };
            }
            if let Some(t) = v
                .ttl
                .as_deref()
                .and_then(|t| nymize_core::config::parse_duration(t).ok())
            {
                ttl = Sourced {
                    value: fmt_ttl(t),
                    from: label(&f.origin),
                };
            }
        }
        if let Some(t) = &c.terms {
            terms += t.values.len();
            term_files += t.files.len();
        }
        if let Some(k) = &c.keys {
            keys.extend(k.names.iter().cloned());
        }
        // Built-in packs carry many per-rule entries; count only yours.
        if let Some(s) = &c.safe
            && !matches!(f.origin, Origin::Builtin(_))
        {
            safe.hashes += s.hashes.len();
            safe.regexes += s.regexes.len();
            safe.paths += s.paths.len();
            safe.rule_entries += s.rules.len();
        }
    }
    terms += base.loaded.file_terms.len();

    let mut rules = RuleCounts::default();
    for r in compile_rules(files)? {
        rules.total += 1;
        match r.source {
            RuleSource::Builtin { .. } => rules.builtin += 1,
            RuleSource::User => rules.user += 1,
            RuleSource::Project => rules.project += 1,
        }
    }
    let mut disabled: Vec<String> = base.loaded.engine_options()?.disabled.into_iter().collect();
    disabled.sort();
    rules.disabled = disabled;

    let mut finfo = Vec::new();
    for (i, path) in base.loaded.paths.iter().enumerate() {
        let f = &files[files.len() - base.loaded.paths.len() + i];
        let kind = match f.origin {
            Origin::Project(_) => "project",
            _ if base.global.config.as_deref() == Some(path.as_path()) => "--config",
            _ => "user",
        };
        let (trusted, ignored) = match (&f.origin, &base.loaded.project_config) {
            (Origin::Project(_), Some(pc)) => (
                (!pc.weakenings.is_empty()).then_some(pc.trusted),
                pc.ignored().iter().map(ToString::to_string).collect(),
            ),
            _ => (None, Vec::new()),
        };
        finfo.push(FileInfo {
            kind,
            path: base.display_path(path),
            trusted,
            ignored,
        });
    }

    Ok(Effective {
        version: 1,
        files: finfo,
        packs: Sourced {
            value: base.loaded.packs.join(", "),
            from: packs_from,
        },
        level,
        level_cli: cli,
        level_agent: agent,
        level_paths: paths,
        vault_enabled: enabled,
        vault_ttl: ttl,
        rules,
        terms,
        term_files,
        keys,
        safe,
    })
}

fn show(base: &Base) -> Result<ExitCode> {
    let e = effective(base)?;
    if base.global.json {
        print_json(&e)?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut o = String::new();
    let _ = writeln!(o, "config files (later ones override earlier ones):");
    let _ = writeln!(o, "  built-in packs");
    for f in &e.files {
        let mut line = format!("  {:8} {}", f.kind, f.path);
        match f.trusted {
            Some(true) => line.push_str("  (trusted)"),
            Some(false) => {
                let _ = write!(
                    line,
                    "  (not trusted: {} setting(s) ignored; see `nymize trust`)",
                    f.ignored.len()
                );
            }
            None => {}
        }
        let _ = writeln!(o, "{line}");
    }
    let _ = writeln!(o, "packs:        {}", e.packs.text());
    let _ = writeln!(o, "level:        {}", e.level.text());
    for (name, l) in [("cli", &e.level_cli), ("agent", &e.level_agent)] {
        if let Some(l) = l {
            let _ = writeln!(o, "  {name:10} {}", l.text());
        }
    }
    for p in &e.level_paths {
        let _ = writeln!(o, "  path {}: {}  (from {})", p.glob, p.level, p.from);
    }
    let _ = writeln!(
        o,
        "vault:        {}",
        Sourced {
            value: if e.vault_enabled.value { "on" } else { "off" },
            from: e.vault_enabled.from.clone()
        }
        .text()
    );
    let _ = writeln!(o, "  ttl        {}", e.vault_ttl.text());
    let r = &e.rules;
    let _ = writeln!(
        o,
        "rules:        {} (built-in {}, user {}, project {})",
        r.total, r.builtin, r.user, r.project
    );
    if !r.disabled.is_empty() {
        let _ = writeln!(o, "  disabled   {}", r.disabled.join(", "));
    }
    let _ = writeln!(
        o,
        "terms:        {} value(s), {} term file(s) (values not shown)",
        e.terms, e.term_files
    );
    if !e.keys.is_empty() {
        let _ = writeln!(o, "keys:         {}", e.keys.join(", "));
    }
    let s = &e.safe;
    let _ = writeln!(
        o,
        "safe list:    {} hash(es), {} regex(es), {} path(s), {} rule entr{}",
        s.hashes,
        s.regexes,
        s.paths,
        s.rule_entries,
        if s.rule_entries == 1 { "y" } else { "ies" }
    );
    print(&o)?;
    Ok(ExitCode::SUCCESS)
}
