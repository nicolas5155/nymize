//! Trust model: what in a project file weakens protection.
//!
//! A project file (`.nymize.toml`) may add rules or make things stricter
//! freely. Anything that weakens protection only applies after
//! `nymize trust`, and is asked again whenever the file changes. Until then
//! [`sanitize`] removes those parts.
//!
//! Weakening:
//! - `disable` entries; any `[safe]` entry
//! - `packs` that leave out a default pack
//! - `level` / `[levels]` values lower than what applies without the file
//!   (a path level must not be below any base level, because path globs
//!   take precedence over the client level)
//! - `[terms]` with a lower `severity` or `case_sensitive = true`
//! - terms with `replace`: they change text for good, without a placeholder
//! - overrides of existing rules that lower `severity` / `confidence`, or
//!   change `category`, `pattern`, `keywords`, `min_entropy`, `validator`,
//!   `secret_group`, `formatter`, `paths` or add `supersedes`
//! - new rules with `supersedes` (they can hide other rules' findings)

use std::collections::HashMap;

use crate::config::{ConfigFile, RuleDef, TermDef};
use crate::rule::ParsedFile;
use crate::types::{Confidence, Level, Severity};

/// One weakening setting, described for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakening(pub String);

impl std::fmt::Display for Weakening {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What applies without the project file.
#[derive(Debug, Clone)]
pub struct Baseline {
    /// Rules from built-in packs and the user config, by id: (severity, confidence).
    rules: HashMap<String, (Option<Severity>, Option<Confidence>)>,
    default: Level,
    cli: Level,
    agent: Level,
    /// Highest level any base `[[levels.paths]]` entry sets.
    max_path: Option<Level>,
    term_severity: Severity,
    terms_case_sensitive: bool,
    default_packs: Vec<String>,
}

impl Baseline {
    /// `base`: built-in packs + user config, in layer order.
    /// `default_packs`: packs enabled when no `packs` list is given.
    pub fn new(base: &[ParsedFile], default_packs: &[&str]) -> Self {
        let mut rules: HashMap<String, (Option<Severity>, Option<Confidence>)> = HashMap::new();
        let mut default = None;
        let mut cli = None;
        let mut agent = None;
        let mut max_path: Option<Level> = None;
        let mut term_severity = Severity::High;
        let mut terms_case_sensitive = false;
        for f in base {
            for r in &f.config.rules {
                let e = rules.entry(r.id.get_ref().clone()).or_default();
                if r.severity.is_some() {
                    e.0 = r.severity;
                }
                if r.confidence.is_some() {
                    e.1 = r.confidence;
                }
            }
            if let Some(l) = f.config.level {
                default = Some(l);
            }
            if let Some(ls) = &f.config.levels {
                cli = ls.cli.or(cli);
                agent = ls.agent.or(agent);
                for p in &ls.paths {
                    max_path = max_path.max(Some(p.level));
                }
            }
            if let Some(t) = &f.config.terms {
                term_severity = t.severity.unwrap_or(term_severity);
                terms_case_sensitive = t.case_sensitive.unwrap_or(terms_case_sensitive);
            }
        }
        let default = default.unwrap_or(Level::Balanced);
        Baseline {
            rules,
            default,
            cli: cli.unwrap_or(default),
            agent: agent.unwrap_or(default),
            max_path,
            term_severity,
            terms_case_sensitive,
            default_packs: default_packs.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// A project path level below this can lower some client's level.
    fn path_floor(&self) -> Level {
        self.default
            .max(self.cli)
            .max(self.agent)
            .max(self.max_path.unwrap_or(Level::Relaxed))
    }
}

/// Field names of a rule override that weaken an existing rule.
fn weakening_fields(
    def: &RuleDef,
    base: &(Option<Severity>, Option<Confidence>),
) -> Vec<&'static str> {
    let mut v = Vec::new();
    if let (Some(new), Some(old)) = (def.severity, base.0)
        && new < old
    {
        v.push("severity");
    }
    let old_conf = base.1.unwrap_or(Confidence::High);
    if def.confidence.is_some_and(|c| c < old_conf) {
        v.push("confidence");
    }
    if def.category.is_some() {
        v.push("category");
    }
    if def.pattern.is_some() {
        v.push("pattern");
    }
    if def.keywords.is_some() {
        v.push("keywords");
    }
    if def.min_entropy.is_some() {
        v.push("min_entropy");
    }
    if def.validator.is_some() {
        v.push("validator");
    }
    if def.secret_group.is_some() {
        v.push("secret_group");
    }
    if def.formatter.is_some() {
        v.push("formatter");
    }
    if def.paths.is_some() {
        v.push("paths");
    }
    if def.supersedes.is_some() {
        v.push("supersedes");
    }
    v
}

/// Lists the weakening settings of a project config.
pub fn analyze(project: &ConfigFile, base: &Baseline) -> Vec<Weakening> {
    let mut out = Vec::new();
    for id in &project.disable {
        out.push(Weakening(format!("disables rule {id:?}")));
    }
    if let Some(packs) = &project.packs {
        for p in &base.default_packs {
            if !packs.contains(p) {
                out.push(Weakening(format!("leaves out the built-in pack {p:?}")));
            }
        }
    }
    if let Some(safe) = &project.safe {
        let n = safe.hashes.len() + safe.regexes.len() + safe.paths.len();
        if n > 0 {
            out.push(Weakening(format!(
                "adds {n} [safe] entr{}",
                if n == 1 { "y" } else { "ies" }
            )));
        }
        for r in &safe.rules {
            out.push(Weakening(format!(
                "adds safe-list entries for rule {:?}",
                r.rule
            )));
        }
    }
    if let Some(l) = project.level
        && l < base.default
    {
        out.push(Weakening(format!(
            "lowers level to {l} (from {})",
            base.default
        )));
    }
    if let Some(ls) = &project.levels {
        if let Some(l) = ls.cli
            && l < base.cli
        {
            out.push(Weakening(format!(
                "lowers the cli level to {l} (from {})",
                base.cli
            )));
        }
        if let Some(l) = ls.agent
            && l < base.agent
        {
            out.push(Weakening(format!(
                "lowers the agent level to {l} (from {})",
                base.agent
            )));
        }
        let floor = base.path_floor();
        for p in &ls.paths {
            if p.level < floor {
                out.push(Weakening(format!(
                    "lowers the level to {} for {:?}",
                    p.level, p.glob
                )));
            }
        }
    }
    if let Some(t) = &project.terms {
        if let Some(sev) = t.severity
            && sev < base.term_severity
        {
            out.push(Weakening(format!(
                "lowers the term severity to {sev} (from {})",
                base.term_severity
            )));
        }
        if t.case_sensitive == Some(true) && !base.terms_case_sensitive {
            out.push(Weakening("makes term matching case-sensitive".into()));
        }
        let n = t.values.iter().filter(|v| v.replace().is_some()).count();
        if n > 0 {
            out.push(Weakening(format!(
                "replaces {n} term(s) with fixed text instead of placeholders"
            )));
        }
    }
    for r in &project.rules {
        let id = r.id.get_ref();
        match base.rules.get(id) {
            Some(b) => {
                let fields = weakening_fields(r, b);
                if !fields.is_empty() {
                    out.push(Weakening(format!(
                        "changes rule {id:?}: {}",
                        fields.join(", ")
                    )));
                }
            }
            None if r.supersedes.is_some() => {
                out.push(Weakening(format!("new rule {id:?} supersedes other rules")));
            }
            None => {}
        }
    }
    out
}

/// Returns a copy of `project` without its weakening settings.
pub fn sanitize(project: &ConfigFile, base: &Baseline) -> ConfigFile {
    let mut c = project.clone();
    c.disable.clear();
    c.safe = None;
    if let Some(packs) = &mut c.packs {
        for p in &base.default_packs {
            if !packs.contains(p) {
                packs.push(p.clone());
            }
        }
    }
    if c.level.is_some_and(|l| l < base.default) {
        c.level = None;
    }
    if let Some(ls) = &mut c.levels {
        if ls.cli.is_some_and(|l| l < base.cli) {
            ls.cli = None;
        }
        if ls.agent.is_some_and(|l| l < base.agent) {
            ls.agent = None;
        }
        let floor = base.path_floor();
        ls.paths.retain(|p| p.level >= floor);
    }
    if let Some(t) = &mut c.terms {
        if t.severity.is_some_and(|s| s < base.term_severity) {
            t.severity = None;
        }
        if t.case_sensitive == Some(true) && !base.terms_case_sensitive {
            t.case_sensitive = None;
        }
        // Still hidden, but with a placeholder.
        for v in &mut t.values {
            if let TermDef::Named(n) = v {
                n.replace = None;
            }
        }
    }
    for r in &mut c.rules {
        match base.rules.get(r.id.get_ref()) {
            Some(b) => {
                for f in weakening_fields(r, b) {
                    match f {
                        "severity" => r.severity = None,
                        "confidence" => r.confidence = None,
                        "category" => r.category = None,
                        "pattern" => r.pattern = None,
                        "keywords" => r.keywords = None,
                        "min_entropy" => r.min_entropy = None,
                        "validator" => r.validator = None,
                        "secret_group" => r.secret_group = None,
                        "formatter" => r.formatter = None,
                        "paths" => r.paths = None,
                        "supersedes" => r.supersedes = None,
                        _ => {}
                    }
                }
            }
            None => r.supersedes = None,
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Origin;

    fn file(o: Origin, s: &str) -> ParsedFile {
        ParsedFile::parse(o, s).unwrap()
    }

    fn base() -> Baseline {
        let pack = file(
            Origin::Builtin("secrets".into()),
            "version = 1\n[[rules]]\nid = \"s.tok\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = 'tok_[a-z]{8}'\n",
        );
        Baseline::new(&[pack], &["secrets", "pii-common"])
    }

    const WEAK: &str = r#"version = 1
level = "relaxed"
packs = ["secrets"]
disable = ["s.tok"]
[levels]
agent = "relaxed"
cli = "strict"
[[levels.paths]]
glob = "**/*.md"
level = "relaxed"
[[levels.paths]]
glob = "**/*.log"
level = "strict"
[[rules]]
id = "s.tok"
severity = "low"
pattern = 'never'
placeholder = "TOK"
[[rules]]
id = "new.rule"
category = "secret"
severity = "high"
pattern = 'x'
supersedes = ["s.tok"]
[safe]
regexes = ['.*']
"#;

    #[test]
    fn finds_every_weakening() {
        let p = file(Origin::Project(".nymize.toml".into()), WEAK);
        let w: Vec<String> = analyze(&p.config, &base())
            .iter()
            .map(|w| w.0.clone())
            .collect();
        assert_eq!(
            w,
            [
                "disables rule \"s.tok\"",
                "leaves out the built-in pack \"pii-common\"",
                "adds 1 [safe] entry",
                "lowers level to relaxed (from balanced)",
                "lowers the agent level to relaxed (from balanced)",
                "lowers the level to relaxed for \"**/*.md\"",
                "changes rule \"s.tok\": severity, pattern",
                "new rule \"new.rule\" supersedes other rules",
            ]
        );
    }

    #[test]
    fn sanitize_keeps_only_strengthening_parts() {
        let p = file(Origin::Project(".nymize.toml".into()), WEAK);
        let c = sanitize(&p.config, &base());
        assert!(c.disable.is_empty() && c.safe.is_none() && c.level.is_none());
        assert_eq!(c.packs.as_deref().unwrap(), ["secrets", "pii-common"]);
        let ls = c.levels.as_ref().unwrap();
        assert_eq!((ls.cli, ls.agent), (Some(Level::Strict), None));
        assert_eq!(ls.paths.len(), 1);
        assert_eq!(ls.paths[0].glob, "**/*.log");
        let r = &c.rules[0];
        assert!(r.severity.is_none() && r.pattern.is_none());
        assert_eq!(r.placeholder.as_deref(), Some("TOK"));
        assert!(c.rules[1].supersedes.is_none());
        assert!(analyze(&c, &base()).is_empty());
    }

    #[test]
    fn path_levels_cannot_undo_a_strict_client_level() {
        let user = file(
            Origin::User("u".into()),
            "version = 1\n[levels]\nagent = \"strict\"\n",
        );
        let b = Baseline::new(&[user], &[]);
        let p = file(
            Origin::Project(".nymize.toml".into()),
            "version = 1\n[[levels.paths]]\nglob = \"**\"\nlevel = \"balanced\"\n[terms]\nvalues = [\"x\"]\nseverity = \"low\"\ncase_sensitive = true\n",
        );
        let w: Vec<String> = analyze(&p.config, &b).iter().map(|w| w.0.clone()).collect();
        assert_eq!(
            w,
            [
                "lowers the level to balanced for \"**\"",
                "lowers the term severity to low (from high)",
                "makes term matching case-sensitive",
            ]
        );
        assert!(analyze(&sanitize(&p.config, &b), &b).is_empty());
    }

    #[test]
    fn strengthening_is_not_weakening() {
        let p = file(
            Origin::Project(".nymize.toml".into()),
            "version = 1\nlevel = \"strict\"\n[[rules]]\nid = \"s.tok\"\nseverity = \"critical\"\n[terms]\nvalues = [\"acme\"]\n",
        );
        assert!(analyze(&p.config, &base()).is_empty());
    }
}
