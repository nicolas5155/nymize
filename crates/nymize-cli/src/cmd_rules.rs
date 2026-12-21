//! `nymize rules list|test|add`.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::process::ExitCode;

use nymize_core::{Origin, ParsedFile, Rule, RuleSource, Severity, check_rule_id, compile_rules};
use serde::Serialize;

use crate::args::{RulesAddArgs, RulesCommand, RulesListArgs, RulesTestArgs};
use crate::cfgfile::Target;
use crate::error::{CliError, Result, code};
use crate::io::{print, print_json};
use crate::prompt::Prompter;
use crate::session::{Base, note};
use crate::wizard::{
    Charset, Draft, parse_len, suggest_id, suggest_label, suggest_prefix, valid_prefix,
};

/// Seed for `{{gen:…}}` in rule tests, so failures are reproducible.
const TEST_SEED: u64 = 0;

pub fn run(base: &Base, cmd: &RulesCommand) -> Result<ExitCode> {
    match cmd {
        RulesCommand::List(a) => list(base, a),
        RulesCommand::Test(a) => test(base, a),
        RulesCommand::Add(a) => add(base, a),
        RulesCommand::Disable(a) => crate::cmd_lists::rules_toggle(base, a, false),
        RulesCommand::Enable(a) => crate::cmd_lists::rules_toggle(base, a, true),
    }
}

fn source_name(s: &RuleSource) -> &str {
    match s {
        RuleSource::Builtin { pack } => pack,
        RuleSource::User => "user",
        RuleSource::Project => "project",
    }
}

/// Rule ids that a user or project file overrides, with who overrides them.
fn overrides(base: &Base) -> BTreeMap<String, Vec<&'static str>> {
    let mut m: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    for f in &base.loaded.files {
        let who = match f.origin {
            Origin::Builtin(_) => continue,
            Origin::Project(_) => "project",
            Origin::User(_) | Origin::Cli => "user",
        };
        for r in &f.config.rules {
            let v = m.entry(r.id.get_ref().clone()).or_default();
            if !v.contains(&who) {
                v.push(who);
            }
        }
    }
    m
}

#[derive(Serialize)]
struct ListedRule<'a> {
    id: &'a str,
    description: &'a str,
    source: &'a RuleSource,
    category: nymize_core::Category,
    severity: Severity,
    confidence: nymize_core::Confidence,
    keywords: &'a [String],
    defined_at: &'a str,
    /// User/project files that change this rule.
    overridden_by: Vec<&'static str>,
    disabled: bool,
}

fn list(base: &Base, a: &RulesListArgs) -> Result<ExitCode> {
    if let Some(p) = &a.pack
        && nymize_rules::pack(p).is_none()
    {
        return Err(CliError::usage(format!(
            "unknown pack {p:?}; available: {}",
            nymize_rules::PACKS
                .iter()
                .map(|p| p.name)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let rules = compile_rules(&base.loaded.files)?;
    let disabled = base.loaded.engine_options()?.disabled;
    let over = overrides(base);
    let shown: Vec<ListedRule> = rules
        .iter()
        .filter(|r| match (&a.pack, &r.source) {
            (None, _) => true,
            (Some(p), RuleSource::Builtin { pack }) => p == pack,
            (Some(_), _) => false,
        })
        .map(|r| {
            let id = r.id.to_string();
            ListedRule {
                id: r.id.as_str(),
                description: &r.description,
                source: &r.source,
                category: r.category,
                severity: r.severity,
                confidence: r.confidence,
                keywords: &r.keywords,
                defined_at: &r.defined_at,
                overridden_by: over.get(&id).cloned().unwrap_or_default(),
                disabled: disabled.contains(&id),
            }
        })
        .collect();
    if base.global.json {
        print_json(&serde_json::json!({ "version": 1, "rules": shown }))?;
        return Ok(ExitCode::SUCCESS);
    }
    let w = shown.iter().map(|r| r.id.len()).max().unwrap_or(2).max(2);
    let mut o = format!("{:w$}  {:8}  {:11}  SOURCE\n", "ID", "SEVERITY", "CATEGORY");
    for r in &shown {
        let mut src = source_name(r.source).to_owned();
        for who in &r.overridden_by {
            if *who != src {
                let _ = write!(src, " (changed by {who})");
            }
        }
        if r.disabled {
            src.push_str(" [disabled]");
        }
        let _ = writeln!(
            o,
            "{:w$}  {:8}  {:11}  {src}",
            r.id,
            r.severity.to_string(),
            r.category.to_string()
        );
    }
    let n_disabled = shown.iter().filter(|r| r.disabled).count();
    let _ = write!(o, "{}", plural(shown.len(), "rule"));
    if n_disabled > 0 {
        let _ = write!(o, " ({n_disabled} disabled)");
    }
    o.push('\n');
    print(&o)?;
    Ok(ExitCode::SUCCESS)
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

fn case_count(r: &Rule) -> usize {
    r.tests.must_match.len() + r.tests.must_not_match.len()
}

#[derive(Serialize)]
struct TestFailure {
    rule: String,
    case: usize,
    message: String,
}

fn test(base: &Base, a: &RulesTestArgs) -> Result<ExitCode> {
    let mut files = base.loaded.files.clone();
    let mut only: Option<HashSet<String>> = None;
    if let Some(path) = &a.file {
        let src = std::fs::read_to_string(path).map_err(|e| CliError::io_on(path.display(), e))?;
        let f = ParsedFile::parse(Origin::User(base.display_path(path)), src)?;
        only = Some(
            f.config
                .rules
                .iter()
                .map(|r| r.id.get_ref().clone())
                .collect(),
        );
        files.push(f);
    }
    let rules = compile_rules(&files)?;
    let selected: Vec<&Rule> = rules
        .iter()
        .filter(|r| only.as_ref().is_none_or(|o| o.contains(r.id.as_str())))
        .filter(|r| a.rule.as_deref().is_none_or(|id| r.id.as_str() == id))
        .collect();
    if let Some(id) = &a.rule
        && selected.is_empty()
    {
        return Err(CliError::usage(format!("no rule {id:?} in effect")));
    }
    let mut failures = Vec::new();
    let mut cases = 0;
    let mut untested = Vec::new();
    for r in &selected {
        cases += case_count(r);
        // Built-in packs are checked in CI (imported gitleaks rules have
        // no inline tests); only your own rules are listed.
        if case_count(r) == 0 && !matches!(r.source, RuleSource::Builtin { .. }) {
            untested.push(r.id.to_string());
        }
        failures.extend(r.run_tests(TEST_SEED).into_iter().map(|f| TestFailure {
            rule: f.rule.to_string(),
            case: f.index,
            message: f.to_string(),
        }));
    }
    let code = if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(code::CONFIG)
    };
    if base.global.json {
        print_json(&serde_json::json!({
            "version": 1,
            "rules": selected.len(),
            "cases": cases,
            "untested": untested,
            "failures": failures,
        }))?;
        return Ok(code);
    }
    let mut o = String::new();
    for f in &failures {
        let _ = writeln!(o, "FAIL {}", f.message);
    }
    let _ = write!(
        o,
        "{}, {}: ",
        plural(selected.len(), "rule"),
        plural(cases, "test case")
    );
    if failures.is_empty() {
        o.push_str("all passed\n");
    } else {
        let _ = writeln!(o, "{} failed", failures.len());
    }
    if !untested.is_empty() && !base.global.quiet {
        let _ = writeln!(o, "rules without tests: {}", untested.join(", "));
    }
    print(&o)?;
    Ok(code)
}

/// Interactive: builds a rule from one sample value. The sample is read
/// without echo, kept in memory only, and never printed or written.
fn add(base: &Base, a: &RulesAddArgs) -> Result<ExitCode> {
    let target = Target::choose(base, &a.scope, true)?;
    let existing = compile_rules(&base.loaded.files)?;
    let mut p = Prompter::new();
    say!(
        "Create a rule from one sample value. The sample is not shown, saved or written\n\
         anywhere; the rule keeps its prefix, characters and length, and its tests use\n\
         generated values.\n"
    );
    let sample = p.secret("Paste a sample value (hidden)")?;
    let sample = sample.trim();
    if sample.is_empty() || sample.len() > 4096 || sample.contains(char::is_whitespace) {
        return Err(CliError::usage(
            "the sample must be a single token (no spaces), up to 4096 characters",
        ));
    }

    let suggested = suggest_prefix(sample);
    let prefix: String = p.ask_parsed(
        "Fixed prefix (text before the random part; \"none\" for no prefix)",
        Some(if suggested.is_empty() { "none" } else { suggested }),
        |s| {
            let s = if s == "none" { "" } else { s };
            if !valid_prefix(s) {
                return Err("the prefix may use printable characters except quotes, braces and backslash (max 24)".into());
            }
            if !sample.starts_with(s) {
                return Err("the sample does not start with that prefix".into());
            }
            if sample.len() == s.len() {
                return Err("the prefix cannot be the whole sample".into());
            }
            Ok(s.to_owned())
        },
    )?;
    let body = &sample[prefix.len()..];
    let charset = Charset::of(body).ok_or_else(|| {
        CliError::usage(
            "the part after the prefix must contain letters or digits and only A-Z a-z 0-9 - _ . + / =",
        )
    })?;
    say!(
        "  random part: {} characters from [{}]",
        body.len(),
        charset.describe()
    );
    if prefix.is_empty() {
        say!(
            "  without a fixed prefix the rule matches any token of this shape; expect false\n  \
             positives (consider [keys] names in the config for key=value secrets)"
        );
    }
    let len_default = body.len().to_string();
    let len = p.ask_parsed(
        "Length of the random part (N or MIN-MAX)",
        Some(&len_default),
        parse_len,
    )?;
    if !(len.0..=len.1).contains(&body.len()) {
        return Err(CliError::usage(format!(
            "the sample's random part has {} characters, outside {}-{}",
            body.len(),
            len.0,
            len.1
        )));
    }
    let ids: HashSet<&str> = existing.iter().map(|r| r.id.as_str()).collect();
    let id = p.ask_parsed("Rule id", Some(&suggest_id(&prefix)), |s| {
        check_rule_id(s)?;
        if ids.contains(s) {
            return Err(format!(
                "a rule {s:?} already exists; a new definition would change it (choose another id)"
            ));
        }
        Ok(s.to_owned())
    })?;
    let description_default = if prefix.is_empty() {
        "Custom token".to_owned()
    } else {
        format!("Token starting with {prefix}")
    };
    let description = p.ask("Description", Some(&description_default))?;
    let severity: Severity = p.ask_parsed(
        "Severity (critical, high, medium, low)",
        Some("high"),
        |s| s.parse::<Severity>().map_err(|e| e.to_string()),
    )?;
    let label = p.ask_parsed("Placeholder label", Some(&suggest_label(&id)), |s| {
        nymize_core::config::check_label(s).map(|()| s.to_owned())
    })?;
    let draft = Draft {
        id,
        description,
        severity,
        prefix,
        charset,
        len,
        label,
    };
    let rule_toml = draft.toml();

    // Check the rule before showing it: it compiles with the rest of the
    // config, its tests pass and it finds the sample.
    let snippet = target.validate(base, &format!("version = 1\n\n{rule_toml}"))?;
    let mut files = base.loaded.files.clone();
    files.push(snippet);
    let compiled = compile_rules(&files)?;
    let rule = compiled
        .iter()
        .find(|r| r.id.as_str() == draft.id)
        .expect("new rule compiled");
    if let Some(f) = rule.run_tests(TEST_SEED).first() {
        return Err(CliError::config(format!(
            "generated rule failed its test: {f}"
        )));
    }
    if !rule.fires_on(sample.as_bytes()) {
        return Err(CliError::config(
            "the generated rule does not match the sample; try a different prefix or length",
        ));
    }
    let already: Vec<&str> = existing
        .iter()
        .filter(|r| r.fires_on(sample.as_bytes()))
        .map(|r| r.id.as_str())
        .collect();

    say!("\n{rule_toml}");
    if !already.is_empty() {
        note(&format!(
            "the sample is already detected by: {} (the new rule gives it its own label and severity)",
            already.join(", ")
        ));
    }
    let shown = base.display_path(&target.path);
    if !p.confirm(&format!("Add this rule to {shown}?"), a.yes)? {
        say!("cancelled; nothing written");
        return Ok(ExitCode::SUCCESS);
    }
    let mut text = target.read()?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(&rule_toml);
    target.write(base, &text)?;
    say!("added rule {} to {shown}", draft.id);
    Ok(ExitCode::SUCCESS)
}
