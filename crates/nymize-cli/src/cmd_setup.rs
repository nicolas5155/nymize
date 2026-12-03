//! `nymize setup claude-code`: add deny rules for secret files to Claude
//! Code settings (plugins cannot ship permission rules).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nymize_platform::fsutil::write_atomic;
use serde_json::{Map, Value};

use crate::args::{SetupClaudeArgs, SetupCommand};
use crate::error::{CliError, Result};
use crate::io::print;
use crate::prompt::Prompter;
use crate::session::Base;

pub fn run(base: &Base, cmd: &SetupCommand) -> Result<ExitCode> {
    match cmd {
        SetupCommand::ClaudeCode(a) => claude_code(base, a),
    }
}

/// Files Claude should not read directly. Deny rules also cover `@file`
/// mentions, Grep and Glob. Permission rules have no negation and deny
/// always wins, so `.env.*` is spelled out to keep `.env.example` readable.
const DENY: &[&str] = &[
    "Read(**/.env)",
    "Read(**/.env.local)",
    "Read(**/.env.*.local)",
    "Read(**/.env.production)",
    "Read(**/.env.prod)",
    "Read(**/*.pem)",
    "Read(**/*.key)",
    "Read(**/*.p12)",
    "Read(**/*.pfx)",
    "Read(**/id_rsa*)",
    "Read(**/id_ecdsa*)",
    "Read(**/id_ed25519*)",
    "Read(**/*.kdbx)",
    "Read(**/.npmrc)",
    "Read(**/.pypirc)",
    "Read(**/.netrc)",
    "Read(~/.aws/credentials)",
    "Read(~/.ssh/**)",
    "Read(~/.docker/config.json)",
    "Read(~/.kube/config)",
];

/// Permission path for a directory: `~/…` under home, `//abs/…` otherwise.
fn rule_dir(dir: &Path) -> String {
    let home = nymize_platform::dirs::home();
    match home.as_deref().and_then(|h| dir.strip_prefix(h).ok()) {
        Some(rel) => format!("Read(~/{}/**)", rel.display()),
        None => format!("Read(/{}/**)", dir.display()),
    }
}

/// The rules to add: the fixed list plus nymize's own data directory
/// (vault key file and vaults).
pub fn deny_rules(base: &Base) -> Vec<String> {
    let mut v: Vec<String> = DENY.iter().map(|s| (*s).to_owned()).collect();
    v.push(rule_dir(&base.dirs.data));
    v
}

fn settings_path(base: &Base, a: &SetupClaudeArgs) -> Result<PathBuf> {
    if a.scope.project {
        let Some(p) = &base.loaded.project else {
            return Err(CliError::usage(
                "not inside a project (no .git or .nymize.toml above this directory); use --user",
            ));
        };
        return Ok(p.root.join(".claude").join("settings.json"));
    }
    // Default: user settings, so every project is covered.
    let dir = match std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => nymize_platform::dirs::home()
            .ok_or_else(|| CliError::io("cannot find the home directory"))?
            .join(".claude"),
    };
    Ok(dir.join("settings.json"))
}

/// Adds the missing rules to `permissions.deny`; returns the new document
/// and the rules that were added.
fn merge(doc: &mut Value, rules: &[String]) -> std::result::Result<Vec<String>, String> {
    let root = doc
        .as_object_mut()
        .ok_or("the settings file is not a JSON object")?;
    let perms = root
        .entry("permissions")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or("`permissions` is not an object")?;
    let deny = perms
        .entry("deny")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or("`permissions.deny` is not an array")?;
    let mut added = Vec::new();
    for r in rules {
        if !deny.iter().any(|v| v.as_str() == Some(r)) {
            deny.push(Value::String(r.clone()));
            added.push(r.clone());
        }
    }
    Ok(added)
}

fn claude_code(base: &Base, a: &SetupClaudeArgs) -> Result<ExitCode> {
    let path = settings_path(base, a)?;
    let shown = base.display_path(&path);
    let mut doc = match std::fs::read_to_string(&path) {
        Ok(s) => serde_json::from_str::<Value>(&s)
            .map_err(|e| CliError::config(format!("{shown}: not valid JSON ({e}); not changed")))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Object(Map::new()),
        Err(e) => return Err(CliError::io_on(&shown, e)),
    };
    let rules = deny_rules(base);
    let added = merge(&mut doc, &rules).map_err(|m| CliError::config(format!("{shown}: {m}")))?;
    let mut text =
        serde_json::to_string_pretty(&doc).map_err(|e| CliError::io(format!("json: {e}")))?;
    text.push('\n');

    if a.dry_run {
        print(&text)?;
        return Ok(ExitCode::SUCCESS);
    }
    if added.is_empty() {
        say!("{shown} already has all {} deny rules", rules.len());
    } else {
        say!(
            "Claude Code will be denied direct reads of these files ({} new rule(s) for\n\
             permissions.deny in {shown}):",
            added.len()
        );
        for r in &added {
            say!("  {r}");
        }
        if !Prompter::new().confirm("Write them?", a.yes)? {
            say!("cancelled; nothing written");
            return Ok(ExitCode::SUCCESS);
        }
        write_atomic(&path, text.as_bytes()).map_err(|e| CliError::io_on(&shown, e))?;
        say!("updated {shown}");
    }
    say!(
        "\nDeny rules do not stop shell commands (for example `cat .env`). The nymize plugin\n\
         redacts their output; for a real boundary, also turn on the Claude Code sandbox\n\
         (/sandbox)."
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_existing_settings_and_is_idempotent() {
        let mut doc: Value = serde_json::from_str(
            r#"{"model":"x","permissions":{"allow":["Bash(ls)"],"deny":["Read(**/.env)"]}}"#,
        )
        .unwrap();
        let rules = vec!["Read(**/.env)".to_owned(), "Read(**/*.pem)".to_owned()];
        assert_eq!(merge(&mut doc, &rules).unwrap(), ["Read(**/*.pem)"]);
        assert!(merge(&mut doc, &rules).unwrap().is_empty());
        assert_eq!(
            doc.to_string(),
            r#"{"model":"x","permissions":{"allow":["Bash(ls)"],"deny":["Read(**/.env)","Read(**/*.pem)"]}}"#
        );
        let mut bad: Value = serde_json::from_str(r#"{"permissions":{"deny":"x"}}"#).unwrap();
        assert!(merge(&mut bad, &rules).is_err());
        assert!(merge(&mut Value::Array(vec![]), &rules).is_err());
    }
}
