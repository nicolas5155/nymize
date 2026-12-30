//! `nymize safe`, `nymize terms` and `nymize rules disable|enable`: edit
//! the lists in a config file without opening an editor.
//!
//! Values are read from stdin (or typed hidden on a terminal), never from
//! arguments, so they do not show up in process listings or shell history.
//! Nothing here prints a value. Safe values are stored only as hashes;
//! terms have to be stored as written, since they are matched literally.

use std::io::{IsTerminal as _, Read as _};
use std::process::ExitCode;

use nymize_core::detect::DETECTORS;
use nymize_core::{NamedTerm, TermDef, compile_rules, safe_hash};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::args::{ListCommand, ListValuesArgs, RulesToggleArgs, TermsCommand};
use crate::cfgfile::Target;
use crate::error::{CliError, Result};
use crate::io::print_json;
use crate::prompt::Prompter;
use crate::session::{Base, note};

/// Upper bounds for one call, so a wrong pipe cannot bloat the config.
const MAX_VALUES: usize = 1000;
const MAX_VALUE_LEN: usize = 4096;

#[derive(Serialize)]
struct Changed {
    version: u32,
    /// Config file that was changed (with `~`).
    file: String,
    /// Entries added or removed by this call.
    changed: usize,
    /// Entries in the list afterwards.
    total: usize,
}

pub fn safe(base: &Base, cmd: &ListCommand) -> Result<ExitCode> {
    let (a, add) = match cmd {
        ListCommand::Add(a) => (a, true),
        ListCommand::Remove(a) => (a, false),
    };
    let target = Target::choose(base, &a.scope, false)?;
    let hashes: Vec<String> = read_values(a.null)?
        .iter()
        .map(|v| safe_hash(v.as_bytes()))
        .collect();
    let (changed, total) = edit_list(base, &target, Some("safe"), "hashes", |list| {
        if add {
            add_all(list, &hashes)
        } else {
            remove_where(list, |s| hashes.iter().any(|h| h == s))
        }
    })?;
    report(
        base,
        &target,
        changed,
        total,
        if add { "added to" } else { "removed from" },
        "safe value",
    )?;
    if add && target.project {
        weakening_note();
    }
    Ok(ExitCode::SUCCESS)
}

pub fn terms(base: &Base, cmd: &TermsCommand) -> Result<ExitCode> {
    let (a, add, own): (&ListValuesArgs, _, _) = match cmd {
        TermsCommand::Add(a) => {
            let own = (a.label.as_deref().map(|l| ("label", l)))
                .or(a.replace.as_deref().map(|r| ("replace", r)));
            (&a.values, true, own)
        }
        TermsCommand::Remove(a) => (a, false, None),
    };
    let target = Target::choose(base, &a.scope, false)?;
    let values = read_values(a.null)?;
    if let Some(("replace", r)) = own {
        for v in &values {
            let t = TermDef::Named(NamedTerm {
                value: v.to_string(),
                label: None,
                replace: Some(r.to_owned()),
            });
            t.check().map_err(CliError::usage)?;
        }
    }
    let case_sensitive = base
        .loaded
        .files
        .iter()
        .filter_map(|f| f.config.terms.as_ref())
        .filter_map(|t| t.case_sensitive)
        .next_back()
        .unwrap_or(false);
    let same = |a: &str, b: &str| {
        if case_sensitive {
            a == b
        } else {
            a.to_lowercase() == b.to_lowercase()
        }
    };
    let (changed, total) = edit_list(base, &target, Some("terms"), "values", |list| {
        if add {
            let mut n = 0;
            for v in &values {
                if list.iter().any(|e| entry(e).is_some_and(|e| same(e, v))) {
                    continue;
                }
                match own {
                    None => list.push(v.as_str()),
                    Some((key, text)) => {
                        let mut t = toml_edit::InlineTable::new();
                        t.insert("value", v.as_str().into());
                        t.insert(key, text.into());
                        list.push(t);
                    }
                }
                n += 1;
            }
            n
        } else {
            remove_where(list, |s| values.iter().any(|v| same(s, v)))
        }
    })?;
    report(
        base,
        &target,
        changed,
        total,
        if add { "added to" } else { "removed from" },
        "term",
    )?;
    if own.is_some() && changed < values.len() && !base.global.json {
        note(
            "terms already in the list keep their name or text; to change it, remove and add them again",
        );
    }
    if matches!(own, Some(("replace", _))) && target.project {
        note(
            "in a project file, replace texts apply only after `nymize trust`; until then the terms get placeholders",
        );
    }
    if add && target.project {
        note(
            "terms in .nymize.toml are stored as written; if the file is committed, \
             everyone with the repository can read them",
        );
    }
    Ok(ExitCode::SUCCESS)
}

pub fn rules_toggle(base: &Base, a: &RulesToggleArgs, enable: bool) -> Result<ExitCode> {
    let rules = compile_rules(&base.loaded.files)?;
    for id in &a.ids {
        // Detectors (key=value, private keys, …) are not regex rules.
        let known =
            rules.iter().any(|r| r.id.as_str() == id) || DETECTORS.iter().any(|d| d.id == id);
        if !known {
            return Err(CliError::usage(format!(
                "no rule {id:?} (`nymize rules list` shows the ids)"
            )));
        }
    }
    let target = Target::choose(base, &a.scope, false)?;
    let (changed, total) = edit_list(base, &target, None, "disable", |list| {
        if enable {
            remove_where(list, |s| a.ids.iter().any(|id| id == s))
        } else {
            add_all(list, &a.ids)
        }
    })?;
    let verb = if enable { "removed from" } else { "added to" };
    report(base, &target, changed, total, verb, "disabled rule")?;
    if !enable && target.project {
        weakening_note();
    }
    if enable && changed < a.ids.len() && !base.global.json {
        note(&format!(
            "rules not disabled in {} may be disabled in another config file (`nymize config show`)",
            base.display_path(&target.path)
        ));
    }
    Ok(ExitCode::SUCCESS)
}

fn weakening_note() {
    note("a project file's [safe] and disable entries apply only after `nymize trust`");
}

/// Values from stdin: one per line (or NUL-separated with `null`); on a
/// terminal, one value typed without echo.
fn read_values(null: bool) -> Result<Vec<Zeroizing<String>>> {
    let values: Vec<Zeroizing<String>> = if std::io::stdin().is_terminal() {
        let v = Prompter::new().secret("Value (hidden)")?;
        vec![Zeroizing::new(v.trim().to_owned())]
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .lock()
            .take((MAX_VALUES * (MAX_VALUE_LEN + 1)) as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::io_on("stdin", e))?;
        let text =
            std::str::from_utf8(&buf).map_err(|_| CliError::usage("values must be UTF-8 text"))?;
        let sep = if null { '\0' } else { '\n' };
        text.split(sep)
            .map(|v| {
                if null {
                    v
                } else {
                    v.strip_suffix('\r').unwrap_or(v)
                }
            })
            .filter(|v| !v.is_empty())
            .map(|v| Zeroizing::new(v.to_owned()))
            .collect()
    };
    let values: Vec<_> = values.into_iter().filter(|v| !v.is_empty()).collect();
    if values.is_empty() {
        return Err(CliError::usage("no values given (one per line on stdin)"));
    }
    if values.len() > MAX_VALUES {
        return Err(CliError::usage(format!(
            "at most {MAX_VALUES} values at a time"
        )));
    }
    if values.iter().any(|v| v.len() > MAX_VALUE_LEN) {
        return Err(CliError::usage(format!(
            "values can be at most {MAX_VALUE_LEN} bytes"
        )));
    }
    Ok(values)
}

/// Changes the string array `key` (in `table`, or at the top level) of
/// `target` with `f`, which returns how many entries it changed. Writes the
/// file only if something changed. Returns (changed, entries afterwards).
fn edit_list(
    base: &Base,
    target: &Target,
    table: Option<&str>,
    key: &str,
    f: impl FnOnce(&mut toml_edit::Array) -> usize,
) -> Result<(usize, usize)> {
    let shown = base.display_path(&target.path);
    let text = target.read()?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| CliError::config(format!("{shown}: {e}")))?;
    let name = table.map_or_else(|| key.to_owned(), |t| format!("{t}.{key}"));
    let parent = match table {
        Some(t) => doc
            .entry(t)
            .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()))
            .as_table_like_mut()
            .ok_or_else(|| CliError::config(format!("{shown}: `{t}` is not a table")))?,
        None => doc.as_table_mut() as &mut dyn toml_edit::TableLike,
    };
    let list = parent
        .entry(key)
        .or_insert(toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or_else(|| CliError::config(format!("{shown}: `{name}` is not a list")))?;
    let changed = f(list);
    let total = list.len();
    if changed > 0 {
        target.write(base, &doc.to_string())?;
    }
    Ok((changed, total))
}

fn add_all(list: &mut toml_edit::Array, new: &[String]) -> usize {
    let mut n = 0;
    for v in new {
        if !list.iter().any(|e| e.as_str() == Some(v)) {
            list.push(v.as_str());
            n += 1;
        }
    }
    n
}

/// The value of a list entry: a string, or a term with its own label.
fn entry(e: &toml_edit::Value) -> Option<&str> {
    e.as_str()
        .or_else(|| e.as_inline_table()?.get("value")?.as_str())
}

fn remove_where(list: &mut toml_edit::Array, hit: impl Fn(&str) -> bool) -> usize {
    let before = list.len();
    list.retain(|e| !entry(e).is_some_and(&hit));
    before - list.len()
}

fn report(
    base: &Base,
    target: &Target,
    changed: usize,
    total: usize,
    verb: &str,
    what: &str,
) -> Result<()> {
    let file = base.display_path(&target.path);
    if base.global.json {
        return print_json(&Changed {
            version: 1,
            file,
            changed,
            total,
        });
    }
    if !base.global.quiet {
        let s = if changed == 1 { "" } else { "s" };
        say!("{changed} {what}{s} {verb} {file} ({total} in total)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_helpers() {
        let mut a = toml_edit::Array::new();
        assert_eq!(add_all(&mut a, &["x".into(), "y".into(), "x".into()]), 2);
        assert_eq!(add_all(&mut a, &["y".into()]), 0);
        assert_eq!(remove_where(&mut a, |s| s == "x"), 1);
        assert_eq!(a.len(), 1);
    }
}
