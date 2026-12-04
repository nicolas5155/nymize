//! `cargo xtask import-gitleaks [--check]`: converts the pinned gitleaks
//! config (`third_party/gitleaks/gitleaks.toml`, MIT) into our rule format
//! (`crates/nymize-rules/packs/gitleaks.toml`) and writes an import report.
//!
//! Mapping:
//! - `id` → `gitleaks.<id>`, `regex` → `pattern`, `entropy` → `min_entropy`
//! - secret group: `secretGroup`, else 1 if the regex has capture groups
//!   (the engine falls back to the first non-empty group, like gitleaks)
//! - patterns get a `(?-u)` prefix: Go's `\w`/`\d`/`\s`/`\b` are ASCII-only
//! - allowlists that target the secret (`regexes`, `stopwords`) → per-rule
//!   `[[safe.rules]]`; the global allowlist → `rule = "gitleaks.*"`
//! - skipped (reported): path-only rules, `path` restrictions (regexes, not
//!   globs; dropped so the rule applies everywhere), allowlists with
//!   `regexTarget = "match" | "line"` or `paths`, patterns Rust rejects
//! - the leading `[\w.-]{0,50}?` of gitleaks' semi-generic rules is
//!   dropped (see [`LAZY_PREFIX`]); one note in the report
//! - [`KEYWORDS`]: stricter keywords for a few rules whose gitleaks keyword
//!   occurs in ordinary words (reported as notes)

use std::fmt::Write as _;
use std::process::ExitCode;

use nymize_core::{Origin, ParsedFile, compile_rules};
use serde::Deserialize;

const SRC: &str = "third_party/gitleaks/gitleaks.toml";
const VERSION: &str = "third_party/gitleaks/VERSION";
const OUT: &str = "crates/nymize-rules/packs/gitleaks.toml";
const REPORT: &str = "third_party/gitleaks/IMPORT_REPORT.md";

#[derive(Debug, Deserialize)]
struct GlConfig {
    #[serde(default)]
    allowlist: Option<GlAllowlist>,
    rules: Vec<GlRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlAllowlist {
    #[serde(default)]
    regexes: Vec<String>,
    #[serde(default)]
    stopwords: Vec<String>,
    #[serde(default)]
    paths: Vec<String>,
    regex_target: Option<String>,
    condition: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GlRule {
    id: String,
    description: Option<String>,
    regex: Option<String>,
    secret_group: Option<usize>,
    entropy: Option<f64>,
    #[serde(default)]
    keywords: Vec<String>,
    path: Option<String>,
    #[serde(default)]
    allowlists: Vec<GlAllowlist>,
}

/// TOML string literal: `'''…'''` when possible, else a basic string.
fn tstr(s: &str) -> String {
    if !s.contains("'''") && !s.ends_with('\'') && !s.contains('\n') && !s.contains('\r') {
        format!("'''{s}'''")
    } else {
        toml::Value::String(s.to_owned()).to_string()
    }
}

fn tlist(items: &[String]) -> String {
    if items.len() <= 3 && items.iter().map(String::len).sum::<usize>() < 80 {
        let inner: Vec<String> = items.iter().map(|s| tstr(s)).collect();
        return format!("[{}]", inner.join(", "));
    }
    let mut s = String::from("[\n");
    for i in items {
        let _ = writeln!(s, "  {},", tstr(i));
    }
    s.push(']');
    s
}

/// Go's regexp treats `{`/`}` literally when they do not form a repetition
/// (`{2}`, `{2,}`, `{2,5}`); Rust rejects them. Escape those braces.
fn go_braces(re: &str) -> String {
    let b = re.as_bytes();
    let mut out = String::with_capacity(re.len() + 8);
    let mut i = 0;
    let mut open_rep = false;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && i + 1 < b.len() {
            out.push_str(&re[i..i + 2]);
            i += 2;
            continue;
        }
        if c == b'{' {
            let rest = &re[i + 1..];
            let close = rest.find('}');
            let is_rep = close.is_some_and(|e| {
                let inner = &rest[..e];
                let mut parts = inner.splitn(2, ',');
                let a = parts.next().unwrap_or("");
                let bpart = parts.next();
                !a.is_empty()
                    && a.bytes().all(|x| x.is_ascii_digit())
                    && bpart.is_none_or(|x| x.bytes().all(|y| y.is_ascii_digit()))
            });
            if is_rep {
                open_rep = true;
                out.push('{');
            } else {
                out.push_str("\\{");
            }
            i += 1;
            continue;
        }
        if c == b'}' {
            if open_rep {
                open_rep = false;
                out.push('}');
            } else {
                out.push_str("\\}");
            }
            i += 1;
            continue;
        }
        let ch = re[i..].chars().next().expect("in bounds");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Keeps regexes Rust accepts (after brace fixing); reports the rest.
fn usable_regexes(list: &[String], what: &str, notes: &mut Vec<String>) -> Vec<String> {
    list.iter()
        .map(|r| go_braces(r))
        .filter(|r| {
            match regex::bytes::RegexBuilder::new(r)
                .size_limit(4 << 20)
                .build()
            {
                Ok(_) => true,
                Err(e) => {
                    notes.push(format!(
                        "{what}: allowlist regex dropped, not supported by Rust regex ({})",
                        e.to_string().lines().last().unwrap_or("").trim()
                    ));
                    false
                }
            }
        })
        .collect()
}

/// A `[[safe.rules]]` block (empty string when there is nothing to allow).
/// Stopwords stay a word list (matched with Aho-Corasick, case-insensitive):
/// as one big case-insensitive regex they cost ~100 µs per check.
fn safe_block(rule: &str, regexes: &[String], stopwords: &[String]) -> String {
    if regexes.is_empty() && stopwords.is_empty() {
        return String::new();
    }
    let mut b = format!("\n[[safe.rules]]\nrule = \"{rule}\"\n");
    if !regexes.is_empty() {
        let _ = writeln!(b, "regexes = {}", tlist(regexes));
    }
    if !stopwords.is_empty() {
        let _ = writeln!(b, "stopwords = {}", tlist(stopwords));
    }
    b
}

/// Start of gitleaks' semi-generic rules (`(?i)[\w.-]{0,50}?(?:ids)…(secret)`).
/// It only moves where the whole match starts, never which secret is found:
/// with leftmost-first matching, the lazy prefix always reaches the first
/// keyword position from which the rest matches, so the rest of the match
/// (and the secret group) is the same with or without it. Without it the
/// regex is several times faster. Checked once on the corpus and generated
/// lines: 41,553 secret spans, all equal.
const LAZY_PREFIX: &str = r"[\w.-]{0,50}?";

/// Keyword replacements: (gitleaks id, keywords, why no match is lost).
/// A keyword this short hits most lines ("ey": key, they, money), so the
/// rule runs nearly everywhere; the replacement is a literal that every
/// match of the pattern contains.
const KEYWORDS: &[(&str, &[&str], &str)] = &[(
    "jwt",
    &[".ey"],
    "every match has `.ey` before its second part",
)];

fn category_and_severity(id: &str) -> (&'static str, &'static str) {
    if id.contains("private-key") {
        return ("private_key", "critical");
    }
    let cloud = ["aws-", "gcp-", "azure-", "alibaba-", "digitalocean-"];
    if cloud.iter().any(|p| id.starts_with(p)) {
        let critical = ["aws-", "gcp-", "azure-"].iter().any(|p| id.starts_with(p));
        return ("cloud", if critical { "critical" } else { "high" });
    }
    if id.starts_with("github-app") {
        return ("secret", "critical");
    }
    if id == "generic-api-key" {
        return ("secret", "medium");
    }
    ("secret", "high")
}

struct Import {
    toml: String,
    imported: usize,
    notes: Vec<String>,
    skipped: Vec<String>,
}

fn convert(src: &str, version_info: &str) -> Result<Import, String> {
    let cfg: GlConfig = toml::from_str(src).map_err(|e| format!("{SRC}: {e}"))?;
    let mut out = String::new();
    let mut notes = Vec::new();
    let mut skipped = Vec::new();
    let mut imported = 0;
    let mut stripped = 0;
    out.push_str(
        "# GENERATED by `cargo xtask import-gitleaks` — do not edit.\n\
         # Source: gitleaks default config (MIT License, Copyright (c) 2019 Zachary Rice).\n\
         # See THIRD_PARTY.md and third_party/gitleaks/.\n",
    );
    for line in version_info.lines() {
        let _ = writeln!(out, "# {line}");
    }
    out.push_str("version = 1\n");

    let mut safe_blocks = String::new();
    // Global allowlist → applies to every gitleaks rule.
    if let Some(a) = &cfg.allowlist {
        let regexes = usable_regexes(&a.regexes, "global allowlist", &mut notes);
        if !a.paths.is_empty() {
            notes.push(format!(
                "global allowlist: {} path regexes not imported (path-based safe lists use globs)",
                a.paths.len()
            ));
        }
        safe_blocks.push_str(&safe_block("gitleaks.*", &regexes, &a.stopwords));
    }

    for r in &cfg.rules {
        let id = format!("gitleaks.{}", r.id);
        let Some(pattern) = &r.regex else {
            skipped.push(format!(
                "`{id}`: path-only rule (detects files by name, not content)"
            ));
            continue;
        };
        // Go RE2 classes (\w, \d, \s, \b) are ASCII-only; Rust's are Unicode.
        // `(?-u)` keeps gitleaks' meaning and keeps compiled regexes small.
        let pattern = &match pattern
            .strip_prefix("(?i)")
            .and_then(|p| p.strip_prefix(LAZY_PREFIX))
        {
            Some(rest) => {
                stripped += 1;
                format!("(?-u)(?i){}", go_braces(rest))
            }
            None => match pattern.strip_prefix(LAZY_PREFIX) {
                Some(rest) => {
                    stripped += 1;
                    format!("(?-u){}", go_braces(rest))
                }
                None => format!("(?-u){}", go_braces(pattern)),
            },
        };
        let groups = match regex::bytes::RegexBuilder::new(pattern)
            .size_limit(16 << 20)
            .build()
        {
            Ok(re) => re.captures_len() - 1,
            Err(e) => {
                let first = e
                    .to_string()
                    .lines()
                    .last()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                skipped.push(format!(
                    "`{id}`: pattern not supported by Rust regex ({first})"
                ));
                continue;
            }
        };
        let secret_group = match (r.secret_group, groups) {
            (Some(g), _) => g,
            (None, 0) => 0,
            (None, 1) => 1,
            (None, n) => {
                notes.push(format!(
                    "`{id}`: {n} capture groups and no secretGroup; using group 1, \
                     falling back to the first non-empty group like gitleaks"
                ));
                1
            }
        };
        if r.path.is_some() {
            notes.push(format!(
                "`{id}`: path restriction dropped (regex, not a glob); rule applies to all inputs"
            ));
        }
        let (category, severity) = category_and_severity(&r.id);
        let mut block = String::new();
        let _ = writeln!(block, "\n[[rules]]\nid = \"{id}\"");
        if let Some(d) = &r.description {
            let _ = writeln!(block, "description = {}", tstr(d));
        }
        let _ = writeln!(
            block,
            "category = \"{category}\"\nseverity = \"{severity}\""
        );
        if r.id == "generic-api-key" {
            block.push_str("confidence = \"medium\"\n");
        }
        let _ = writeln!(block, "pattern = {}", tstr(pattern));
        if secret_group != 0 {
            let _ = writeln!(block, "secret_group = {secret_group}");
        }
        let keywords = match KEYWORDS.iter().find(|(k, _, _)| *k == r.id) {
            Some((_, kw, why)) => {
                notes.push(format!(
                    "`{id}`: keywords {} replaced by {} ({why})",
                    tlist(&r.keywords),
                    tlist(&kw.iter().map(|k| k.to_string()).collect::<Vec<_>>())
                ));
                kw.iter().map(|k| k.to_string()).collect()
            }
            None => r.keywords.clone(),
        };
        if !keywords.is_empty() {
            let _ = writeln!(block, "keywords = {}", tlist(&keywords));
        }
        if let Some(e) = r.entropy {
            let _ = writeln!(block, "min_entropy = {e:?}");
        }

        // Per-rule allowlists that target the secret.
        let mut regexes = Vec::new();
        let mut stopwords: Vec<String> = Vec::new();
        for a in &r.allowlists {
            let target = a.regex_target.as_deref().unwrap_or("secret");
            if a.condition.is_some() || !a.paths.is_empty() {
                notes.push(format!(
                    "`{id}`: allowlist with paths/condition not imported"
                ));
                continue;
            }
            if target == "secret" {
                regexes.extend(a.regexes.iter().cloned());
            } else if !a.regexes.is_empty() {
                notes.push(format!(
                    "`{id}`: {} allowlist regexes with regexTarget = \"{target}\" not imported",
                    a.regexes.len()
                ));
            }
            // Stopwords are always matched against the secret in gitleaks.
            stopwords.extend(a.stopwords.iter().cloned());
        }

        // Allowlist regexes Rust rejects are dropped (stricter, never weaker).
        let regexes = usable_regexes(&regexes, &format!("`{id}`"), &mut notes);

        // Validate by compiling this rule on its own.
        let mut candidate = format!("version = 1\n{block}");
        let safe = safe_block(&id, &regexes, &stopwords);
        candidate.push_str(&safe);
        let check = ParsedFile::parse(Origin::Builtin("gitleaks".into()), candidate.clone())
            .and_then(|f| compile_rules(&[f]).map(|_| ()));
        if let Err(e) = check {
            let msg = e.message.lines().last().unwrap_or("").trim().to_string();
            skipped.push(format!("`{id}`: {msg}"));
            continue;
        }
        out.push_str(&block);
        safe_blocks.push_str(&safe);
        imported += 1;
    }
    out.push_str(&safe_blocks);
    if stripped > 0 {
        notes.insert(
            0,
            format!(
                "{stripped} rules: leading `{LAZY_PREFIX}` dropped (same secrets, faster; see `xtask/src/gitleaks.rs`)"
            ),
        );
    }
    Ok(Import {
        toml: out,
        imported,
        notes,
        skipped,
    })
}

fn report(imp: &Import, total: usize, version_info: &str) -> String {
    let mut s = String::from(
        "# gitleaks import report\n\nGenerated by `cargo xtask import-gitleaks`.\n\n```\n",
    );
    s.push_str(version_info);
    let _ = write!(
        s,
        "```\n\nImported **{}** of {total} rules.\n",
        imp.imported
    );
    for (title, list) in [("Skipped rules", &imp.skipped), ("Notes", &imp.notes)] {
        let _ = write!(s, "\n## {title} ({})\n\n", list.len());
        for item in list {
            let _ = writeln!(s, "- {item}");
        }
    }
    s
}

pub fn run(check: bool) -> ExitCode {
    let root = crate::root();
    let src = match std::fs::read_to_string(root.join(SRC)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{SRC}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let version_info = std::fs::read_to_string(root.join(VERSION)).unwrap_or_default();
    let total = src.matches("\n[[rules]]").count();
    let imp = match convert(&src, &version_info) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let rep = report(&imp, total, &version_info);
    let mut stale = false;
    for (path, content) in [(OUT, &imp.toml), (REPORT, &rep)] {
        let full = root.join(path);
        if std::fs::read_to_string(&full).ok().as_deref() == Some(content.as_str()) {
            continue;
        }
        if check {
            eprintln!("{path} is out of date; run `cargo xtask import-gitleaks`");
            stale = true;
        } else {
            std::fs::write(&full, content).expect("write output");
            println!("wrote {path}");
        }
    }
    println!(
        "gitleaks: imported {} of {total} rules ({} skipped, {} notes)",
        imp.imported,
        imp.skipped.len(),
        imp.notes.len()
    );
    if stale {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_pack_is_up_to_date() {
        let root = crate::root();
        let src = std::fs::read_to_string(root.join(SRC)).unwrap();
        let version_info = std::fs::read_to_string(root.join(VERSION)).unwrap_or_default();
        let imp = convert(&src, &version_info).unwrap();
        let on_disk = std::fs::read_to_string(root.join(OUT)).unwrap_or_default();
        assert!(
            on_disk == imp.toml,
            "{OUT} is out of date; run `cargo xtask import-gitleaks`"
        );
    }

    #[test]
    fn literal_strings() {
        assert_eq!(tstr(r"\bab"), r"'''\bab'''");
        assert_eq!(tstr("a'''b"), r#""a'''b""#);
        assert_eq!(safe_block("r", &[], &[]), "");
        assert_eq!(
            safe_block("r", &[], &["a.b".into(), "c".into()]),
            "\n[[safe.rules]]\nrule = \"r\"\nstopwords = ['''a.b''', '''c''']\n"
        );
    }

    #[test]
    fn go_style_literal_braces() {
        assert_eq!(go_braces(r"^\$(?:\d+|{\d+})$"), r"^\$(?:\d+|\{\d+\})$");
        assert_eq!(go_braces(r"a{2,5}b{3}"), r"a{2,5}b{3}");
        assert_eq!(go_braces(r"\{x}"), r"\{x\}");
        assert_eq!(go_braces(r"{{[^}]+}}"), r"\{\{[^\}]+\}\}");
    }
}
