//! Safe lists: values that are never reported, plus built-in handling of
//! documented example values.
//!
//! Safe-list hashes are plain SHA-256 of the value (`sha256:<hex>`), so a
//! "remember my choice" entry works on every machine. Only values the user
//! chose to send anyway are ever hashed into a config file.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use aho_corasick::AhoCorasick;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::bytes::{Regex, RegexBuilder};
use sha2::{Digest, Sha256};

use crate::config::{RuleSafe, SafeConfig};
use crate::error::{ConfigError, Origin};

/// Plain SHA-256 of a value, as `sha256:<hex>`.
pub fn safe_hash(value: &[u8]) -> String {
    let d = Sha256::digest(value);
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// A safe-list regex. Built-in ones (gitleaks allowlists, a few hundred)
/// compile on first use to keep start-up fast; the test suite compiles them
/// all. Others are compiled when the config loads, so errors show there.
#[derive(Debug, Clone)]
struct SafeRegex {
    pattern: String,
    cell: OnceLock<Regex>,
}

impl SafeRegex {
    fn build(pattern: &str) -> Result<Regex, regex::Error> {
        RegexBuilder::new(pattern).size_limit(4 << 20).build()
    }

    fn get(&self) -> &Regex {
        self.cell.get_or_init(|| {
            Self::build(&self.pattern)
                .unwrap_or_else(|e| panic!("built-in safe-list regex failed to compile: {e}"))
        })
    }
}

#[derive(Debug, Clone, Default)]
struct Entry {
    hashes: HashSet<String>,
    regexes: Vec<SafeRegex>,
    stopwords: Option<AhoCorasick>,
    paths: Option<GlobSet>,
}

impl Entry {
    fn matches(&self, value: &[u8], hash: &mut Option<String>, path: Option<&str>) -> bool {
        (!self.hashes.is_empty()
            && self
                .hashes
                .contains(hash.get_or_insert_with(|| safe_hash(value)).as_str()))
            || self.stopwords.as_ref().is_some_and(|s| s.is_match(value))
            || self.regexes.iter().any(|r| r.get().is_match(value))
            || matches!((&self.paths, path), (Some(g), Some(p)) if g.is_match(p))
    }

    fn is_empty(&self) -> bool {
        self.hashes.is_empty()
            && self.regexes.is_empty()
            && self.stopwords.is_none()
            && self.paths.is_none()
    }
}

/// Compiled safe list from all config layers.
#[derive(Debug, Clone, Default)]
pub struct SafeList {
    global: Entry,
    /// Entries for one rule id (most of them: per-rule allowlists).
    exact: HashMap<String, Vec<Entry>>,
    /// Entries for a prefix (`gitleaks.*`; the empty prefix is every rule).
    prefix: Vec<(String, Entry)>,
}

/// Why a candidate was suppressed (for `nymize explain`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeReason {
    Global,
    Rule,
}

fn compile_entry(
    hashes: &[String],
    regexes: &[String],
    paths: &[String],
    origin: &Origin,
    what: &str,
) -> Result<Entry, ConfigError> {
    let err = |m: String| ConfigError {
        origin: origin.label(),
        location: None,
        message: format!("{what}: {m}"),
    };
    let mut e = Entry {
        hashes: hashes.iter().map(|h| h.to_ascii_lowercase()).collect(),
        ..Default::default()
    };
    let builtin = matches!(origin, Origin::Builtin(_));
    for r in regexes {
        let cell = OnceLock::new();
        if !builtin {
            let re = SafeRegex::build(r)
                .map_err(|x| err(format!("invalid safe-list regex {r:?}:\n{x}")))?;
            let _ = cell.set(re);
        }
        e.regexes.push(SafeRegex {
            pattern: r.clone(),
            cell,
        });
    }
    if !paths.is_empty() {
        let mut b = GlobSetBuilder::new();
        for p in paths {
            b.add(
                GlobBuilder::new(p)
                    .literal_separator(true)
                    .build()
                    .map_err(|x| err(format!("invalid safe-list path {p:?}: {}", x.kind())))?,
            );
        }
        e.paths = Some(b.build().map_err(|x| err(x.to_string()))?);
    }
    Ok(e)
}

impl SafeList {
    /// Adds the `[safe]` section of one file.
    pub fn add(&mut self, safe: &SafeConfig, origin: &Origin) -> Result<(), ConfigError> {
        let g = compile_entry(&safe.hashes, &safe.regexes, &safe.paths, origin, "[safe]")?;
        self.global.hashes.extend(g.hashes);
        self.global.regexes.extend(g.regexes);
        if let Some(p) = g.paths {
            // GlobSets cannot be merged; keep a per-file entry instead.
            self.prefix.push((
                String::new(),
                Entry {
                    paths: Some(p),
                    ..Default::default()
                },
            ));
        }
        for RuleSafe {
            rule,
            regexes,
            stopwords,
            hashes,
            paths,
        } in &safe.rules
        {
            let mut e = compile_entry(
                hashes,
                regexes,
                paths,
                origin,
                &format!("[[safe.rules]] rule = {rule:?}"),
            )?;
            if !stopwords.is_empty() {
                e.stopwords = Some(
                    AhoCorasick::builder()
                        .ascii_case_insensitive(true)
                        .build(stopwords)
                        .map_err(|x| ConfigError {
                            origin: origin.label(),
                            location: None,
                            message: format!("[[safe.rules]] rule = {rule:?}: stopwords: {x}"),
                        })?,
                );
            }
            if e.is_empty() {
                continue;
            }
            match rule.strip_suffix('*') {
                Some(p) => self.prefix.push((p.to_owned(), e)),
                None => self.exact.entry(rule.clone()).or_default().push(e),
            }
        }
        Ok(())
    }

    /// Whether a finding of `rule_id` with `value` (at `path`) is safe-listed.
    pub fn check(&self, rule_id: &str, value: &[u8], path: Option<&str>) -> Option<SafeReason> {
        // Hashed only if some entry has hashes.
        let mut hash = None;
        if self.global.matches(value, &mut hash, path) {
            return Some(SafeReason::Global);
        }
        let exact = self.exact.get(rule_id).into_iter().flatten();
        let prefix = self
            .prefix
            .iter()
            .filter(|(p, _)| rule_id.starts_with(p.as_str()))
            .map(|(_, e)| e);
        exact
            .chain(prefix)
            .any(|e| e.matches(value, &mut hash, path))
            .then_some(SafeReason::Rule)
    }

    /// Compiles every lazily compiled (built-in) regex; for the test suite.
    pub fn check_builtin(&self) -> Result<(), String> {
        let entries = std::iter::once(&self.global)
            .chain(self.exact.values().flatten())
            .chain(self.prefix.iter().map(|(_, e)| e));
        for e in entries {
            for r in &e.regexes {
                SafeRegex::build(&r.pattern).map_err(|x| format!("{:?}: {x}", r.pattern))?;
            }
        }
        Ok(())
    }
}

/// Documented example / test values (RFC 5737 IPs, RFC 2606 domains,
/// 555-01xx phone numbers, well-known test cards). Findings on these are
/// downgraded to low confidence rather than dropped.
pub fn is_documented_example(category: crate::Category, value: &[u8]) -> bool {
    use crate::Category as C;
    if !matches!(category, C::Ip | C::Email | C::Phone | C::CreditCard) {
        return false;
    }
    let s = String::from_utf8_lossy(value).to_ascii_lowercase();
    match category {
        C::Ip => {
            ["192.0.2.", "198.51.100.", "203.0.113."]
                .iter()
                .any(|p| s.starts_with(p))
                || s.starts_with("2001:db8:")
                || s.starts_with("2001:0db8:")
        }
        C::Email => {
            let domain = s.rsplit('@').next().unwrap_or("");
            ["example.com", "example.org", "example.net"].contains(&domain)
                || [
                    ".example",
                    ".test",
                    ".invalid",
                    ".localhost",
                    ".example.com",
                    ".example.org",
                ]
                .iter()
                .any(|t| domain.ends_with(t))
        }
        C::Phone => {
            let digits: String = s.chars().filter(char::is_ascii_digit).collect();
            digits
                .find("55501")
                .is_some_and(|i| digits.len() >= i + 7 && i + 7 == digits.len())
        }
        C::CreditCard => {
            let digits: String = s.chars().filter(char::is_ascii_digit).collect();
            [
                "4111111111111111",
                "4242424242424242",
                "5555555555554444",
                "5105105105105100",
                "378282246310005",
                "6011111111111117",
                "4000056655665556",
            ]
            .contains(&digits.as_str())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Category;

    fn safe(src: &str) -> SafeList {
        let cfg: SafeConfig = toml::from_str(src).unwrap();
        let mut s = SafeList::default();
        s.add(&cfg, &Origin::User("c".into())).unwrap();
        s
    }

    #[test]
    fn hashes_regexes_paths_and_rule_prefixes() {
        let h = safe_hash(b"keep-me");
        let s = safe(&format!(
            r#"hashes = ["{h}"]
regexes = ['^[a-z]+@example\.org$']
paths = ["tests/fixtures/**"]
[[rules]]
rule = "gitleaks.*"
regexes = ['^dummy']
[[rules]]
rule = "ip.v4"
regexes = ['^10\.0\.0\.1$']
"#
        ));
        assert_eq!(s.check("any", b"keep-me", None), Some(SafeReason::Global));
        assert_eq!(
            s.check("any", b"bob@example.org", None),
            Some(SafeReason::Global)
        );
        assert_eq!(
            s.check("any", b"x", Some("tests/fixtures/a/b.txt")),
            Some(SafeReason::Rule)
        );
        assert_eq!(
            s.check("gitleaks.foo", b"dummy-123", None),
            Some(SafeReason::Rule)
        );
        assert_eq!(s.check("secrets.foo", b"dummy-123", None), None);
        assert_eq!(s.check("ip.v4", b"10.0.0.1", None), Some(SafeReason::Rule));
        assert_eq!(s.check("ip.v4", b"10.0.0.2", None), None);
    }

    #[test]
    fn hash_format() {
        assert_eq!(
            safe_hash(b""),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn bad_regex_is_reported() {
        let cfg: SafeConfig = toml::from_str("regexes = ['(']").unwrap();
        let e = SafeList::default()
            .add(&cfg, &Origin::Project(".nymize.toml".into()))
            .unwrap_err();
        assert!(
            e.to_string()
                .starts_with(".nymize.toml: [safe]: invalid safe-list regex")
        );
    }

    #[test]
    fn documented_examples() {
        assert!(is_documented_example(Category::Ip, b"203.0.113.9"));
        assert!(!is_documented_example(Category::Ip, b"93.184.216.34"));
        assert!(is_documented_example(Category::Email, b"jane@example.com"));
        assert!(is_documented_example(Category::Email, b"a@mail.example"));
        assert!(!is_documented_example(Category::Email, b"jane@gmail.com"));
        assert!(is_documented_example(Category::Phone, b"+1-202-555-0143"));
        assert!(!is_documented_example(Category::Phone, b"+1-202-555-1234"));
        assert!(is_documented_example(
            Category::CreditCard,
            b"4111 1111 1111 1111"
        ));
    }
}
