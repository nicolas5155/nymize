//! Config / rule file model (`version = 1`), parsed from a string.
//!
//! The same schema is used for built-in packs, the user config
//! (`~/.config/nymize/config.toml`) and project files (`.nymize.toml`).
//! Discovery and layering live in `nymize-platform`; this module only parses
//! and validates one file.

use serde::Deserialize;
use toml::Spanned;

use crate::error::{ConfigError, Origin};
use crate::types::{Category, Confidence, Level, Severity};

/// Current config format version.
pub const CONFIG_VERSION: u32 = 1;

/// One parsed config or rule-pack file.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    /// Format version. Must be 1.
    pub version: u32,
    /// Default inspection level.
    pub level: Option<Level>,
    /// Built-in packs to enable (default: all general packs).
    pub packs: Option<Vec<String>>,
    /// Rule ids to disable. Weakens protection: needs `nymize trust` in project files.
    #[serde(default)]
    pub disable: Vec<String>,
    pub levels: Option<LevelsConfig>,
    pub vault: Option<VaultConfig>,
    pub terms: Option<TermsConfig>,
    pub keys: Option<KeysConfig>,
    /// New rules, or field-level overrides of existing rules with the same id.
    #[serde(default)]
    pub rules: Vec<RuleDef>,
    pub safe: Option<SafeConfig>,
}

/// Inspection level per client and per path glob.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct LevelsConfig {
    pub cli: Option<Level>,
    pub agent: Option<Level>,
    #[serde(default)]
    pub paths: Vec<PathLevel>,
}

#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PathLevel {
    pub glob: String,
    pub level: Level,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub enabled: Option<bool>,
    /// Entry lifetime since last use, e.g. "7d", "12h", "30m".
    pub ttl: Option<String>,
}

/// Literal values that are always hidden.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TermsConfig {
    /// Values, each a string or `{ value = "…", label = "…" }`.
    #[serde(default)]
    pub values: Vec<TermDef>,
    /// Files with one value per line.
    #[serde(default)]
    pub files: Vec<String>,
    pub case_sensitive: Option<bool>,
    /// Placeholder label (default "TERM").
    pub label: Option<String>,
    pub severity: Option<Severity>,
}

/// One literal value to hide, optionally with its own placeholder label or
/// a fixed text.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum TermDef {
    Plain(String),
    Named(NamedTerm),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, serde::Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NamedTerm {
    pub value: String,
    /// Placeholder label of this value (instead of `[terms] label`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Text to use as it is instead of a placeholder. `nymize unredact`
    /// cannot bring the value back. Needs `nymize trust` in project files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace: Option<String>,
}

impl TermDef {
    pub fn value(&self) -> &str {
        match self {
            TermDef::Plain(v) => v,
            TermDef::Named(t) => &t.value,
        }
    }

    pub fn label(&self) -> Option<&str> {
        match self {
            TermDef::Plain(_) => None,
            TermDef::Named(t) => t.label.as_deref(),
        }
    }

    pub fn replace(&self) -> Option<&str> {
        match self {
            TermDef::Plain(_) => None,
            TermDef::Named(t) => t.replace.as_deref(),
        }
    }

    /// Checks the label and the fixed text. Messages never quote the value.
    pub fn check(&self) -> Result<(), String> {
        if let Some(l) = self.label() {
            check_label(l)?;
        }
        let Some(r) = self.replace() else {
            return Ok(());
        };
        if self.label().is_some() {
            return Err("a term can have `label` or `replace`, not both".into());
        }
        if r.trim().is_empty() || r.len() > 1000 || r.contains(['\n', '\r']) {
            return Err("the text of a term must be one line of 1 to 1000 bytes".into());
        }
        if r.to_lowercase()
            .contains(&self.value().trim().to_lowercase())
        {
            return Err("the text of a term contains the value it should hide".into());
        }
        if crate::placeholder::contains(r) {
            return Err(
                "the text of a term looks like a placeholder: unredact would put another value there"
                    .into(),
            );
        }
        Ok(())
    }
}

impl From<String> for TermDef {
    fn from(value: String) -> Self {
        TermDef::Plain(value)
    }
}

impl From<&str> for TermDef {
    fn from(value: &str) -> Self {
        TermDef::Plain(value.to_owned())
    }
}

/// Extra key names whose values are always secret.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct KeysConfig {
    #[serde(default)]
    pub names: Vec<String>,
}

/// Value validators for rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Validator {
    #[default]
    None,
    Luhn,
    /// Payment card number: Luhn, plus the shape of a real card (first digit
    /// 2–6, 13–19 digits, not one repeated digit, separators in card groups).
    Card,
    Iban,
    Jwt,
    /// US Social Security Number: area not 000/666/9xx, group not 00, serial not 0000.
    Ssn,
    /// US Individual Taxpayer Identification Number: 9xx, group 50–65/70–88/90–92/94–99.
    Itin,
    /// German tax ID (Steuer-ID): digit pattern and ISO 7064 MOD 11,10 check digit.
    #[serde(rename = "de-tax-id")]
    DeTaxId,
    /// German ID card number (Personalausweis since 2010): 7-3-1 check digit.
    #[serde(rename = "de-id-card")]
    DeIdCard,
}

/// How a placeholder is rendered for a replaced value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Formatter {
    #[default]
    Plain,
    Email,
    Ipv4,
    Ipv6,
    UrlCred,
}

/// A rule definition. For a new id, `pattern`, `category` and `severity` are
/// required; for an existing id, every given field overrides the original.
#[derive(Debug, Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub id: Spanned<String>,
    pub description: Option<String>,
    pub category: Option<Category>,
    pub severity: Option<Severity>,
    /// Confidence of a match (default "high"; "medium" for generic rules).
    pub confidence: Option<Confidence>,
    /// Rust `regex` syntax (linear time). Matched on bytes.
    #[cfg_attr(feature = "schema", schemars(with = "Option<String>"))]
    pub pattern: Option<Spanned<String>>,
    /// Capture group holding the secret (default 0 = whole match). Only this part is replaced.
    pub secret_group: Option<usize>,
    /// Case-insensitive pre-check: the regex runs only if one keyword occurs.
    pub keywords: Option<Vec<String>>,
    /// Minimum Shannon entropy (bits per byte) of the secret.
    pub min_entropy: Option<f64>,
    pub validator: Option<Validator>,
    /// Placeholder label, e.g. "OPENAI_KEY" → `<OPENAI_KEY_1>`.
    pub placeholder: Option<String>,
    pub formatter: Option<Formatter>,
    /// Path globs where the rule applies; `!glob` excludes.
    pub paths: Option<Vec<String>>,
    /// Rule ids this rule replaces when both match overlapping text (this
    /// rule's span and shape win, e.g. `sk-proj-<OPENAI_KEY_1>`).
    pub supersedes: Option<Vec<String>>,
    pub tests: Option<RuleTests>,
}

/// Inline rule tests. `{{gen:NAME}}` expands to generated fake data.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuleTests {
    #[serde(default, rename = "match")]
    pub must_match: Vec<String>,
    #[serde(default, rename = "no_match")]
    pub must_not_match: Vec<String>,
}

/// Values that are never reported. Every entry weakens protection.
#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SafeConfig {
    /// `sha256:<hex>` value hashes (written by "remember my choice").
    #[serde(default)]
    pub hashes: Vec<String>,
    #[serde(default)]
    pub regexes: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub rules: Vec<RuleSafe>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RuleSafe {
    pub rule: String,
    #[serde(default)]
    pub regexes: Vec<String>,
    /// Words that make a value safe when it contains them (ASCII
    /// case-insensitive substring match, like gitleaks stopwords).
    #[serde(default)]
    pub stopwords: Vec<String>,
    #[serde(default)]
    pub hashes: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
}

impl ConfigFile {
    /// Parses and checks one file. Rule patterns are validated when the
    /// rules are compiled ([`crate::rule::compile_rules`]).
    pub fn parse(src: &str, origin: &Origin) -> Result<ConfigFile, ConfigError> {
        let cfg: ConfigFile = toml::from_str(src).map_err(|e| {
            let span = e.span();
            ConfigError::at(origin, src, span.map(|s| s.start), e.message().to_owned())
        })?;
        if cfg.version != CONFIG_VERSION {
            return Err(ConfigError::at(
                origin,
                src,
                find_key(src, "version"),
                format!(
                    "unsupported config version {} (this build supports version {CONFIG_VERSION})",
                    cfg.version
                ),
            ));
        }
        if let Some(ttl) = cfg.vault.as_ref().and_then(|v| v.ttl.as_deref()) {
            parse_duration(ttl)
                .map_err(|m| ConfigError::at(origin, src, find_key(src, "ttl"), m))?;
        }
        if let Some(label) = cfg.terms.as_ref().and_then(|t| t.label.as_deref()) {
            check_label(label)
                .map_err(|m| ConfigError::at(origin, src, find_key(src, "label"), m))?;
        }
        for t in cfg.terms.iter().flat_map(|t| &t.values) {
            t.check().map_err(|m| {
                let at = t.label().or(t.replace()).and_then(|s| src.find(s));
                ConfigError::at(origin, src, at, m)
            })?;
        }
        for h in cfg.safe.iter().flat_map(|s| {
            s.hashes
                .iter()
                .chain(s.rules.iter().flat_map(|r| r.hashes.iter()))
        }) {
            check_hash(h).map_err(|m| ConfigError::at(origin, src, src.find(h.as_str()), m))?;
        }
        let mut seen = std::collections::HashSet::new();
        for r in &cfg.rules {
            if !seen.insert(r.id.get_ref().as_str()) {
                return Err(ConfigError::at(
                    origin,
                    src,
                    Some(r.id.span().start),
                    format!("duplicate rule id {:?} in this file", r.id.get_ref()),
                ));
            }
        }
        Ok(cfg)
    }
}

/// Parses "7d", "12h", "30m", "45s" or "0" into seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s == "0" {
        return Ok(0);
    }
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration {s:?}; use e.g. \"7d\", \"12h\", \"30m\""))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => {
            return Err(format!(
                "invalid duration unit in {s:?}; use s, m, h, d or w"
            ));
        }
    };
    n.checked_mul(mult)
        .ok_or_else(|| format!("duration {s:?} is too large"))
}

/// Placeholder labels: `[A-Z][A-Z0-9_]*`, at most 32 chars.
pub fn check_label(label: &str) -> Result<(), String> {
    let ok = !label.is_empty()
        && label.len() <= 32
        && label.as_bytes()[0].is_ascii_uppercase()
        && label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "invalid placeholder label {label:?}: use A-Z, 0-9 and _, starting with a letter (max 32)"
        ))
    }
}

fn check_hash(h: &str) -> Result<(), String> {
    match h.strip_prefix("sha256:") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(()),
        _ => Err(format!(
            "invalid safe-list hash {h:?}: expected \"sha256:\" followed by 64 hex digits"
        )),
    }
}

/// Byte offset of the first line that assigns `key`, for error locations.
pub(crate) fn find_key(src: &str, key: &str) -> Option<usize> {
    let mut off = 0;
    for line in src.split_inclusive('\n') {
        let t = line.trim_start();
        if t.starts_with(key) && t[key.len()..].trim_start().starts_with('=') {
            return Some(off + (line.len() - t.len()));
        }
        off += line.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin::Project(".nymize.toml".into())
    }

    fn err(src: &str) -> String {
        ConfigFile::parse(src, &origin()).unwrap_err().to_string()
    }

    #[test]
    fn full_example_parses() {
        let src = include_str!("../tests/data/full-example.toml");
        let cfg = ConfigFile::parse(src, &origin()).unwrap();
        assert_eq!(cfg.level, Some(Level::Balanced));
        assert_eq!(cfg.levels.as_ref().unwrap().paths[0].level, Level::Strict);
        assert_eq!(cfg.rules.len(), 2);
        let r = &cfg.rules[0];
        assert_eq!(r.id.get_ref(), "acme-api-token");
        assert_eq!(r.secret_group, Some(2));
        assert_eq!(r.tests.as_ref().unwrap().must_match.len(), 1);
        assert_eq!(cfg.safe.as_ref().unwrap().rules[0].rule, "ip.v4");
    }

    #[test]
    fn unknown_key_is_reported_with_location() {
        let e = err("version = 1\nlevle = \"strict\"\n");
        assert!(e.starts_with(".nymize.toml:2:1: "), "{e}");
        assert!(e.contains("unknown field `levle`"), "{e}");
    }

    #[test]
    fn bad_enum_value() {
        let e = err("version = 1\nlevel = \"paranoid\"\n");
        assert!(e.starts_with(".nymize.toml:2:9: "), "{e}");
        assert!(e.contains("paranoid"), "{e}");
    }

    #[test]
    fn version_checks() {
        assert!(err("level = \"strict\"\n").contains("missing field `version`"));
        assert_eq!(
            err("version = 2\n"),
            ".nymize.toml:1:1: unsupported config version 2 (this build supports version 1)"
        );
    }

    #[test]
    fn duplicate_rule_ids() {
        let e = err("version = 1\n[[rules]]\nid = \"a\"\n[[rules]]\nid = \"a\"\n");
        assert_eq!(e, ".nymize.toml:5:6: duplicate rule id \"a\" in this file");
    }

    #[test]
    fn ttl_and_hash_and_label_checks() {
        assert!(err("version = 1\n[vault]\nttl = \"7 days\"\n").starts_with(".nymize.toml:3:1: "));
        assert!(err("version = 1\n[safe]\nhashes = [\"md5:abc\"]\n").contains("64 hex digits"));
        assert!(
            err("version = 1\n[terms]\nlabel = \"term\"\n").contains("invalid placeholder label")
        );
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert_eq!(parse_duration("30m"), Ok(1800));
        assert_eq!(parse_duration("0"), Ok(0));
        assert!(parse_duration("7").is_err());
        assert!(parse_duration("d").is_err());
    }
}
