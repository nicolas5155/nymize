//! Compiled rules: merging definitions across files, validation, matching
//! one rule, and running inline rule tests.

use std::collections::HashMap;
use std::ops::Range;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::sync::OnceLock;

use regex::bytes::{Regex, RegexBuilder};

use crate::config::{ConfigFile, Formatter, RuleDef, RuleTests, Validator, check_label};
use crate::error::{ConfigError, Origin};
use crate::mask::{MaskedPreview, mask};
use crate::testgen::{Gen, expand};
use crate::types::{Category, Confidence, RuleId, RuleSource, Severity};
use crate::validate::{shannon_entropy, validate};

/// Compiled-regex size limit per rule (protects against huge patterns).
const REGEX_SIZE_LIMIT: usize = 16 << 20;

/// One parsed file together with its source text (for error locations).
#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub origin: Origin,
    pub src: String,
    pub config: ConfigFile,
    /// Byte offset of each line start, for [`ParsedFile::line_col`].
    line_starts: Vec<usize>,
}

impl ParsedFile {
    pub fn parse(origin: Origin, src: impl Into<String>) -> Result<Self, ConfigError> {
        let src = src.into();
        let config = ConfigFile::parse(&src, &origin)?;
        let line_starts = std::iter::once(0)
            .chain(memchr::memchr_iter(b'\n', src.as_bytes()).map(|i| i + 1))
            .collect();
        Ok(ParsedFile {
            origin,
            src,
            config,
            line_starts,
        })
    }

    /// 1-based line and column (in characters) of byte offset `off`; the
    /// same as [`crate::error::line_col`], without rescanning the file.
    pub fn line_col(&self, off: usize) -> (usize, usize) {
        let off = off.min(self.src.len());
        let line = self.line_starts.partition_point(|&s| s <= off);
        let start = self.line_starts[line - 1];
        let mut end = off;
        while !self.src.is_char_boundary(end) {
            end -= 1;
        }
        (line, self.src[start..end].chars().count() + 1)
    }
}

/// Where a merged field came from: file label and 1-based line/col.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Loc {
    origin: String,
    at: Option<(usize, usize)>,
}

impl Loc {
    fn err(&self, message: String) -> ConfigError {
        ConfigError {
            origin: self.origin.clone(),
            location: self.at,
            message,
        }
    }
}

/// A rule definition after applying overrides from later files.
#[derive(Debug, Clone)]
struct MergedRule {
    id: String,
    /// Origin of the file that first defined the rule.
    source: RuleSource,
    def_loc: Loc,
    pattern_loc: Option<Loc>,
    description: Option<String>,
    category: Option<Category>,
    severity: Option<Severity>,
    confidence: Option<Confidence>,
    pattern: Option<String>,
    secret_group: Option<usize>,
    /// Whether `pattern` and `secret_group` come only from built-in packs
    /// (checked by the test suite, so they may be checked lazily).
    shape_builtin: bool,
    keywords: Option<Vec<String>>,
    min_entropy: Option<f64>,
    validator: Option<Validator>,
    placeholder: Option<String>,
    formatter: Option<Formatter>,
    paths: Option<Vec<String>>,
    supersedes: Option<Vec<String>>,
    tests: Option<RuleTests>,
}

impl MergedRule {
    fn new(def: &RuleDef, file: &ParsedFile) -> Self {
        let mut m = MergedRule {
            id: def.id.get_ref().clone(),
            source: file.origin.rule_source(),
            def_loc: loc(file, def.id.span().start),
            pattern_loc: None,
            description: None,
            category: None,
            severity: None,
            confidence: None,
            pattern: None,
            secret_group: None,
            shape_builtin: true,
            keywords: None,
            min_entropy: None,
            validator: None,
            placeholder: None,
            formatter: None,
            paths: None,
            supersedes: None,
            tests: None,
        };
        m.apply(def, file);
        m
    }

    /// Field-level override: every field given in `def` replaces ours.
    fn apply(&mut self, def: &RuleDef, file: &ParsedFile) {
        if (def.pattern.is_some() || def.secret_group.is_some())
            && !matches!(file.origin.rule_source(), RuleSource::Builtin { .. })
        {
            self.shape_builtin = false;
        }
        macro_rules! take {
            ($($f:ident),+) => { $( if def.$f.is_some() { self.$f = def.$f.clone(); } )+ };
        }
        take!(
            description,
            category,
            severity,
            confidence,
            secret_group,
            keywords,
            min_entropy,
            validator,
            placeholder,
            formatter,
            paths,
            supersedes,
            tests
        );
        if let Some(p) = &def.pattern {
            self.pattern = Some(p.get_ref().clone());
            self.pattern_loc = Some(loc(file, p.span().start));
        }
    }
}

fn loc(file: &ParsedFile, offset: usize) -> Loc {
    Loc {
        origin: file.origin.label(),
        at: Some(file.line_col(offset)),
    }
}

/// Include/exclude path globs (`!glob` excludes).
#[derive(Debug, Clone)]
pub struct PathFilter {
    include: GlobSet,
    include_empty: bool,
    exclude: GlobSet,
}

impl PathFilter {
    pub fn new(globs: &[String]) -> Result<Self, String> {
        let mut inc = GlobSetBuilder::new();
        let mut exc = GlobSetBuilder::new();
        let mut include_empty = true;
        for g in globs {
            let (neg, pat) = match g.strip_prefix('!') {
                Some(p) => (true, p),
                None => (false, g.as_str()),
            };
            let glob = GlobBuilder::new(pat)
                .literal_separator(true)
                .build()
                .map_err(|e| format!("invalid path glob {g:?}: {}", e.kind()))?;
            if neg {
                exc.add(glob);
            } else {
                include_empty = false;
                inc.add(glob);
            }
        }
        let build = |b: GlobSetBuilder| b.build().map_err(|e| e.to_string());
        Ok(PathFilter {
            include: build(inc)?,
            include_empty,
            exclude: build(exc)?,
        })
    }

    /// Whether `path` (relative, `/`-separated) is selected.
    pub fn matches(&self, path: &str) -> bool {
        (self.include_empty || self.include.is_match(path)) && !self.exclude.is_match(path)
    }
}

/// A regex compiled on first use. Built-in rules compile lazily (only when
/// their keyword occurs), which keeps start-up fast for hooks; built-in
/// patterns are fully compiled by the test suite, so this cannot fail at run
/// time. User/project rules are compiled eagerly at load time.
#[derive(Debug, Clone)]
pub struct LazyRegex {
    pattern: String,
    cell: OnceLock<Regex>,
}

impl LazyRegex {
    fn build(pattern: &str) -> Result<Regex, regex::Error> {
        RegexBuilder::new(pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
    }

    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// The compiled regex. Panics only if a built-in pattern is invalid,
    /// which the test suite rules out.
    pub fn get(&self) -> &Regex {
        self.cell.get_or_init(|| {
            Self::build(&self.pattern)
                .unwrap_or_else(|e| panic!("built-in rule pattern failed to compile: {e}"))
        })
    }

    pub fn is_compiled(&self) -> bool {
        self.cell.get().is_some()
    }
}

/// A compiled, validated rule.
#[derive(Debug, Clone)]
pub struct Rule {
    pub id: RuleId,
    pub description: String,
    pub source: RuleSource,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub regex: LazyRegex,
    pub secret_group: usize,
    /// Lowercased keywords; empty means "always run".
    pub keywords: Vec<String>,
    /// Most newlines a match can contain (`None`: unbounded or large); see
    /// [`Rule::max_lines`]. Computed on first use for built-in rules.
    max_lines: OnceLock<Option<usize>>,
    /// Where the rule was first defined, e.g. `<builtin:secrets>:42:1` or
    /// `.nymize.toml:3:6` (for `nymize explain`).
    pub defined_at: String,
    pub min_entropy: Option<f64>,
    pub validator: Validator,
    pub label: String,
    pub formatter: Formatter,
    pub paths: Option<PathFilter>,
    pub supersedes: Vec<RuleId>,
    pub tests: RuleTests,
}

/// One match of a single rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    /// Whole regex match.
    pub full: Range<usize>,
    /// The secret part (`secret_group`).
    pub secret: Range<usize>,
    pub confidence: Confidence,
}

impl Rule {
    /// Most newlines a match can contain (`None`: unbounded or more than
    /// 16). Lets the engine scan only the lines around a keyword hit.
    pub fn max_lines(&self) -> Option<usize> {
        *self.max_lines.get_or_init(|| {
            let hir = regex_syntax::ParserBuilder::new()
                .utf8(false)
                .build()
                .parse(self.regex.pattern())
                .unwrap_or_else(|e| panic!("built-in rule pattern failed to parse: {e}"));
            shape_max_lines(&hir)
        })
    }

    /// What compile-time checks do for other rules, for built-in rules
    /// (which skip them for start-up speed): the pattern compiles and has
    /// the `secret_group`. Used by the test suite.
    pub fn check_builtin(&self) -> Result<(), String> {
        let re = LazyRegex::build(self.regex.pattern()).map_err(|e| e.to_string())?;
        let groups = re.captures_len() - 1;
        if self.secret_group > groups {
            return Err(format!(
                "secret_group = {}, but the pattern has only {groups} capture group(s)",
                self.secret_group
            ));
        }
        let _ = self.max_lines();
        Ok(())
    }

    /// Case-insensitive keyword pre-check (simple version; the engine uses
    /// one Aho-Corasick automaton over all rules instead).
    pub fn keyword_hit(&self, hay: &[u8]) -> bool {
        if self.keywords.is_empty() {
            return true;
        }
        let lower = hay.to_ascii_lowercase();
        self.keywords
            .iter()
            .any(|k| memchr::memmem::find(&lower, k.as_bytes()).is_some())
    }

    /// All matches in `hay` that pass the entropy and validator checks.
    /// Does not apply the keyword pre-check or path filter.
    pub fn find_all(&self, hay: &[u8]) -> Vec<RuleMatch> {
        self.find_all_traced(hay, None)
    }

    /// [`Rule::find_all`], also listing matches the entropy or validator
    /// check rejected (secret span and reason) when `rejected` is given.
    pub fn find_all_traced(
        &self,
        hay: &[u8],
        mut rejected: Option<&mut Vec<(Range<usize>, crate::explain::Reason)>>,
    ) -> Vec<RuleMatch> {
        use crate::explain::Reason;
        let mut out = Vec::new();
        for caps in self.regex.get().captures_iter(hay) {
            let full = caps.get(0).map_or(0..0, |m| m.range());
            // If the secret group did not participate (or is empty), fall back
            // to the first non-empty group, then the whole match. This mirrors
            // gitleaks and only ever redacts more, never less.
            let secret = caps
                .get(self.secret_group)
                .filter(|m| !m.is_empty())
                .or_else(|| (1..caps.len()).find_map(|i| caps.get(i).filter(|m| !m.is_empty())))
                .map_or(full.clone(), |m| m.range());
            if secret.is_empty() {
                continue;
            }
            if self.category.is_numeric_id() && part_of_identifier(hay, &full) {
                if let Some(r) = rejected.as_deref_mut() {
                    r.push((secret, Reason::PartOfIdentifier));
                }
                continue;
            }
            let value = &hay[secret.clone()];
            if let Some(min) = self.min_entropy {
                let entropy = shannon_entropy(value);
                if entropy < min {
                    if let Some(r) = rejected.as_deref_mut() {
                        r.push((secret, Reason::LowEntropy { entropy, min }));
                    }
                    continue;
                }
            }
            if !validate(self.validator, value) {
                if let Some(r) = rejected.as_deref_mut() {
                    r.push((secret, Reason::ValidatorFailed(self.validator)));
                }
                continue;
            }
            let confidence = if self.validator == Validator::None {
                self.confidence
            } else {
                Confidence::High
            };
            out.push(RuleMatch {
                full,
                secret,
                confidence,
            });
        }
        out
    }

    /// Whether the rule fires on `hay` (keyword pre-check + match).
    pub fn fires_on(&self, hay: &[u8]) -> bool {
        self.keyword_hit(hay) && !self.find_all(hay).is_empty()
    }

    /// Runs the inline `match` / `no_match` tests.
    pub fn run_tests(&self, seed: u64) -> Vec<RuleTestFailure> {
        let mut g = Gen::new(seed);
        let mut failures = Vec::new();
        let cases = self
            .tests
            .must_match
            .iter()
            .map(|t| (true, t))
            .chain(self.tests.must_not_match.iter().map(|t| (false, t)));
        for (index, (expect, template)) in cases.enumerate() {
            let kind = match expand(template, &mut g) {
                Err(e) => Some(RuleTestFailureKind::BadTemplate(e.to_string())),
                Ok(case) => {
                    let fired = self.fires_on(case.as_bytes());
                    match (expect, fired) {
                        (true, false) => Some(RuleTestFailureKind::Missed(mask(case.as_bytes()))),
                        (false, true) => {
                            Some(RuleTestFailureKind::Unexpected(mask(case.as_bytes())))
                        }
                        _ => None,
                    }
                }
            };
            if let Some(kind) = kind {
                failures.push(RuleTestFailure {
                    rule: self.id.clone(),
                    index,
                    kind,
                });
            }
        }
        failures
    }
}

/// A failed inline rule test. Test inputs are shown masked only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestFailure {
    pub rule: RuleId,
    /// Index across `match` then `no_match` cases.
    pub index: usize,
    pub kind: RuleTestFailureKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTestFailureKind {
    Missed(MaskedPreview),
    Unexpected(MaskedPreview),
    BadTemplate(String),
}

impl std::fmt::Display for RuleTestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            RuleTestFailureKind::Missed(p) => {
                write!(
                    f,
                    "rule {}: match case {} did not match ({p})",
                    self.rule, self.index
                )
            }
            RuleTestFailureKind::Unexpected(p) => write!(
                f,
                "rule {}: no_match case {} matched ({p})",
                self.rule, self.index
            ),
            RuleTestFailureKind::BadTemplate(m) => {
                write!(f, "rule {}: test case {}: {m}", self.rule, self.index)
            }
        }
    }
}

/// Merges rule definitions from `files` (in layer order, later overrides
/// earlier by id) and compiles them. Errors point at the offending field.
pub fn compile_rules(files: &[ParsedFile]) -> Result<Vec<Rule>, ConfigError> {
    let mut order: Vec<String> = Vec::new();
    let mut merged: HashMap<String, MergedRule> = HashMap::new();
    for file in files {
        for def in &file.config.rules {
            let id = def.id.get_ref();
            match merged.get_mut(id) {
                Some(m) => m.apply(def, file),
                None => {
                    order.push(id.clone());
                    merged.insert(id.clone(), MergedRule::new(def, file));
                }
            }
        }
    }
    order.iter().map(|id| compile_one(&merged[id])).collect()
}

fn compile_one(m: &MergedRule) -> Result<Rule, ConfigError> {
    let ctx = |msg: String| m.def_loc.err(format!("rule {:?}: {msg}", m.id));
    check_rule_id(&m.id).map_err(ctx)?;
    let (Some(pattern), Some(pattern_loc)) = (&m.pattern, &m.pattern_loc) else {
        return Err(ctx(
            "no `pattern` (a new rule needs `pattern`, `category` and `severity`; \
             to override a built-in rule, check the id spelling)"
                .into(),
        ));
    };
    let category = m.category.ok_or_else(|| ctx("missing `category`".into()))?;
    let severity = m.severity.ok_or_else(|| ctx("missing `severity`".into()))?;
    let bad_pattern = |e: &dyn std::fmt::Display| {
        pattern_loc.err(format!("rule {:?}: invalid pattern:\n{e}", m.id))
    };
    let secret_group = m.secret_group.unwrap_or(0);
    let max_lines = OnceLock::new();
    // Built-in patterns are parsed and compiled on first use, which keeps
    // start-up fast for hooks; the test suite checks all of them (see
    // `Rule::check_builtin`). Other rules are checked now.
    let regex = if m.shape_builtin {
        LazyRegex {
            pattern: pattern.clone(),
            cell: OnceLock::new(),
        }
    } else {
        let hir = regex_syntax::ParserBuilder::new()
            .utf8(false)
            .build()
            .parse(pattern)
            .map_err(|e| bad_pattern(&e))?;
        let _ = max_lines.set(shape_max_lines(&hir));
        let re = LazyRegex::build(pattern).map_err(|e| bad_pattern(&e))?;
        let groups = re.captures_len() - 1;
        if secret_group > groups {
            return Err(ctx(format!(
                "secret_group = {secret_group}, but the pattern has only {groups} capture group(s)"
            )));
        }
        let cell = OnceLock::new();
        let _ = cell.set(re);
        LazyRegex {
            pattern: pattern.clone(),
            cell,
        }
    };
    if let Some(e) = m.min_entropy
        && !(0.0..=8.0).contains(&e)
    {
        return Err(ctx(format!("min_entropy = {e} is outside 0.0..=8.0")));
    }
    let keywords: Vec<String> = m
        .keywords
        .clone()
        .unwrap_or_default()
        .into_iter()
        .map(|k| k.to_ascii_lowercase())
        .collect();
    if keywords.iter().any(String::is_empty) {
        return Err(ctx("keywords must not be empty strings".into()));
    }
    let label = match &m.placeholder {
        Some(l) => {
            check_label(l).map_err(ctx)?;
            l.clone()
        }
        None => default_label(&m.id),
    };
    let paths = match &m.paths {
        Some(globs) => Some(PathFilter::new(globs).map_err(ctx)?),
        None => None,
    };
    Ok(Rule {
        id: RuleId::new(m.id.clone()),
        description: m.description.clone().unwrap_or_default(),
        source: m.source.clone(),
        category,
        severity,
        confidence: m.confidence.unwrap_or(Confidence::High),
        regex,
        secret_group,
        keywords,
        max_lines,
        defined_at: match m.def_loc.at {
            Some((l, c)) => format!("{}:{l}:{c}", m.def_loc.origin),
            None => m.def_loc.origin.clone(),
        },
        min_entropy: m.min_entropy,
        validator: m.validator.unwrap_or_default(),
        label,
        formatter: m.formatter.unwrap_or_default(),
        paths,
        supersedes: m
            .supersedes
            .iter()
            .flatten()
            .map(|s| RuleId::new(s.clone()))
            .collect(),
        tests: m.tests.clone().unwrap_or_default(),
    })
}

/// [`Rule::max_lines`] from a parsed pattern: bounded multi-line matches
/// still get a line window; large bounds are not worth it.
fn shape_max_lines(hir: &regex_syntax::hir::Hir) -> Option<usize> {
    max_newlines(hir).filter(|&n| n <= 16)
}

/// Most `\n` bytes a match of `hir` can contain (`None` = unbounded).
fn max_newlines(hir: &regex_syntax::hir::Hir) -> Option<usize> {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Some(0),
        HirKind::Literal(l) => Some(l.0.iter().filter(|&&b| b == b'\n').count()),
        HirKind::Class(Class::Unicode(c)) => Some(usize::from(
            c.ranges()
                .iter()
                .any(|r| r.start() <= '\n' && '\n' <= r.end()),
        )),
        HirKind::Class(Class::Bytes(c)) => Some(usize::from(
            c.ranges()
                .iter()
                .any(|r| r.start() <= b'\n' && b'\n' <= r.end()),
        )),
        HirKind::Repetition(r) => match max_newlines(&r.sub)? {
            0 => Some(0),
            n => n.checked_mul(usize::try_from(r.max?).ok()?),
        },
        HirKind::Capture(c) => max_newlines(&c.sub),
        HirKind::Concat(v) => v
            .iter()
            .try_fold(0usize, |acc, h| acc.checked_add(max_newlines(h)?)),
        HirKind::Alternation(v) => v
            .iter()
            .try_fold(0usize, |acc, h| Some(acc.max(max_newlines(h)?))),
    }
}

/// Rule ids: lowercase letters, digits, `.`, `-`, `_`; 1–80 chars.
pub fn check_rule_id(id: &str) -> Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 80
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err("invalid id: use lowercase a-z, 0-9, '.', '-' and '_' (max 80)".into())
    }
}

/// `gitleaks.aws-access-token` → `AWS_ACCESS_TOKEN`.
fn default_label(id: &str) -> String {
    let last = id.rsplit('.').next().unwrap_or(id);
    let mut s: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if !s.starts_with(|c: char| c.is_ascii_uppercase()) {
        s.insert_str(0, "S_");
    }
    s.truncate(32);
    s
}

/// Whether the match at `span` is only one piece of a longer identifier:
/// joined by `-`, `_` or `.` to a neighbouring token made only of hex
/// digits. Catches the digit groups of UUIDs (`…-0000-000000000000`), hex
/// request IDs and `name-0000000000000000.scope`, but not a card number
/// after a word (`card-4111…`) or at the end of a sentence (`…1111.`).
fn part_of_identifier(hay: &[u8], span: &Range<usize>) -> bool {
    let joiner = |b: u8| matches!(b, b'-' | b'_' | b'.');
    let hex_token = |token: &[u8]| !token.is_empty() && token.iter().all(u8::is_ascii_hexdigit);
    if span.start >= 2 && joiner(hay[span.start - 1]) {
        let end = span.start - 1;
        let start = hay[..end]
            .iter()
            .rposition(|b| !b.is_ascii_alphanumeric())
            .map_or(0, |i| i + 1);
        if hex_token(&hay[start..end]) {
            return true;
        }
    }
    if span.end + 1 < hay.len() && joiner(hay[span.end]) {
        let start = span.end + 1;
        let end = hay[start..]
            .iter()
            .position(|b| !b.is_ascii_alphanumeric())
            .map_or(hay.len(), |i| start + i);
        if hex_token(&hay[start..end]) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn part_of_identifier_cases() {
        let at = |hay: &str, needle: &str| {
            let start = hay.find(needle).unwrap();
            super::part_of_identifier(hay.as_bytes(), &(start..start + needle.len()))
        };
        assert!(at(
            "app.01000000-0500-0000-0000-000000000000 x",
            "0000-000000000000"
        ));
        assert!(at(
            "session-4711-0000000000000000.scope",
            "0000000000000000"
        ));
        assert!(at(
            "id 7a6b5c4d-0000-0000-0000-001234567890",
            "0000-0000-0000"
        ));
        assert!(at("1111-2222-3333-4444-5555", "1111-2222-3333-4444"));
        assert!(!at("card 4111111111111111.", "4111111111111111"));
        assert!(!at("card-4111111111111111 ok", "4111111111111111"));
        assert!(!at("pay with 4111111111111111.scope", "4111111111111111"));
        assert!(!at("4111111111111111", "4111111111111111"));
    }

    use super::*;

    fn file(origin: Origin, src: &str) -> ParsedFile {
        ParsedFile::parse(origin, src).unwrap()
    }

    #[test]
    fn indexed_line_col_matches_scan() {
        let src = "version = 1\n# é comment\n\n[[rules]]\nid = \"x\"\n";
        let f = file(Origin::Builtin("t".into()), src);
        for off in 0..=src.len() + 3 {
            assert_eq!(
                f.line_col(off),
                crate::error::line_col(src, off),
                "offset {off}"
            );
        }
    }

    fn compile(src: &str) -> Result<Vec<Rule>, ConfigError> {
        compile_rules(&[file(Origin::User("config.toml".into()), src)])
    }

    const ACME: &str = r#"version = 1
[[rules]]
id = "acme-api-token"
category = "secret"
severity = "high"
pattern = '''\b(acme_(?:live|test)_)([A-Za-z0-9]{32})\b'''
secret_group = 2
keywords = ["ACME_LIVE_", "acme_test_"]
min_entropy = 3.0
[rules.tests]
match = ["token=acme_live_{{gen:alnum32}}", "x acme_test_{{gen:alnum32}} y"]
no_match = ["acme_live_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX", "acme_prod_{{gen:alnum32}}"]
"#;

    #[test]
    fn newline_analysis() {
        let p = |s: &str| {
            max_newlines(
                &regex_syntax::ParserBuilder::new()
                    .utf8(false)
                    .build()
                    .parse(s)
                    .unwrap(),
            )
        };
        for single in [
            r"ghp_[A-Za-z0-9]{36}",
            r"[^\n]+",
            r"\bkey=\S+",
            r"(?m)^a$",
            r"[ \t]*x",
            r"a\s{0}",
        ] {
            assert_eq!(p(single), Some(0), "{single}");
        }
        assert_eq!(p(r"a\sb"), Some(1));
        assert_eq!(p(r"k[\s'\x22]{0,3}=\s?(x|\n\n)"), Some(6));
        for unbounded in [r"[\s\S]+", r"(?s).*", r"[^x]{4,}", r"a\s*b"] {
            assert_eq!(p(unbounded), None, "{unbounded}");
        }
    }

    #[test]
    fn override_of_a_builtin_pattern_is_checked_at_load() {
        let builtin = ParsedFile::parse(
            Origin::Builtin("t".into()),
            "version = 1\n[[rules]]\nid = \"t.x\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = 'ab(c)'\nsecret_group = 1\n",
        )
        .unwrap();
        let user = |body: &str| {
            ParsedFile::parse(
                Origin::User("u.toml".into()),
                format!("version = 1\n[[rules]]\nid = \"t.x\"\n{body}\n"),
            )
            .unwrap()
        };
        let e = compile_rules(&[builtin.clone(), user("pattern = 'ab(c'")]).unwrap_err();
        assert!(e.to_string().contains("invalid pattern"), "{e}");
        let e = compile_rules(&[builtin.clone(), user("secret_group = 2")]).unwrap_err();
        assert!(e.to_string().contains("secret_group = 2"), "{e}");
        // Overrides of other fields keep the lazy path.
        let r = compile_rules(&[builtin, user("severity = \"critical\"")]).unwrap();
        assert!(!r[0].regex.is_compiled());
    }

    #[test]
    fn compiles_and_matches_secret_group() {
        let rules = compile(ACME).unwrap();
        let r = &rules[0];
        assert_eq!(r.label, "ACME_API_TOKEN");
        assert_eq!(r.keywords, ["acme_live_", "acme_test_"]);
        assert_eq!(r.source, RuleSource::User);
        let hay = b"key: acme_live_aB3dE5gH7jK9mN1pQ3sT5vW7yZ0bC2dE end";
        let m = r.find_all(hay);
        assert_eq!(m.len(), 1);
        assert_eq!(
            &hay[m[0].secret.clone()],
            b"aB3dE5gH7jK9mN1pQ3sT5vW7yZ0bC2dE"
        );
        assert_eq!(&hay[m[0].full.clone()][..10], b"acme_live_");
    }

    #[test]
    fn inline_tests_pass() {
        let rules = compile(ACME).unwrap();
        assert_eq!(rules[0].run_tests(42), vec![]);
    }

    #[test]
    fn failing_inline_tests_are_reported_masked() {
        let src = ACME.replace("acme_prod_", "acme_test_");
        let rules = compile(&src).unwrap();
        let f = rules[0].run_tests(42);
        assert_eq!(f.len(), 1);
        let msg = f[0].to_string();
        assert!(
            msg.starts_with("rule acme-api-token: no_match case 3 matched (acme_…"),
            "{msg}"
        );
    }

    #[test]
    fn invalid_regex_points_at_pattern() {
        let src = "version = 1\n[[rules]]\nid = \"x\"\ncategory = \"secret\"\nseverity = \"low\"\npattern = '(unclosed'\n";
        let e = compile(src).unwrap_err().to_string();
        assert!(
            e.starts_with("config.toml:6:11: rule \"x\": invalid pattern:"),
            "{e}"
        );
    }

    #[test]
    fn unsupported_regex_features_fail_clearly() {
        // Look-around is not supported by the linear-time regex crate.
        let src = "version = 1\n[[rules]]\nid = \"x\"\ncategory = \"secret\"\nseverity = \"low\"\npattern = 'a(?=b)'\n";
        let e = compile(src).unwrap_err().to_string();
        assert!(e.contains("look-around"), "{e}");
    }

    #[test]
    fn secret_group_out_of_range() {
        let src = "version = 1\n[[rules]]\nid = \"x\"\ncategory = \"secret\"\nseverity = \"low\"\npattern = '(a)b'\nsecret_group = 2\n";
        assert_eq!(
            compile(src).unwrap_err().to_string(),
            "config.toml:3:6: rule \"x\": secret_group = 2, but the pattern has only 1 capture group(s)"
        );
    }

    #[test]
    fn override_without_base_rule_is_an_error() {
        let e = compile("version = 1\n[[rules]]\nid = \"pii.emial\"\nseverity = \"high\"\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("check the id spelling"), "{e}");
    }

    #[test]
    fn later_files_override_fields_by_id() {
        let base = file(Origin::Builtin("pii-common".into()), ACME);
        let user = file(
            Origin::Project(".nymize.toml".into()),
            "version = 1\n[[rules]]\nid = \"acme-api-token\"\nseverity = \"critical\"\nplaceholder = \"ACME\"\n",
        );
        let rules = compile_rules(&[base, user]).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].severity, Severity::Critical);
        assert_eq!(rules[0].label, "ACME");
        // Source stays where the rule was first defined.
        assert_eq!(
            rules[0].source,
            RuleSource::Builtin {
                pack: "pii-common".into()
            }
        );
        assert_eq!(rules[0].secret_group, 2);
    }

    #[test]
    fn secret_group_falls_back_to_first_nonempty_group() {
        let src = "version = 1\n[[rules]]\nid = \"x\"\ncategory = \"secret\"\nseverity = \"low\"\npattern = 'a=(\\d+)|b=([a-z]+)'\nsecret_group = 1\n";
        let r = &compile(src).unwrap()[0];
        let hay = b"b=xyz";
        let m = r.find_all(hay);
        assert_eq!(&hay[m[0].secret.clone()], b"xyz");
    }

    #[test]
    fn validators_filter_matches() {
        let src = "version = 1\n[[rules]]\nid = \"pii.card\"\ncategory = \"credit_card\"\nseverity = \"high\"\nconfidence = \"medium\"\npattern = '\\b\\d{16}\\b'\nvalidator = \"luhn\"\n";
        let r = &compile(src).unwrap()[0];
        let m = r.find_all(b"4111111111111111 4111111111111112");
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].confidence, Confidence::High);
    }

    #[test]
    fn path_filter() {
        let f = PathFilter::new(&["**/*.log".into(), "!**/fixtures/**".into()]).unwrap();
        assert!(f.matches("var/app.log"));
        assert!(f.matches("app.log"));
        assert!(!f.matches("tests/fixtures/app.log"));
        assert!(!f.matches("app.txt"));
        let only_exclude = PathFilter::new(&["!*.md".into()]).unwrap();
        assert!(only_exclude.matches("src/main.rs"));
        assert!(!only_exclude.matches("README.md"));
        assert!(PathFilter::new(&["a[".into()]).is_err());
    }

    #[test]
    fn labels_and_ids() {
        assert_eq!(
            default_label("gitleaks.aws-access-token"),
            "AWS_ACCESS_TOKEN"
        );
        assert_eq!(default_label("1password"), "S_1PASSWORD");
        assert!(check_rule_id("Bad Id").is_err());
    }
}
