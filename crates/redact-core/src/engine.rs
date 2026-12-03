//! The detection engine.
//!
//! Pipeline per input (see the plan, section 4):
//! 1. PEM blocks, known-format rules (shared keyword pre-check), key/value
//!    context and cookies, user terms
//! 2. decode-then-scan of base64 / percent / hex tokens (depth ≤ 2)
//! 3. entropy on tokens no other layer covered (low confidence)
//! 4. filters: safe list, placeholder-like values, documented examples
//!    (downgraded to low confidence)
//! 5. overlap resolution (`supersedes`, then union of overlapping spans)
//! 6. policy: effective level → action per finding

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::config::Formatter;
use crate::detect::kv::{KvDetector, plausible_value};
use crate::detect::terms::TermDetector;
use crate::detect::{Candidate, encoded, entropy, pem};
use crate::finding::{Finding, ValueHash};
use crate::mask::mask;
use crate::placeholder::{PlaceholderStore, render};
use crate::policy::{LevelPolicy, LevelSource, action};
use crate::rule::Rule;
use crate::safe::{SafeList, is_documented_example};
use crate::types::{
    Action, Client, Confidence, Format, Layer, Level, RuleId, RuleSource, Severity,
};

/// Maximum decode depth (base64 inside base64 …).
const MAX_DECODE_DEPTH: usize = 2;

/// Per-call context.
#[derive(Debug, Clone, Default)]
pub struct ScanContext {
    /// Path of the input (relative, `/`-separated), if known. Drives path globs.
    pub path: Option<String>,
    pub client: Client,
    /// Explicit level override (e.g. `--level`).
    pub level: Option<Level>,
    pub format: Option<Format>,
}

/// Engine settings that come from config but are not rules.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Literal terms (`[terms] values` plus the lines of `[terms] files`).
    pub terms: Vec<String>,
    pub terms_case_sensitive: bool,
    pub term_label: String,
    pub term_severity: Severity,
    /// Extra secret key names (`[keys] names`).
    pub extra_keys: Vec<String>,
    /// Disabled rule and detector ids.
    pub disabled: HashSet<String>,
    /// Safe list from all config layers.
    pub safe: SafeList,
    /// Level settings from all config layers.
    pub levels: LevelPolicy,
}

impl Default for EngineOptions {
    fn default() -> Self {
        EngineOptions {
            terms: Vec::new(),
            terms_case_sensitive: false,
            term_label: "TERM".into(),
            term_severity: Severity::High,
            extra_keys: Vec::new(),
            disabled: HashSet::new(),
            safe: SafeList::default(),
            levels: LevelPolicy::default(),
        }
    }
}

impl EngineOptions {
    /// Collects terms (values only; term files are read by the client),
    /// extra keys, disabled ids and safe lists from config files, in order.
    pub fn from_files(files: &[crate::rule::ParsedFile]) -> Result<Self, crate::ConfigError> {
        let mut o = EngineOptions::default();
        for f in files {
            let c = &f.config;
            if let Some(t) = &c.terms {
                o.terms.extend(t.values.iter().cloned());
                if let Some(cs) = t.case_sensitive {
                    o.terms_case_sensitive = cs;
                }
                if let Some(l) = &t.label {
                    o.term_label = l.clone();
                }
                if let Some(sev) = t.severity {
                    o.term_severity = sev;
                }
            }
            if let Some(k) = &c.keys {
                o.extra_keys.extend(k.names.iter().cloned());
            }
            o.disabled.extend(c.disable.iter().cloned());
            if let Some(safe) = &c.safe {
                o.safe.add(safe, &f.origin)?;
            }
        }
        o.levels = LevelPolicy::from_files(files)?;
        Ok(o)
    }
}

/// Output of [`Engine::redact`].
#[derive(Debug, Clone)]
pub struct Redacted {
    pub output: Vec<u8>,
    /// All findings, including warn/allow ones that were not replaced.
    pub findings: Vec<Finding>,
    /// Strongest action among the findings (`Allow` if none).
    pub max_action: Action,
}

impl Redacted {
    /// Number of findings that were replaced.
    pub fn replaced(&self) -> usize {
        self.findings.iter().filter(|f| f.action.replaces()).count()
    }
}

/// Compiled engine. Cheap to share; scanning takes `&self`.
#[derive(Debug, Clone)]
pub struct Engine {
    rules: Vec<Rule>,
    rule_index: HashMap<RuleId, usize>,
    /// Keyword automaton over all rules' keywords (ASCII case-insensitive).
    keywords: Option<AhoCorasick>,
    /// For each keyword pattern id, the rules that own it.
    keyword_rules: Vec<Vec<usize>>,
    /// Rules without keywords: always run.
    always: Vec<usize>,
    hash_key: [u8; 32],
    kv: KvDetector,
    terms: Option<TermDetector>,
    disabled: HashSet<String>,
    safe: SafeList,
    levels: LevelPolicy,
}

impl Engine {
    /// Builds an engine over compiled `rules`. `hash_key` keys the
    /// [`ValueHash`] of findings (the vault/project key in real use).
    pub fn new(rules: Vec<Rule>, hash_key: [u8; 32]) -> Engine {
        Engine::with_options(rules, hash_key, EngineOptions::default())
    }

    /// Builds an engine with terms, extra keys, disabled ids and a safe list.
    pub fn with_options(rules: Vec<Rule>, hash_key: [u8; 32], opts: EngineOptions) -> Engine {
        let rules: Vec<Rule> = rules
            .into_iter()
            .filter(|r| !opts.disabled.contains(r.id.as_str()))
            .collect();
        let mut patterns: Vec<String> = Vec::new();
        let mut keyword_rules: Vec<Vec<usize>> = Vec::new();
        let mut always = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            if r.keywords.is_empty() {
                always.push(i);
            }
            for k in &r.keywords {
                match patterns.iter().position(|p| p == k) {
                    Some(pid) => keyword_rules[pid].push(i),
                    None => {
                        patterns.push(k.clone());
                        keyword_rules.push(vec![i]);
                    }
                }
            }
        }
        let keywords = (!patterns.is_empty()).then(|| {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&patterns)
                .expect("keyword automaton builds from plain strings")
        });
        let rule_index = rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.clone(), i))
            .collect();
        Engine {
            rules,
            rule_index,
            keywords,
            keyword_rules,
            always,
            hash_key,
            kv: KvDetector::new(&opts.extra_keys),
            terms: TermDetector::new(
                &opts.terms,
                opts.terms_case_sensitive,
                &opts.term_label,
                opts.term_severity,
            ),
            disabled: opts.disabled,
            safe: opts.safe,
            levels: opts.levels,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    fn rule(&self, id: &RuleId) -> Option<&Rule> {
        self.rule_index.get(id).map(|&i| &self.rules[i])
    }

    /// Rules whose keyword pre-check passes on `input`, each with the
    /// ranges to run its regex on: the whole input, or (for single-line
    /// patterns) the lines around its keyword hits.
    fn candidate_rules(&self, input: &[u8]) -> Vec<(usize, Vec<Range<usize>>)> {
        enum Scope {
            Whole,
            Lines(Vec<Range<usize>>),
        }
        let mut scope: Vec<Option<Scope>> = Vec::with_capacity(self.rules.len());
        scope.resize_with(self.rules.len(), || None);
        for &i in &self.always {
            scope[i] = Some(Scope::Whole);
        }
        if let Some(ac) = &self.keywords {
            // Overlapping search so that every keyword is seen, even when one
            // keyword is a prefix of another ("sk-" vs "sk-ant-").
            for m in ac.find_overlapping_iter(input) {
                for &i in &self.keyword_rules[m.pattern().as_usize()] {
                    let Some(n) = self.rules[i].max_lines else {
                        scope[i] = Some(Scope::Whole);
                        continue;
                    };
                    if matches!(scope[i], Some(Scope::Whole)) {
                        continue;
                    }
                    // A match touching the keyword's line spans at most n
                    // more lines; one extra line of context either way.
                    let window = line_window(input, m.start(), m.end(), n + 1);
                    match scope[i].get_or_insert_with(|| Scope::Lines(Vec::new())) {
                        Scope::Whole => {}
                        Scope::Lines(v) => match v.last_mut() {
                            Some(l) if window.start <= l.end && l.start <= window.end => {
                                l.start = l.start.min(window.start);
                                l.end = l.end.max(window.end);
                            }
                            _ => v.push(window.clone()),
                        },
                    }
                }
            }
        }
        scope
            .into_iter()
            .enumerate()
            .filter_map(|(i, s)| match s? {
                Scope::Whole => Some((i, std::iter::once(0..input.len()).collect())),
                Scope::Lines(mut v) => {
                    // Hits arrive in end order, so windows are almost
                    // sorted; make them disjoint.
                    v.sort_unstable_by_key(|r| r.start);
                    let mut merged: Vec<Range<usize>> = Vec::with_capacity(v.len());
                    for r in v {
                        match merged.last_mut() {
                            Some(l) if r.start <= l.end => l.end = l.end.max(r.end),
                            _ => merged.push(r),
                        }
                    }
                    Some((i, merged))
                }
            })
            .collect()
    }

    /// Scans `input` and returns resolved findings, sorted by position,
    /// with their action set by the effective level.
    pub fn scan(&self, input: &[u8], ctx: &ScanContext) -> Vec<Finding> {
        let raw = self.detect(input, ctx, 0);
        let mut findings = self.resolve(input, raw);
        let (level, _) = self.level(ctx);
        for f in &mut findings {
            f.action = action(level, f.severity, f.confidence);
        }
        findings
    }

    /// Scans `input` and replaces every finding whose action replaces
    /// (redact / ask / block) with a placeholder from `store`.
    pub fn redact(
        &self,
        input: &[u8],
        ctx: &ScanContext,
        store: &mut dyn PlaceholderStore,
    ) -> Redacted {
        let findings = self.scan(input, ctx);
        let mut output = Vec::with_capacity(input.len());
        let mut last = 0;
        for f in findings.iter().filter(|f| f.action.replaces()) {
            output.extend_from_slice(&input[last..f.span.start]);
            let formatter = match f.layer {
                Layer::Decoded(_) => Formatter::Plain,
                _ => self
                    .rule(&f.rule_id)
                    .map_or(Formatter::Plain, |r| r.formatter),
            };
            let text = render(formatter, &f.label, &input[f.span.clone()], store);
            output.extend_from_slice(text.as_bytes());
            last = f.span.end;
        }
        output.extend_from_slice(&input[last..]);
        let max_action = findings
            .iter()
            .map(|f| f.action)
            .max()
            .unwrap_or(Action::Allow);
        Redacted {
            output,
            findings,
            max_action,
        }
    }

    /// Effective level for `ctx` and where it came from.
    pub fn level(&self, ctx: &ScanContext) -> (Level, LevelSource) {
        self.levels
            .resolve(ctx.level, ctx.client, ctx.path.as_deref())
    }

    /// Layers 1–4 on one buffer (recursing into decoded tokens).
    fn detect(&self, input: &[u8], ctx: &ScanContext, depth: usize) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (i, windows) in self.candidate_rules(input) {
            let rule = &self.rules[i];
            if let (Some(filter), Some(path)) = (&rule.paths, &ctx.path)
                && !filter.matches(path)
            {
                continue;
            }
            for w in windows {
                for m in rule.find_all(&input[w.clone()]) {
                    findings.push(self.finding(
                        input,
                        rule.id.clone(),
                        rule.source.clone(),
                        rule.category,
                        rule.severity,
                        m.confidence,
                        Layer::KnownFormat,
                        m.secret.start + w.start..m.secret.end + w.start,
                        rule.label.clone(),
                    ));
                }
            }
        }
        let mut candidates = Vec::new();
        pem::detect(input, &mut candidates);
        self.kv.detect(input, &mut candidates);
        if let Some(t) = &self.terms {
            t.detect(input, &mut candidates);
        }
        for c in candidates {
            if !self.disabled.contains(c.detector) {
                findings.push(self.candidate_finding(input, c));
            }
        }
        findings.retain(|f| self.keep(input, f, ctx));

        // Decode-then-scan.
        if depth < MAX_DECODE_DEPTH {
            for d in encoded::find(input) {
                let covered = findings
                    .iter()
                    .any(|f| f.span.start <= d.span.start && f.span.end >= d.span.end);
                if covered {
                    continue;
                }
                let inner = self.resolve(&d.bytes, self.detect(&d.bytes, ctx, depth + 1));
                let Some(best) = inner
                    .iter()
                    .filter(|f| f.severity >= Severity::Medium && f.layer != Layer::Entropy)
                    .max_by_key(|f| (f.severity, f.confidence))
                else {
                    continue;
                };
                let mut label = format!("ENCODED_{}", best.label);
                label.truncate(32);
                findings.push(self.finding(
                    input,
                    best.rule_id.clone(),
                    best.source.clone(),
                    best.category,
                    best.severity,
                    best.confidence,
                    Layer::Decoded(d.encoding),
                    d.span,
                    label,
                ));
            }
        }

        // Entropy, only at the top level and only where nothing else matched
        // (PEM blocks of any kind, e.g. public keys, count as covered).
        if depth == 0 && !self.disabled.contains(entropy::ENTROPY_ID) {
            let mut covered: Vec<Range<usize>> = findings.iter().map(|f| f.span.clone()).collect();
            covered.extend(pem::blocks(input));
            let mut cands = Vec::new();
            entropy::detect(input, &covered, &mut cands);
            for c in cands {
                let f = self.candidate_finding(input, c);
                if self.keep(input, &f, ctx) {
                    findings.push(f);
                }
            }
        }
        findings
    }

    /// Safe list, placeholder-like values and documented examples.
    fn keep(&self, input: &[u8], f: &Finding, ctx: &ScanContext) -> bool {
        let value = &input[f.span.clone()];
        if self
            .safe
            .check(f.rule_id.as_str(), value, ctx.path.as_deref())
            .is_some()
        {
            return false;
        }
        // Placeholders and references are never secrets (terms are literal).
        if f.layer != Layer::Term
            && !matches!(f.layer, Layer::Decoded(_))
            && !plausible_value(value)
        {
            return false;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn finding(
        &self,
        input: &[u8],
        rule_id: RuleId,
        source: RuleSource,
        category: crate::Category,
        severity: Severity,
        confidence: Confidence,
        layer: Layer,
        span: Range<usize>,
        label: String,
    ) -> Finding {
        let value = &input[span.clone()];
        let confidence = if is_documented_example(category, value) {
            Confidence::Low
        } else {
            confidence
        };
        Finding {
            rule_id,
            source,
            category,
            severity,
            confidence,
            layer,
            preview: mask(value),
            action: Action::Allow,
            value_hash: self.value_hash(value),
            label,
            span,
        }
    }

    fn candidate_finding(&self, input: &[u8], c: Candidate) -> Finding {
        let source = match c.detector {
            crate::detect::terms::TERM_ID | crate::detect::kv::CUSTOM_KEY_ID => RuleSource::User,
            _ => RuleSource::Builtin {
                pack: "detectors".into(),
            },
        };
        self.finding(
            input,
            RuleId::new(c.detector),
            source,
            c.category,
            c.severity,
            c.confidence,
            c.layer,
            c.span,
            c.label,
        )
    }

    /// A private-key finding over all of `value` (streaming fallback when
    /// the PEM detector is disabled).
    pub(crate) fn synthetic_private_key(&self, value: &[u8]) -> Finding {
        self.candidate_finding(
            value,
            Candidate {
                detector: pem::PRIVATE_KEY_ID,
                category: crate::Category::PrivateKey,
                severity: Severity::Critical,
                confidence: Confidence::High,
                layer: Layer::MultiLine,
                span: 0..value.len(),
                label: "PRIVATE_KEY".into(),
            },
        )
    }

    /// Rank used to pick the finding whose metadata survives an overlap.
    fn rank(&self, f: &Finding) -> (Severity, Confidence, u8, u8, u8, usize) {
        let rule = self.rule(&f.rule_id);
        let specific = u8::from(rule.is_some_and(|r| !r.keywords.is_empty()));
        let own_pack =
            u8::from(!matches!(&f.source, RuleSource::Builtin { pack } if pack == "gitleaks"));
        (
            f.severity,
            f.confidence,
            f.layer.priority(),
            specific,
            own_pack,
            f.span.len(),
        )
    }

    /// Overlap resolution: superseded findings are dropped; remaining
    /// overlapping findings merge into their union span, keeping the
    /// metadata of the highest-ranked one, so nothing leaks through a
    /// partial overlap.
    fn resolve(&self, input: &[u8], mut findings: Vec<Finding>) -> Vec<Finding> {
        let overlaps =
            |a: &Finding, b: &Finding| a.span.start < b.span.end && b.span.start < a.span.end;
        findings.sort_by_key(|f| (f.span.start, std::cmp::Reverse(f.span.end)));
        // Sweep: only findings that start before `f` ends can overlap it.
        let supersedes = |g: &Finding, f: &Finding| {
            self.rule(&g.rule_id)
                .is_some_and(|r| r.supersedes.contains(&f.rule_id))
        };
        let mut superseded = vec![false; findings.len()];
        for a in 0..findings.len() {
            for b in a + 1..findings.len() {
                if findings[b].span.start >= findings[a].span.end {
                    break;
                }
                if !overlaps(&findings[a], &findings[b]) {
                    continue;
                }
                if supersedes(&findings[a], &findings[b]) {
                    superseded[b] = true;
                }
                if supersedes(&findings[b], &findings[a]) {
                    superseded[a] = true;
                }
            }
        }
        let mut i = 0;
        findings.retain(|_| {
            let keep = !superseded[i];
            i += 1;
            keep
        });

        let mut out: Vec<Finding> = Vec::with_capacity(findings.len());
        let mut group: Vec<Finding> = Vec::new();
        let mut group_end = 0;
        let flush = |group: &mut Vec<Finding>, out: &mut Vec<Finding>| {
            if group.is_empty() {
                return;
            }
            let start = group.iter().map(|f| f.span.start).min().unwrap_or(0);
            let end = group.iter().map(|f| f.span.end).max().unwrap_or(0);
            let mut best = group
                .drain(..)
                .max_by_key(|f| self.rank(f))
                .expect("group is not empty");
            if best.span != (start..end) {
                best.span = start..end;
                best.preview = mask(&input[start..end]);
                best.value_hash = self.value_hash(&input[start..end]);
            }
            out.push(best);
        };
        for f in findings {
            if !group.is_empty() && f.span.start >= group_end {
                flush(&mut group, &mut out);
            }
            group_end = if group.is_empty() {
                f.span.end
            } else {
                group_end.max(f.span.end)
            };
            group.push(f);
        }
        flush(&mut group, &mut out);
        out
    }

    /// Keyed hash of a value (HMAC-SHA256 with the engine's hash key).
    pub fn value_hash(&self, value: &[u8]) -> ValueHash {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.hash_key)
            .expect("HMAC accepts any key length");
        mac.update(value);
        ValueHash(mac.finalize().into_bytes().into())
    }
}

/// The lines holding `start..end`, widened by `extra` lines on each side.
fn line_window(input: &[u8], start: usize, end: usize, extra: usize) -> Range<usize> {
    let mut a = memchr::memrchr(b'\n', &input[..start]).map_or(0, |i| i + 1);
    let mut b = memchr::memchr(b'\n', &input[end..]).map_or(input.len(), |i| end + i);
    for _ in 0..extra {
        if a > 0 {
            a = memchr::memrchr(b'\n', &input[..a - 1]).map_or(0, |i| i + 1);
        }
        if b < input.len() {
            b = memchr::memchr(b'\n', &input[b + 1..]).map_or(input.len(), |i| b + 1 + i);
        }
    }
    a..b
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use crate::error::Origin;
    use crate::rule::{ParsedFile, compile_rules};

    fn engine(src: &str) -> Engine {
        let f = ParsedFile::parse(Origin::Builtin("test".into()), src).unwrap();
        Engine::new(compile_rules(&[f]).unwrap(), [7; 32])
    }

    const RULES: &str = r#"version = 1
[[rules]]
id = "t.prefixed"
category = "secret"
severity = "high"
pattern = '''\b(tok_)([a-z0-9]{12})\b'''
secret_group = 2
keywords = ["TOK_"]
paths = ["!**/fixtures/**"]

[[rules]]
id = "t.always"
category = "email"
severity = "medium"
pattern = '''[a-z]+@[a-z]+\.org'''
"#;

    #[test]
    fn keyword_gating_and_findings() {
        let e = engine(RULES);
        let input = b"x=Tok_abcdef123456 a tok_zzzzzzzzzzzz mail jane@example.org";
        // "Tok_" fails the case-sensitive regex; keyword check is case-insensitive.
        let f = e.scan(input, &ScanContext::default());
        let ids: Vec<_> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["t.prefixed", "t.always"]);
        assert_eq!(&input[f[0].span.clone()], b"zzzzzzzzzzzz");
        assert_eq!(f[0].preview.as_str(), "••••(12)");
        assert_eq!(f[1].layer, Layer::KnownFormat);
    }

    #[test]
    fn keyword_rules_skipped_without_keyword() {
        let e = engine(RULES);
        assert_eq!(e.candidate_rules(b"nothing here"), vec![(1, vec![0..12])]);
        assert_eq!(
            e.candidate_rules(b"has TOK_ here"),
            vec![(0, vec![0..13]), (1, vec![0..13])]
        );
    }

    #[test]
    fn single_line_rules_scan_only_lines_near_a_keyword() {
        let e = engine(RULES);
        let input = b"a\nb\nc TOK_x\nd\ne\nf TOK_y\n";
        let c = e.candidate_rules(input);
        // t.prefixed: lines b..d around the first hit, e..end around the
        // second; t.always: everything.
        assert_eq!(c[0], (0, vec![2..13, 14..input.len()]));
        assert_eq!(c[1], (1, vec![0..input.len()]));
        assert_eq!(line_window(b"a\nb\nc\nd", 4, 5, 1), 2..7);
        assert_eq!(line_window(b"a\nb\nc\nd", 4, 5, 2), 0..7);
        assert_eq!(line_window(b"only", 1, 2, 3), 0..4);
    }

    #[test]
    fn path_filters_apply() {
        let e = engine(RULES);
        let ctx = ScanContext {
            path: Some("tests/fixtures/a.txt".into()),
            ..Default::default()
        };
        let f = e.scan(b"tok_abcdefabcdef", &ctx);
        assert!(f.is_empty());
    }

    #[test]
    fn detectors_terms_and_disable() {
        let f = ParsedFile::parse(Origin::Builtin("test".into()), RULES).unwrap();
        let opts = EngineOptions {
            terms: vec!["Nightingale".into()],
            extra_keys: vec!["x-internal-auth".into()],
            disabled: [String::from("kv.cookie"), String::from("t.always")].into(),
            ..Default::default()
        };
        let e = Engine::with_options(compile_rules(&[f]).unwrap(), [0; 32], opts);
        let input = b"Nightingale\nDB_PASSWORD=pa55-w0rd-xyz\nx-internal-auth: abcd1234\nCookie: sid=0123456789\njane@example.org";
        let ids: Vec<String> = e
            .scan(input, &ScanContext::default())
            .iter()
            .map(|f| format!("{}:{}", f.rule_id, f.label))
            .collect();
        assert_eq!(
            ids,
            [
                "term:TERM",
                "kv.secret-assignment:PASSWORD",
                "kv.custom-key:SECRET"
            ]
        );
    }

    const OVERLAP_RULES: &str = r#"version = 1
[[rules]]
id = "own.token"
category = "secret"
severity = "high"
pattern = '''\b(tk_)([a-z0-9]{16})\b'''
secret_group = 2
keywords = ["tk_"]
supersedes = ["other.token"]

[[rules]]
id = "other.token"
category = "secret"
severity = "high"
pattern = '''\btk_[a-z0-9]{16}\b'''
keywords = ["tk_"]

[[rules]]
id = "low.word"
category = "generic"
severity = "low"
pattern = '''\bab[a-z0-9]{6}'''

[[rules]]
id = "high.tail"
category = "secret"
severity = "critical"
pattern = '''cd[a-z0-9]{6}\b'''
"#;

    fn overlap_engine() -> Engine {
        let f = ParsedFile::parse(Origin::Builtin("t".into()), OVERLAP_RULES).unwrap();
        Engine::new(compile_rules(&[f]).unwrap(), [0; 32])
    }

    fn spans(e: &Engine, input: &str) -> Vec<(String, String)> {
        e.scan(input.as_bytes(), &ScanContext::default())
            .into_iter()
            .map(|f| (f.rule_id.to_string(), input[f.span].to_string()))
            .collect()
    }

    #[test]
    fn supersedes_keeps_the_superseding_rules_shape() {
        let e = overlap_engine();
        assert_eq!(
            spans(&e, "key tk_0123456789abcdef end"),
            [("own.token".into(), "0123456789abcdef".into())]
        );
    }

    #[test]
    fn partial_overlap_merges_into_union_with_winner_metadata() {
        // low.word matches "ab12cd34", high.tail matches "cd34ef56": they
        // overlap partially; the union is redacted under the critical rule.
        let e = overlap_engine();
        assert_eq!(
            spans(&e, "x ab12cd34ef56 y"),
            [("high.tail".into(), "ab12cd34ef56".into())]
        );
    }

    #[test]
    fn safe_list_and_placeholders_suppress_findings() {
        let f = ParsedFile::parse(
            Origin::User("c".into()),
            "version = 1\n[safe]\nregexes = ['^tk_9']\n[[rules]]\nid = \"r\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = 'tk_[0-9a-z]{4}'\n",
        )
        .unwrap();
        let opts = EngineOptions::from_files(std::slice::from_ref(&f)).unwrap();
        let e = Engine::with_options(compile_rules(&[f]).unwrap(), [0; 32], opts);
        let got = spans(&e, "tk_9abc tk_1abc DB_PASSWORD=${DB_PASSWORD}");
        assert_eq!(got, [("r".into(), "tk_1abc".into())]);
    }

    #[test]
    fn decoded_findings_cover_the_whole_encoded_token() {
        use base64::Engine as _;
        let e = overlap_engine();
        let token = base64::engine::general_purpose::STANDARD.encode("api tk_0123456789abcdef x");
        let input = format!("blob={token};");
        let f = e.scan(input.as_bytes(), &ScanContext::default());
        assert_eq!(f.len(), 1);
        assert_eq!(&input[f[0].span.clone()], token);
        assert_eq!(f[0].layer, Layer::Decoded(crate::Encoding::Base64));
        assert_eq!(f[0].label, "ENCODED_TOKEN");
        assert_eq!(f[0].rule_id.as_str(), "own.token");
    }

    #[test]
    fn documented_examples_are_low_confidence() {
        let src = "version = 1\n[[rules]]\nid = \"ip\"\ncategory = \"ip\"\nseverity = \"low\"\npattern = '\\d+\\.\\d+\\.\\d+\\.\\d+'\n";
        let f = ParsedFile::parse(Origin::Builtin("t".into()), src).unwrap();
        let e = Engine::new(compile_rules(&[f]).unwrap(), [0; 32]);
        let f = e.scan(b"192.0.2.10 and 93.184.216.34", &ScanContext::default());
        assert_eq!(f[0].confidence, Confidence::Low);
        assert_eq!(f[1].confidence, Confidence::High);
    }

    #[test]
    fn entropy_only_where_nothing_else_matched() {
        let e = overlap_engine();
        let f = e.scan(
            b"tk_0123456789abcdef and x9Kq2LmP7vRt4ZbW8nYc3HdJ6sFg",
            &ScanContext::default(),
        );
        let ids: Vec<&str> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, ["own.token", "entropy.high-entropy-string"]);
        assert_eq!(f[1].confidence, Confidence::Low);
    }

    #[test]
    fn actions_follow_the_level() {
        let f = ParsedFile::parse(
            Origin::User("c".into()),
            "version = 1\n[levels]\nagent = \"strict\"\n",
        )
        .unwrap();
        let mut opts = EngineOptions::from_files(std::slice::from_ref(&f)).unwrap();
        opts.terms = vec!["nightingale".into()];
        opts.term_severity = Severity::Medium;
        let e = Engine::with_options(Vec::new(), [0; 32], opts);
        let cli = e.scan(b"nightingale", &ScanContext::default());
        assert_eq!(cli[0].action, Action::Redact); // balanced: medium/high → redact
        let relaxed = ScanContext {
            level: Some(Level::Relaxed),
            ..Default::default()
        };
        assert_eq!(e.scan(b"nightingale", &relaxed)[0].action, Action::Warn);
        let agent = ScanContext {
            client: Client::Agent("claude-code"),
            ..Default::default()
        };
        assert_eq!(e.level(&agent).0, Level::Strict);
    }

    #[test]
    fn value_hash_is_keyed_and_stable() {
        let a = engine(RULES);
        let b = Engine::new(a.rules.clone(), [8; 32]);
        assert_eq!(a.value_hash(b"x"), a.value_hash(b"x"));
        assert_ne!(a.value_hash(b"x"), b.value_hash(b"x"));
        assert_ne!(a.value_hash(b"x"), a.value_hash(b"y"));
    }
}
