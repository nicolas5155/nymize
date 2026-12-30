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

use crate::config::{Formatter, TermDef};
use crate::detect::kv::{KvDetector, plausible_value};
use crate::detect::terms::TermDetector;
use crate::detect::{Candidate, encoded, entropy, pem};
use crate::explain::{ExplainedFinding, Explanation, Reason, Suppressed};
use crate::finding::{Finding, ValueHash};
use crate::mask::{MaskedPreview, mask};
use crate::placeholder::{PlaceholderStore, render};
use crate::policy::{LevelPolicy, LevelSource, action};
use crate::rule::Rule;
use crate::safe::{SafeList, is_documented_example};
use crate::types::{
    Action, Client, Confidence, Format, Layer, Level, RuleId, RuleSource, Severity,
};
use crate::validate::shannon_entropy;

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
    pub terms: Vec<TermDef>,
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
    /// Replacement text per finding (same order as `findings`; `None` when
    /// the finding was kept). Contains only placeholders, kept context such
    /// as a public mail domain, and fixed texts of terms, never the value.
    pub replacements: Vec<Option<String>>,
}

impl Redacted {
    /// Number of findings that were replaced.
    pub fn replaced(&self) -> usize {
        self.findings.iter().filter(|f| f.action.replaces()).count()
    }
}

/// Keywords up to this length do not gate a rule: they occur on most lines
/// ("." for IPv4, ":" for IPv6) and only flood the keyword search, so the
/// rule runs on the whole input instead.
const WEAK_KEYWORD_LEN: usize = 1;

/// Compiled engine. Cheap to share; scanning takes `&self`.
#[derive(Debug, Clone)]
pub struct Engine {
    rules: Vec<Rule>,
    rule_index: HashMap<RuleId, usize>,
    /// Keyword automaton over all rules' keywords (ASCII case-insensitive).
    keywords: Option<AhoCorasick>,
    /// For each keyword pattern id, the rules that own it.
    keyword_rules: Vec<Vec<usize>>,
    /// Rules without keywords whose matches may span many lines: run on
    /// the whole input.
    always: Vec<usize>,
    /// Rules without keywords whose matches span few lines: run only on the
    /// lines where their combined regex matches.
    line_filter: Option<LineFilter>,
    /// HMAC state after absorbing the hash key, cloned for every value.
    mac: KeyedMac,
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
        let mut filtered = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            // Keywords this short ("." for IPv4, ":" for IPv6) occur on most
            // lines: they filter nothing and flood the keyword search.
            if r.keywords.iter().any(|k| k.len() <= WEAK_KEYWORD_LEN) {
                always.push(i);
                continue;
            }
            if r.keywords.is_empty() {
                if r.max_lines().is_some() {
                    filtered.push(i);
                } else {
                    always.push(i);
                }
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
                .kind(Some(aho_corasick::AhoCorasickKind::DFA))
                .build(&patterns)
                .expect("keyword automaton builds from plain strings")
        });
        let rule_index = rules
            .iter()
            .enumerate()
            .map(|(i, r)| (r.id.clone(), i))
            .collect();
        let line_filter = match filtered.len() {
            0 => None,
            // One rule: its own regex is as fast as the filter.
            1 => {
                always.extend(filtered);
                None
            }
            _ => Some(LineFilter::new(&rules, filtered)),
        };
        Engine {
            rules,
            rule_index,
            keywords,
            keyword_rules,
            always,
            line_filter,
            mac: KeyedMac(
                <Hmac<Sha256> as KeyInit>::new_from_slice(&hash_key)
                    .expect("HMAC accepts any key length"),
            ),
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
        if let Some(lf) = &self.line_filter {
            match lf.lines(input) {
                Some(windows) => {
                    if !windows.is_empty() {
                        for &i in &lf.rules {
                            scope[i] = Some(Scope::Lines(windows.clone()));
                        }
                    }
                }
                None => {
                    for &i in &lf.rules {
                        scope[i] = Some(Scope::Whole);
                    }
                }
            }
        }
        if let Some(ac) = &self.keywords {
            // The line of the current hit, and per rule the line of its last
            // hit: further hits on the same line add nothing. Short keywords
            // (".", ":", "ey") hit many times per line.
            let mut line = 0..0;
            let mut last_line = vec![usize::MAX; self.rules.len()];
            // The same per keyword: "key" may hit a line several times.
            let mut keyword_line = vec![usize::MAX; self.keyword_rules.len()];
            // Overlapping search so that every keyword is seen, even when one
            // keyword is a prefix of another ("sk-" vs "sk-ant-").
            for m in ac.find_overlapping_iter(input) {
                if !(line.start <= m.start() && m.end() <= line.end) {
                    line = line_window(input, m.start(), m.end(), 0);
                }
                let pid = m.pattern().as_usize();
                if keyword_line[pid] == line.start {
                    continue;
                }
                keyword_line[pid] = line.start;
                for &i in &self.keyword_rules[pid] {
                    let Some(n) = self.rules[i].max_lines() else {
                        scope[i] = Some(Scope::Whole);
                        continue;
                    };
                    if matches!(scope[i], Some(Scope::Whole)) || last_line[i] == line.start {
                        continue;
                    }
                    last_line[i] = line.start;
                    // A match touching the keyword's line spans at most n
                    // more lines; one extra line of context either way.
                    let window = widen(input, line.clone(), n + 1);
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
        let raw = self.detect(input, ctx, 0, None);
        let mut findings = self.resolve(input, raw, None);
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
        self.apply(input, self.scan(input, ctx), store)
    }

    /// Second half of [`Engine::redact`]: replaces `findings` (from
    /// [`Engine::scan`] on the same `input`) with placeholders. Scanning
    /// needs no store, so callers can scan pieces in parallel and apply them
    /// in order, which keeps placeholder numbering deterministic.
    pub fn apply(
        &self,
        input: &[u8],
        findings: Vec<Finding>,
        store: &mut dyn PlaceholderStore,
    ) -> Redacted {
        let mut output = Vec::with_capacity(input.len());
        let mut last = 0;
        let mut replacements = Vec::with_capacity(findings.len());
        for f in &findings {
            if !f.action.replaces() {
                replacements.push(None);
                continue;
            }
            output.extend_from_slice(&input[last..f.span.start]);
            last = f.span.end;
            if let Some(text) = self.fixed_text(f, input) {
                output.extend_from_slice(text.as_bytes());
                replacements.push(Some(text.to_owned()));
                continue;
            }
            let formatter = match f.layer {
                Layer::Decoded(_) => Formatter::Plain,
                _ => self
                    .rule(&f.rule_id)
                    .map_or(Formatter::Plain, |r| r.formatter),
            };
            let text = render(formatter, &f.label, &input[f.span.clone()], store);
            output.extend_from_slice(text.as_bytes());
            replacements.push(Some(text));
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
            replacements,
        }
    }

    /// The text the user set for the term `f` (a finding on `input`), used
    /// instead of a placeholder. It is not stored, so it cannot be restored.
    pub fn fixed_text(&self, f: &Finding, input: &[u8]) -> Option<&str> {
        match f.layer {
            Layer::Term => self.terms.as_ref()?.fixed(&input[f.span.clone()]),
            _ => None,
        }
    }

    /// Like [`Engine::scan`], with the evidence for each finding and every
    /// candidate that was dropped (for `nymize explain`).
    pub fn explain(&self, input: &[u8], ctx: &ScanContext) -> Explanation {
        let mut dropped = Vec::new();
        let raw = self.detect(input, ctx, 0, Some(&mut dropped));
        let found = self.resolve(input, raw, Some(&mut dropped));
        let (level, level_source) = self.level(ctx);
        let lower = input.to_ascii_lowercase();
        let findings = found
            .into_iter()
            .map(|mut f| {
                f.action = action(level, f.severity, f.confidence);
                let value = &input[f.span.clone()];
                let rule = self.rule(&f.rule_id);
                ExplainedFinding {
                    defined_at: rule.map(|r| r.defined_at.clone()),
                    keyword: rule.and_then(|r| {
                        r.keywords
                            .iter()
                            .find(|k| memchr::memmem::find(&lower, k.as_bytes()).is_some())
                            .cloned()
                    }),
                    entropy: (shannon_entropy(value) * 100.0).round() / 100.0,
                    min_entropy: rule.and_then(|r| r.min_entropy),
                    validator: rule
                        .map(|r| r.validator)
                        .filter(|v| *v != crate::config::Validator::None),
                    finding: f,
                }
            })
            .collect();
        dropped.sort_by_key(|s| (s.span.start, s.span.end));
        Explanation {
            level,
            level_source,
            findings,
            suppressed: dropped,
        }
    }

    /// Effective level for `ctx` and where it came from.
    pub fn level(&self, ctx: &ScanContext) -> (Level, LevelSource) {
        self.levels
            .resolve(ctx.level, ctx.client, ctx.path.as_deref())
    }

    /// Layers 1–4 on one buffer (recursing into decoded tokens).
    fn detect(
        &self,
        input: &[u8],
        ctx: &ScanContext,
        depth: usize,
        mut trace: Option<&mut Vec<Suppressed>>,
    ) -> Vec<Finding> {
        let mut findings = Vec::new();
        for (i, windows) in self.candidate_rules(input) {
            let rule = &self.rules[i];
            if let (Some(filter), Some(path)) = (&rule.paths, &ctx.path)
                && !filter.matches(path)
            {
                if let Some(t) = trace.as_deref_mut() {
                    for w in &windows {
                        for m in rule.find_all(&input[w.clone()]) {
                            let span = m.secret.start + w.start..m.secret.end + w.start;
                            t.push(suppressed(
                                input,
                                &rule.id,
                                Layer::KnownFormat,
                                span,
                                Reason::PathExcluded,
                            ));
                        }
                    }
                }
                continue;
            }
            for w in windows {
                let mut rejected = trace.is_some().then(Vec::new);
                let matches = rule.find_all_traced(&input[w.clone()], rejected.as_mut());
                if let (Some(t), Some(rej)) = (trace.as_deref_mut(), rejected) {
                    for (span, reason) in rej {
                        let span = span.start + w.start..span.end + w.start;
                        t.push(suppressed(
                            input,
                            &rule.id,
                            Layer::KnownFormat,
                            span,
                            reason,
                        ));
                    }
                }
                for m in matches {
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
        findings.retain(|f| match self.drop_reason(input, f, ctx) {
            None => true,
            Some(reason) => {
                if let Some(t) = trace.as_deref_mut() {
                    t.push(suppressed(
                        input,
                        &f.rule_id,
                        f.layer,
                        f.span.clone(),
                        reason,
                    ));
                }
                false
            }
        });

        // Decode-then-scan.
        if depth < MAX_DECODE_DEPTH {
            for d in encoded::find(input) {
                let covered = findings
                    .iter()
                    .any(|f| f.span.start <= d.span.start && f.span.end >= d.span.end);
                if covered {
                    continue;
                }
                let inner =
                    self.resolve(&d.bytes, self.detect(&d.bytes, ctx, depth + 1, None), None);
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
                match self.drop_reason(input, &f, ctx) {
                    None => findings.push(f),
                    Some(reason) => {
                        if let Some(t) = trace.as_deref_mut() {
                            t.push(suppressed(input, &f.rule_id, f.layer, f.span, reason));
                        }
                    }
                }
            }
        }
        findings
    }

    /// Why a candidate is dropped (safe list, placeholder-like value), or
    /// `None` to keep it.
    fn drop_reason(&self, input: &[u8], f: &Finding, ctx: &ScanContext) -> Option<Reason> {
        let value = &input[f.span.clone()];
        if let Some(which) = self
            .safe
            .check(f.rule_id.as_str(), value, ctx.path.as_deref())
        {
            return Some(Reason::SafeListed { which });
        }
        // Placeholders and references are never secrets (terms are literal).
        if f.layer != Layer::Term
            && !matches!(f.layer, Layer::Decoded(_))
            && !plausible_value(value)
        {
            return Some(Reason::NotAValue);
        }
        None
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
            // Filled in by `finish` for the findings that survive overlap
            // resolution (most candidates in dense input are merged away).
            preview: MaskedPreview::pending(),
            action: Action::Allow,
            value_hash: ValueHash([0; 32]),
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
        let mut f = self.candidate_finding(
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
        );
        self.finish(value, &mut f);
        f
    }

    /// Sets the preview and value hash of `f`, a finding on `input`.
    fn finish(&self, input: &[u8], f: &mut Finding) {
        let value = &input[f.span.clone()];
        f.preview = mask(value);
        f.value_hash = self.value_hash(value);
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
    fn resolve(
        &self,
        input: &[u8],
        mut findings: Vec<Finding>,
        mut trace: Option<&mut Vec<Suppressed>>,
    ) -> Vec<Finding> {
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
                if supersedes(&findings[a], &findings[b]) && !superseded[b] {
                    superseded[b] = true;
                    if let Some(t) = trace.as_deref_mut() {
                        let (by, f) = (&findings[a], &findings[b]);
                        let reason = Reason::Superseded {
                            by: by.rule_id.clone(),
                        };
                        t.push(suppressed(
                            input,
                            &f.rule_id,
                            f.layer,
                            f.span.clone(),
                            reason,
                        ));
                    }
                }
                if supersedes(&findings[b], &findings[a]) && !superseded[a] {
                    superseded[a] = true;
                    if let Some(t) = trace.as_deref_mut() {
                        let (by, f) = (&findings[b], &findings[a]);
                        let reason = Reason::Superseded {
                            by: by.rule_id.clone(),
                        };
                        t.push(suppressed(
                            input,
                            &f.rule_id,
                            f.layer,
                            f.span.clone(),
                            reason,
                        ));
                    }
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
        let flush = |group: &mut Vec<Finding>,
                     out: &mut Vec<Finding>,
                     trace: Option<&mut Vec<Suppressed>>| {
            if group.is_empty() {
                return;
            }
            let start = group.iter().map(|f| f.span.start).min().unwrap_or(0);
            let end = group.iter().map(|f| f.span.end).max().unwrap_or(0);
            let best_i = group
                .iter()
                .enumerate()
                .max_by_key(|(_, f)| self.rank(f))
                .map(|(i, _)| i)
                .expect("group is not empty");
            let mut best = group.swap_remove(best_i);
            if let Some(t) = trace {
                for f in group.iter() {
                    let reason = Reason::MergedInto {
                        rule: best.rule_id.clone(),
                    };
                    t.push(suppressed(
                        input,
                        &f.rule_id,
                        f.layer,
                        f.span.clone(),
                        reason,
                    ));
                }
            }
            group.clear();
            best.span = start..end;
            self.finish(input, &mut best);
            out.push(best);
        };
        for f in findings {
            if !group.is_empty() && f.span.start >= group_end {
                flush(&mut group, &mut out, trace.as_deref_mut());
            }
            group_end = if group.is_empty() {
                f.span.end
            } else {
                group_end.max(f.span.end)
            };
            group.push(f);
        }
        flush(&mut group, &mut out, trace);
        out
    }

    /// Keyed hash of a value (HMAC-SHA256 with the engine's hash key).
    pub fn value_hash(&self, value: &[u8]) -> ValueHash {
        let mut mac = self.mac.0.clone();
        mac.update(value);
        ValueHash(mac.finalize().into_bytes().into())
    }
}

/// Keyed HMAC state (its `Debug` shows nothing of the key).
#[derive(Clone)]
struct KeyedMac(Hmac<Sha256>);

impl std::fmt::Debug for KeyedMac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyedMac(..)")
    }
}

fn suppressed(
    input: &[u8],
    rule_id: &RuleId,
    layer: Layer,
    span: Range<usize>,
    reason: Reason,
) -> Suppressed {
    Suppressed {
        rule_id: rule_id.clone(),
        layer,
        preview: mask(&input[span.clone()]),
        span,
        reason,
    }
}

/// Pre-filter for keyword-less rules: one regex that is the union of their
/// patterns. Any match of one of the rules is a match of the union, so each
/// rule match lies on a line where the union matches (leftmost search never
/// skips past the start of a match on a later line); only those lines,
/// widened like keyword hits, are scanned with the rules' own regexes.
#[derive(Debug, Clone)]
struct LineFilter {
    rules: Vec<usize>,
    pattern: String,
    /// Most newlines in a match of any of the rules.
    max_lines: usize,
    /// `None` inside if the union does not compile (then the rules scan the
    /// whole input, as without the filter).
    regex: std::sync::OnceLock<Option<regex::bytes::Regex>>,
}

impl LineFilter {
    fn new(all: &[Rule], rules: Vec<usize>) -> LineFilter {
        let pattern = rules
            .iter()
            .map(|&i| format!("(?:{})", strip_group_names(all[i].regex.pattern())))
            .collect::<Vec<_>>()
            .join("|");
        let max_lines = rules
            .iter()
            .filter_map(|&i| all[i].max_lines())
            .max()
            .unwrap_or(0);
        LineFilter {
            rules,
            pattern,
            max_lines,
            regex: std::sync::OnceLock::new(),
        }
    }

    /// Disjoint, sorted windows to scan, or `None` to scan everything.
    fn lines(&self, input: &[u8]) -> Option<Vec<Range<usize>>> {
        let re = self
            .regex
            .get_or_init(|| {
                regex::bytes::RegexBuilder::new(&self.pattern)
                    .size_limit(64 << 20)
                    .build()
                    .ok()
            })
            .as_ref()?;
        // Only the lines matter, not the matches: find where the first
        // match ends (forward scan only), take its window, and continue
        // after the window. A match starting inside the window ends at most
        // `max_lines` lines later, which the window covers.
        let mut out: Vec<Range<usize>> = Vec::new();
        let mut pos = 0;
        while pos < input.len() {
            let Some(end) = re.shortest_match_at(input, pos) else {
                break;
            };
            let at = end.saturating_sub(1).max(pos);
            let w = line_window(input, at, at, self.max_lines + 1);
            pos = w.end.max(end) + 1;
            match out.last_mut() {
                Some(l) if w.start <= l.end => l.end = l.end.max(w.end),
                _ => out.push(w),
            }
        }
        Some(out)
    }
}

/// `pattern` with named groups made unnamed (`(?P<x>` → `(`), so several
/// patterns that reuse a name can be joined into one regex.
fn strip_group_names(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let b = pattern.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let end = (i + 2).min(b.len());
            out.push_str(&pattern[i..end]);
            i = end;
            continue;
        }
        let rest = &pattern[i..];
        let named = rest
            .strip_prefix("(?P<")
            .or_else(|| rest.strip_prefix("(?<"));
        if let Some(after) = named
            && let Some(close) = after.find('>')
        {
            out.push('(');
            i = pattern.len() - after.len() + close + 1;
            continue;
        }
        let c = rest.chars().next().expect("i is on a char boundary");
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// The lines holding `start..end`, widened by `extra` lines on each side.
fn line_window(input: &[u8], start: usize, end: usize, extra: usize) -> Range<usize> {
    let a = memchr::memrchr(b'\n', &input[..start]).map_or(0, |i| i + 1);
    let b = memchr::memchr(b'\n', &input[end..]).map_or(input.len(), |i| end + i);
    widen(input, a..b, extra)
}

/// `lines` (whole lines, without the final newline) widened by `extra`
/// lines on each side.
fn widen(input: &[u8], lines: Range<usize>, extra: usize) -> Range<usize> {
    let (mut a, mut b) = (lines.start, lines.end);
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
    fn explain_gives_evidence_and_drop_reasons() {
        let e = overlap_engine();
        let input = "key tk_0123456789abcdef end ab12cd34ef56";
        let x = e.explain(input.as_bytes(), &ScanContext::default());
        assert_eq!(x.findings.len(), 2);
        let tok = &x.findings[0];
        assert_eq!(tok.finding.rule_id.as_str(), "own.token");
        assert_eq!(tok.keyword.as_deref(), Some("tk_"));
        assert_eq!(tok.defined_at.as_deref(), Some("<builtin:t>:3:6"));
        assert!(tok.entropy > 3.0);
        let reasons: Vec<(&str, &Reason)> = x
            .suppressed
            .iter()
            .map(|s| (s.rule_id.as_str(), &s.reason))
            .collect();
        assert_eq!(
            reasons,
            [
                (
                    "other.token",
                    &Reason::Superseded {
                        by: RuleId::new("own.token")
                    }
                ),
                (
                    "low.word",
                    &Reason::MergedInto {
                        rule: RuleId::new("high.tail")
                    }
                ),
            ]
        );
        // Explain never exposes raw values.
        let json = serde_json::to_string(&x).unwrap();
        assert!(!json.contains("0123456789abcdef") && !json.contains("ab12cd34"));
        // Same findings as scan.
        let scanned = e.scan(input.as_bytes(), &ScanContext::default());
        let explained: Vec<Finding> = x.findings.into_iter().map(|f| f.finding).collect();
        assert_eq!(scanned, explained);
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
