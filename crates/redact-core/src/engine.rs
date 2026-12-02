//! The detection engine. Step 4: known-format rules with a shared keyword
//! pre-check. Later layers (PEM, key/value, format-aware, decode, entropy,
//! safe lists, overlap resolution, policy) are added in later steps.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::finding::{Finding, ValueHash};
use crate::mask::mask;
use crate::rule::Rule;
use crate::types::{Action, Client, Format, Layer, Level};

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

/// Compiled engine. Cheap to share; scanning takes `&self`.
#[derive(Debug, Clone)]
pub struct Engine {
    rules: Vec<Rule>,
    /// Keyword automaton over all rules' keywords (ASCII case-insensitive).
    keywords: Option<AhoCorasick>,
    /// For each keyword pattern id, the rules that own it.
    keyword_rules: Vec<Vec<usize>>,
    /// Rules without keywords: always run.
    always: Vec<usize>,
    hash_key: [u8; 32],
}

impl Engine {
    /// Builds an engine over compiled `rules`. `hash_key` keys the
    /// [`ValueHash`] of findings (the vault/project key in real use).
    pub fn new(rules: Vec<Rule>, hash_key: [u8; 32]) -> Engine {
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
        Engine {
            rules,
            keywords,
            keyword_rules,
            always,
            hash_key,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Indices of rules whose keyword pre-check passes on `input`.
    fn candidate_rules(&self, input: &[u8]) -> Vec<usize> {
        let mut selected = vec![false; self.rules.len()];
        for &i in &self.always {
            selected[i] = true;
        }
        if let Some(ac) = &self.keywords {
            // Overlapping search so that every keyword is seen, even when one
            // keyword is a prefix of another ("sk-" vs "sk-ant-").
            for m in ac.find_overlapping_iter(input) {
                for &i in &self.keyword_rules[m.pattern().as_usize()] {
                    selected[i] = true;
                }
            }
        }
        selected
            .iter()
            .enumerate()
            .filter_map(|(i, &s)| s.then_some(i))
            .collect()
    }

    /// Scans `input` and returns findings sorted by position.
    pub fn scan(&self, input: &[u8], ctx: &ScanContext) -> Vec<Finding> {
        let mut findings = Vec::new();
        for i in self.candidate_rules(input) {
            let rule = &self.rules[i];
            if let (Some(filter), Some(path)) = (&rule.paths, &ctx.path)
                && !filter.matches(path)
            {
                continue;
            }
            for m in rule.find_all(input) {
                let value = &input[m.secret.clone()];
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    source: rule.source.clone(),
                    category: rule.category,
                    severity: rule.severity,
                    confidence: m.confidence,
                    layer: Layer::KnownFormat,
                    span: m.secret,
                    preview: mask(value),
                    action: Action::Allow,
                    value_hash: self.value_hash(value),
                });
            }
        }
        findings.sort_by(|a, b| {
            (
                a.span.start,
                std::cmp::Reverse(a.span.end),
                std::cmp::Reverse(a.severity),
            )
                .cmp(&(
                    b.span.start,
                    std::cmp::Reverse(b.span.end),
                    std::cmp::Reverse(b.severity),
                ))
        });
        findings
    }

    /// Keyed hash of a value (HMAC-SHA256 with the engine's hash key).
    pub fn value_hash(&self, value: &[u8]) -> ValueHash {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.hash_key)
            .expect("HMAC accepts any key length");
        mac.update(value);
        ValueHash(mac.finalize().into_bytes().into())
    }
}

#[cfg(test)]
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
        assert_eq!(e.candidate_rules(b"nothing here"), vec![1]);
        assert_eq!(e.candidate_rules(b"has TOK_ here"), vec![0, 1]);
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
    fn value_hash_is_keyed_and_stable() {
        let a = engine(RULES);
        let b = Engine::new(a.rules.clone(), [8; 32]);
        assert_eq!(a.value_hash(b"x"), a.value_hash(b"x"));
        assert_ne!(a.value_hash(b"x"), b.value_hash(b"x"));
        assert_ne!(a.value_hash(b"x"), a.value_hash(b"y"));
    }
}
