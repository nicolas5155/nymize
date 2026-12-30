//! User terms: literal values that are always hidden (internal names,
//! project code names, customer names…). Matched with Aho-Corasick, only at
//! word boundaries so "acme" does not hit inside "acmeic".

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

use super::Candidate;
use crate::config::TermDef;
use crate::types::{Category, Confidence, Layer, Severity};

pub const TERM_ID: &str = "term";

#[derive(Debug, Clone)]
pub struct TermDetector {
    ac: AhoCorasick,
    /// Label per pattern.
    labels: Vec<String>,
    /// Fixed texts by value (lowercase unless case-sensitive).
    fixed: HashMap<Vec<u8>, String>,
    case_sensitive: bool,
    severity: Severity,
}

impl TermDetector {
    /// Returns `None` when there are no (non-empty) terms. `label` is for
    /// terms without their own. For a value listed more than once, an entry
    /// with a label or a fixed text wins over a plain one, and a later one
    /// over an earlier one.
    pub fn new(
        terms: &[TermDef],
        case_sensitive: bool,
        label: &str,
        severity: Severity,
    ) -> Option<Self> {
        // The first of equal patterns matches.
        let own = |t: &&TermDef| t.label().is_some() || t.replace().is_some();
        let ordered: Vec<&TermDef> = (terms.iter().rev().filter(own))
            .chain(terms.iter().filter(|t| !own(t)))
            .collect();
        let mut texts: HashMap<Vec<u8>, Option<&str>> = HashMap::new();
        for t in &ordered {
            texts
                .entry(key(t.value().trim().as_bytes(), case_sensitive))
                .or_insert(t.replace());
        }
        let fixed = texts
            .into_iter()
            .filter_map(|(k, r)| Some((k, r?.to_owned())))
            .collect();
        let (values, labels): (Vec<&str>, Vec<String>) = ordered
            .iter()
            .map(|t| (t.value().trim(), t.label().unwrap_or(label).to_owned()))
            .filter(|(v, _)| !v.is_empty())
            .unzip();
        if values.is_empty() {
            return None;
        }
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(!case_sensitive)
            .match_kind(MatchKind::LeftmostLongest)
            .build(&values)
            .ok()?;
        Some(TermDetector {
            ac,
            labels,
            fixed,
            case_sensitive,
            severity,
        })
    }

    /// The fixed text for `value`, a whole term.
    pub fn fixed(&self, value: &[u8]) -> Option<&str> {
        if self.fixed.is_empty() {
            return None;
        }
        self.fixed
            .get(&key(value, self.case_sensitive))
            .map(String::as_str)
    }

    pub fn detect(&self, input: &[u8], out: &mut Vec<Candidate>) {
        for m in self.ac.find_iter(input) {
            let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
            let before_ok =
                m.start() == 0 || !word(input[m.start() - 1]) || !word(input[m.start()]);
            let after_ok =
                m.end() == input.len() || !word(input[m.end()]) || !word(input[m.end() - 1]);
            if !(before_ok && after_ok) {
                continue;
            }
            out.push(Candidate {
                detector: TERM_ID,
                category: Category::Term,
                severity: self.severity,
                confidence: Confidence::High,
                layer: Layer::Term,
                span: m.range(),
                label: self.labels[m.pattern().as_usize()].clone(),
            });
        }
    }
}

fn key(value: &[u8], case_sensitive: bool) -> Vec<u8> {
    if case_sensitive {
        value.to_vec()
    } else {
        value.to_ascii_lowercase()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(terms: &[&str], cs: bool, s: &str) -> Vec<String> {
        let terms: Vec<TermDef> = terms.iter().map(|t| (*t).into()).collect();
        let d = TermDetector::new(&terms, cs, "TERM", Severity::High).unwrap();
        let mut out = Vec::new();
        d.detect(s.as_bytes(), &mut out);
        out.into_iter().map(|c| s[c.span].to_string()).collect()
    }

    #[test]
    fn whole_words_case_insensitive() {
        assert_eq!(
            run(
                &["Project Nightingale", "acme"],
                false,
                "project nightingale ships; ACME, acmeic"
            ),
            ["project nightingale", "ACME"]
        );
    }

    #[test]
    fn case_sensitive_and_punctuated_terms() {
        assert_eq!(
            run(&["acme-billing"], true, "acme-billing ACME-BILLING"),
            ["acme-billing"]
        );
        assert_eq!(run(&["-x-"], false, "a-x-b"), ["-x-"]);
    }

    #[test]
    fn names_win_over_plain_and_later_over_earlier() {
        let named = |value: &str, label: &str| {
            TermDef::Named(crate::NamedTerm {
                value: value.into(),
                label: Some(label.into()),
                replace: None,
            })
        };
        let terms = [
            "larkspur".into(),
            named("Larkspur", "OLD"),
            named("larkspur", "NEW"),
            "LARKSPUR".into(),
            "acme".into(),
        ];
        let d = TermDetector::new(&terms, false, "TERM", Severity::High).unwrap();
        let mut out = Vec::new();
        d.detect(b"Larkspur acme", &mut out);
        let labels: Vec<&str> = out.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, ["NEW", "TERM"]);
        assert_eq!(d.fixed(b"larkspur"), None);

        // Fixed texts follow the same order.
        let text = TermDef::Named(crate::NamedTerm {
            value: "Larkspur".into(),
            label: None,
            replace: Some("it".into()),
        });
        let fixed = |terms: &[TermDef], cs: bool, v: &[u8]| {
            let d = TermDetector::new(terms, cs, "TERM", Severity::High).unwrap();
            d.fixed(v).map(str::to_owned)
        };
        let later = [named("larkspur", "OLD"), text.clone(), "larkspur".into()];
        assert_eq!(fixed(&later, false, b"LARKSPUR").as_deref(), Some("it"));
        let earlier = [text.clone(), named("larkspur", "NEW")];
        assert_eq!(fixed(&earlier, false, b"larkspur"), None);
        assert_eq!(fixed(&[text], true, b"larkspur"), None);
    }

    #[test]
    fn empty_terms_give_no_detector() {
        assert!(TermDetector::new(&[" ".into()], false, "TERM", Severity::High).is_none());
    }
}
