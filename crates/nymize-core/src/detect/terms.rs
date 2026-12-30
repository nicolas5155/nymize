//! User terms: literal values that are always hidden (internal names,
//! project code names, customer names…). Matched with Aho-Corasick, only at
//! word boundaries so "acme" does not hit inside "acmeic".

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
    severity: Severity,
}

impl TermDetector {
    /// Returns `None` when there are no (non-empty) terms. `label` is for
    /// terms without their own. For a value listed more than once, a named
    /// entry wins over a plain one, and a later name over an earlier one.
    pub fn new(
        terms: &[TermDef],
        case_sensitive: bool,
        label: &str,
        severity: Severity,
    ) -> Option<Self> {
        // The first of equal patterns matches.
        let named = terms.iter().rev().filter(|t| t.label().is_some());
        let plain = terms.iter().filter(|t| t.label().is_none());
        let (values, labels): (Vec<&str>, Vec<String>) = named
            .chain(plain)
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
            severity,
        })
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
                label: label.into(),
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
    }

    #[test]
    fn empty_terms_give_no_detector() {
        assert!(TermDetector::new(&[" ".into()], false, "TERM", Severity::High).is_none());
    }
}
