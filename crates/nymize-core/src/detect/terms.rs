//! User terms: literal values that are always hidden (internal names,
//! project code names, customer names…). Matched with Aho-Corasick, only at
//! word boundaries so "acme" does not hit inside "acmeic".

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

use super::Candidate;
use crate::types::{Category, Confidence, Layer, Severity};

pub const TERM_ID: &str = "term";

#[derive(Debug, Clone)]
pub struct TermDetector {
    ac: AhoCorasick,
    label: String,
    severity: Severity,
}

impl TermDetector {
    /// Returns `None` when there are no (non-empty) terms.
    pub fn new(
        terms: &[String],
        case_sensitive: bool,
        label: &str,
        severity: Severity,
    ) -> Option<Self> {
        let terms: Vec<&str> = terms
            .iter()
            .map(|t| t.trim())
            .filter(|t| !t.is_empty())
            .collect();
        if terms.is_empty() {
            return None;
        }
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(!case_sensitive)
            .match_kind(MatchKind::LeftmostLongest)
            .build(&terms)
            .ok()?;
        Some(TermDetector {
            ac,
            label: label.to_owned(),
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
                label: self.label.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(terms: &[&str], cs: bool, s: &str) -> Vec<String> {
        let terms: Vec<String> = terms.iter().map(|t| t.to_string()).collect();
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
    fn empty_terms_give_no_detector() {
        assert!(TermDetector::new(&[" ".into()], false, "TERM", Severity::High).is_none());
    }
}
