//! Test corpus: annotated templates (`⟦rule-id:VALUE⟧`) and negatives.

use std::ops::Range;
use std::path::{Path, PathBuf};

use redact_core::testgen::{Gen, expand};

const OPEN: char = '⟦';
const CLOSE: char = '⟧';

/// One expected sensitive span.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub rule: String,
    pub span: Range<usize>,
}

/// One concrete test document.
#[derive(Debug, Clone)]
pub struct Case {
    /// Path relative to `testdata/`, plus `#seed`.
    pub name: String,
    pub text: String,
    pub expected: Vec<Expected>,
    pub negative: bool,
}

/// All `.txt` files under `dir`, sorted.
pub fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(files(&p));
        } else if p.extension().is_some_and(|x| x == "txt") {
            out.push(p);
        }
    }
    out.sort();
    out
}

/// Expands generators, then strips `⟦rule:…⟧` markers recording spans.
pub fn instantiate(template: &str, seed: u64) -> Result<(String, Vec<Expected>), String> {
    let expanded = expand(template, &mut Gen::new(seed)).map_err(|e| e.to_string())?;
    let mut text = String::with_capacity(expanded.len());
    let mut expected = Vec::new();
    let mut rest = expanded.as_str();
    while let Some(open) = rest.find(OPEN) {
        text.push_str(&rest[..open]);
        let after = &rest[open + OPEN.len_utf8()..];
        let colon = after
            .find(':')
            .ok_or_else(|| "marker without ':'".to_string())?;
        let close = after
            .find(CLOSE)
            .ok_or_else(|| "unclosed marker".to_string())?;
        if close < colon {
            return Err("marker without rule id".into());
        }
        let rule = after[..colon].to_string();
        let value = &after[colon + 1..close];
        if value.contains(OPEN) {
            return Err("nested markers are not supported".into());
        }
        let start = text.len();
        text.push_str(value);
        expected.push(Expected {
            rule,
            span: start..text.len(),
        });
        rest = &after[close + CLOSE.len_utf8()..];
    }
    if rest.contains(CLOSE) {
        return Err("stray closing marker".into());
    }
    text.push_str(rest);
    Ok((text, expected))
}

/// Loads every template (for each seed) and every negative file.
pub fn load(testdata: &Path, seeds: Range<u64>) -> Result<Vec<Case>, String> {
    let mut cases = Vec::new();
    for (sub, negative) in [("templates", false), ("negatives", true)] {
        let dir = testdata.join(sub);
        for path in files(&dir) {
            let rel = path
                .strip_prefix(testdata)
                .unwrap_or(&path)
                .display()
                .to_string();
            let src = std::fs::read_to_string(&path).map_err(|e| format!("{rel}: {e}"))?;
            // Negatives have no generators, so one seed is enough.
            let seeds = if negative { 0..1 } else { seeds.clone() };
            for seed in seeds {
                let (text, expected) =
                    instantiate(&src, seed).map_err(|e| format!("{rel}: {e}"))?;
                if negative && !expected.is_empty() {
                    return Err(format!("{rel}: negatives must not contain markers"));
                }
                cases.push(Case {
                    name: format!("{rel}#{seed}"),
                    text,
                    expected,
                    negative,
                });
            }
        }
    }
    Ok(cases)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_become_spans() {
        let (t, e) = instantiate("a ⟦x.y:K{{gen:digits3}}⟧ b ⟦z:Q⟧", 1).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(&t[e[0].span.clone()][..1], "K");
        assert_eq!(e[0].span.len(), 4);
        assert_eq!(e[0].rule, "x.y");
        assert_eq!(&t[e[1].span.clone()], "Q");
        assert!(!t.contains('⟦'));
    }

    #[test]
    fn bad_markers() {
        assert!(instantiate("⟦x", 0).is_err());
        assert!(instantiate("⟦x⟧", 0).is_err());
        assert!(instantiate("a⟧", 0).is_err());
    }

    #[test]
    fn repository_corpus_loads() {
        let cases = load(&crate::root().join("testdata"), 0..2).unwrap();
        assert!(cases.iter().any(|c| c.negative));
        assert!(cases.iter().any(|c| !c.expected.is_empty()));
    }
}
