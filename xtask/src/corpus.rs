//! Test corpus: annotated templates (`⟦rule-id:VALUE⟧`) and negatives.

use std::ops::Range;
use std::path::{Path, PathBuf};

pub use redact_core::testgen::{Expected, instantiate};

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
    fn repository_corpus_loads() {
        let cases = load(&crate::root().join("testdata"), 0..2).unwrap();
        assert!(cases.iter().any(|c| c.negative));
        assert!(cases.iter().any(|c| !c.expected.is_empty()));
    }
}
