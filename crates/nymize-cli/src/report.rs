//! Masked reporting: text lines, JSON records, summaries. Only previews
//! (`MaskedPreview`) and placeholders are ever printed.

use std::collections::BTreeMap;

use nymize_core::{Action, Finding, Layer, LevelSource};
use serde::Serialize;

/// Byte offset → 1-based line and column (column in characters).
pub struct LineIndex<'a> {
    text: &'a [u8],
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    pub fn new(text: &'a [u8]) -> Self {
        let starts = std::iter::once(0)
            .chain(memchr_iter(text).map(|i| i + 1))
            .collect();
        LineIndex { text, starts }
    }

    pub fn locate(&self, offset: usize) -> (usize, usize) {
        let line = self.starts.partition_point(|&s| s <= offset).max(1);
        let start = self.starts[line - 1];
        let col = String::from_utf8_lossy(&self.text[start..offset.min(self.text.len())])
            .chars()
            .count()
            + 1;
        (line, col)
    }
}

fn memchr_iter(text: &[u8]) -> impl Iterator<Item = usize> + '_ {
    text.iter()
        .enumerate()
        .filter_map(|(i, &b)| (b == b'\n').then_some(i))
}

pub fn layer_name(l: Layer) -> String {
    match l {
        Layer::KnownFormat => "known-format".into(),
        Layer::KeyValue => "key-value".into(),
        Layer::FormatAware(f) => format!("format-aware({f})"),
        Layer::MultiLine => "multi-line".into(),
        Layer::Decoded(e) => format!("decoded({e})"),
        Layer::Entropy => "entropy".into(),
        Layer::Term => "term".into(),
    }
}

pub fn level_source(s: &LevelSource) -> String {
    match s {
        LevelSource::Flag => "--level".into(),
        LevelSource::Path(g) => format!("path rule {g:?}"),
        LevelSource::Client => "client setting".into(),
        LevelSource::Config => "config".into(),
        LevelSource::Default => "default".into(),
    }
}

/// Where a finding is: `line:col` when the text is at hand, `@offset` in
/// streams.
pub fn location(index: Option<&LineIndex>, f: &Finding) -> String {
    match index {
        Some(ix) => {
            let (l, c) = ix.locate(f.span.start);
            format!("{l}:{c}")
        }
        None => format!("@{}", f.span.start),
    }
}

/// One finding as a text line (no trailing newline).
pub fn finding_line(prefix: &str, loc: &str, f: &Finding) -> String {
    format!(
        "{prefix}{loc}: {:<6} {}/{} {} {}",
        f.action.as_str(),
        f.severity,
        f.confidence,
        f.rule_id,
        f.preview.as_str()
    )
}

/// JSON record of a finding.
#[derive(Serialize)]
pub struct JsonFinding<'a> {
    /// `replacement` is a term's fixed text: `unredact` cannot undo it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub fixed_text: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<&'a str>,
    pub rule_id: &'a str,
    pub source: &'a nymize_core::RuleSource,
    pub category: nymize_core::Category,
    pub severity: nymize_core::Severity,
    pub confidence: nymize_core::Confidence,
    pub action: Action,
    pub layer: String,
    pub start: usize,
    pub end: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub col: Option<usize>,
    pub preview: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement: Option<&'a str>,
}

impl<'a> JsonFinding<'a> {
    pub fn new(f: &'a Finding, index: Option<&LineIndex>, path: Option<&'a str>) -> Self {
        let (line, col) = match index.map(|ix| ix.locate(f.span.start)) {
            Some((l, c)) => (Some(l), Some(c)),
            None => (None, None),
        };
        JsonFinding {
            path,
            fixed_text: false,
            rule_id: f.rule_id.as_str(),
            source: &f.source,
            category: f.category,
            severity: f.severity,
            confidence: f.confidence,
            action: f.action,
            layer: layer_name(f.layer),
            start: f.span.start,
            end: f.span.end,
            line,
            col,
            preview: f.preview.as_str(),
            replacement: None,
        }
    }
}

/// Counts per action over a run.
#[derive(Debug, Default, Serialize)]
pub struct Tally {
    pub findings: u64,
    pub replaced: u64,
    pub by_action: BTreeMap<Action, u64>,
    #[serde(skip)]
    pub max: Option<Action>,
}

impl Tally {
    pub fn add(&mut self, f: &Finding) {
        self.findings += 1;
        if f.action.replaces() {
            self.replaced += 1;
        }
        *self.by_action.entry(f.action).or_default() += 1;
        self.max = self.max.max(Some(f.action));
    }

    pub fn max_action(&self) -> Action {
        self.max.unwrap_or(Action::Allow)
    }

    /// `1 block, 2 redact, 1 warn` (strongest first).
    pub fn breakdown(&self) -> String {
        self.by_action
            .iter()
            .rev()
            .map(|(a, n)| format!("{n} {a}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_and_column() {
        let t = "ab\nçd x\n\nz".as_bytes();
        let ix = LineIndex::new(t);
        assert_eq!(ix.locate(0), (1, 1));
        assert_eq!(ix.locate(3), (2, 1));
        // "çd " is 4 bytes, 3 characters.
        assert_eq!(ix.locate(7), (2, 4));
        assert_eq!(ix.locate(9), (3, 1));
        assert_eq!(ix.locate(10), (4, 1));
    }
}
