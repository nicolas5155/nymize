//! Messages. Findings appear only as rule id, masked preview and severity.

use std::fmt::Write as _;

use nymize_core::Finding;

/// Findings listed in one message; the rest are counted.
const LIST_MAX: usize = 10;

/// 1-based line of a byte offset.
pub(crate) fn line_of(text: &[u8], offset: usize) -> usize {
    1 + text[..offset.min(text.len())]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
}

/// One finding per line: `  - <place><rule> <preview> (<severity>)`.
pub(crate) fn findings<'a>(items: impl IntoIterator<Item = (String, &'a Finding)>) -> String {
    let mut o = String::new();
    let mut n = 0;
    for (place, f) in items {
        n += 1;
        if n <= LIST_MAX {
            let _ = writeln!(
                o,
                "  - {place}{} {} ({})",
                f.rule_id,
                f.preview.as_str(),
                f.severity
            );
        }
    }
    if n > LIST_MAX {
        let _ = writeln!(o, "  - … and {} more", n - LIST_MAX);
    }
    o
}

/// Distinct placeholder labels, in order: `PASSWORD, EMAIL`.
pub(crate) fn labels<'a>(findings: impl IntoIterator<Item = &'a Finding>) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for f in findings {
        if !seen.contains(&f.label.as_str()) {
            seen.push(&f.label);
        }
    }
    seen.join(", ")
}

pub(crate) fn notes(notes: &[String]) -> String {
    notes
        .iter()
        .map(|n| format!("nymize: {n}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// At most `max` characters, marking a cut.
pub(crate) fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!(
            "{}\n[… {} more characters]",
            &s[..i],
            s[i..].chars().count()
        ),
        None => s.to_owned(),
    }
}

pub(crate) fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
