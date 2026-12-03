//! Entropy layer: long random-looking tokens not covered by any other
//! layer. Always low confidence (so `balanced` only warns).

use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::Candidate;
use crate::types::{Category, Confidence, Layer, Severity};
use crate::validate::shannon_entropy;

pub const ENTROPY_ID: &str = "entropy.high-entropy-string";

/// Base64/hex-like token; `=` only as trailing padding, so `key=value`
/// is split at the `=`.
static TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)[A-Za-z0-9+/_\-]{20,}={0,2}").expect("entropy token regex"));
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i-u)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        .expect("uuid regex")
});

/// Context words just before a token that mark it as a hash / digest / id.
const HASH_CONTEXT: &[&[u8]] = &[
    b"sha1",
    b"sha256",
    b"sha384",
    b"sha512",
    b"md5",
    b"commit",
    b"digest",
    b"integrity",
    b"hash",
    b"checksum",
    b"base64,",
    b"etag",
    b"revision",
    b"rev",
    b"blob",
    b"tree",
];

fn preceded_by_hash_context(input: &[u8], start: usize) -> bool {
    let from = start.saturating_sub(24);
    let before = input[from..start].to_ascii_lowercase();
    HASH_CONTEXT
        .iter()
        .any(|w| memchr::memmem::find(&before, w).is_some())
}

/// Reports tokens with high entropy that are not in `covered`.
pub fn detect(input: &[u8], covered: &[Range<usize>], out: &mut Vec<Candidate>) {
    for m in TOKEN.find_iter(input) {
        let tok = m.as_bytes();
        let span = m.range();
        if covered
            .iter()
            .any(|c| c.start < span.end && span.start < c.end)
        {
            continue;
        }
        let hex = tok.iter().all(u8::is_ascii_hexdigit);
        let (min_len, min_entropy) = if hex { (32, 3.0) } else { (20, 4.0) };
        if tok.len() < min_len || shannon_entropy(tok) < min_entropy {
            continue;
        }
        // Mixed classes: a real key has digits and letters.
        let digits = tok.iter().any(u8::is_ascii_digit);
        let letters = tok.iter().any(u8::is_ascii_alphabetic);
        if !(digits && letters) {
            continue;
        }
        if UUID.is_match(tok) || preceded_by_hash_context(input, span.start) {
            continue;
        }
        // Paths and dotted/underscored identifiers are not secrets.
        if tok.contains(&b'/') && tok.split(|&b| b == b'/').filter(|p| !p.is_empty()).count() > 2 {
            continue;
        }
        // Common hash lengths of pure hex are almost always digests.
        if hex && matches!(tok.len(), 32 | 40 | 56 | 64 | 96 | 128) {
            continue;
        }
        out.push(Candidate {
            detector: ENTROPY_ID,
            category: Category::Generic,
            severity: Severity::Medium,
            confidence: Confidence::Low,
            layer: Layer::Entropy,
            span,
            label: "SECRET".into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(s: &str) -> Vec<String> {
        let mut out = Vec::new();
        detect(s.as_bytes(), &[], &mut out);
        out.into_iter().map(|c| s[c.span].to_string()).collect()
    }

    #[test]
    fn random_tokens_are_low_confidence_findings() {
        let tok = "x9Kq2LmP7vRt4ZbW8nYc3HdJ6sFg";
        assert_eq!(run(&format!("key {tok} end")), [tok]);
    }

    #[test]
    fn hashes_uuids_and_words_are_skipped() {
        for s in [
            "commit 3f8a6c2d9e1b47f0a5c3d2e1f0a9b8c7d6e5f4a3",
            "550e8400-e29b-41d4-a716-446655440000",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "integrity sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ",
            "some_really_long_identifier_name",
            "src/components/widgets/FancyButton2",
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ",
        ] {
            assert!(run(s).is_empty(), "{s}");
        }
    }

    #[test]
    fn covered_spans_are_skipped() {
        let s = "x9Kq2LmP7vRt4ZbW8nYc3HdJ6sFg";
        let mut out = Vec::new();
        let covered = [0..5, 100..101];
        detect(s.as_bytes(), &covered, &mut out);
        assert!(out.is_empty());
    }
}
