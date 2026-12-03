//! Decode-then-scan: finds base64, percent-encoded and hex tokens and
//! decodes them. The engine scans the decoded text; any finding there marks
//! the whole original encoded token.

use std::ops::Range;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, general_purpose};
use regex::bytes::Regex;

use crate::types::Encoding;

/// Largest token that is decoded (bytes).
pub const MAX_TOKEN: usize = 64 * 1024;

static B64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)[A-Za-z0-9+/_\-]{16,}={0,2}").expect("base64 token regex"));
static HEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u)\b(?:[0-9a-fA-F]{2}){16,}\b").expect("hex token regex"));
static PCT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)(?:[A-Za-z0-9._~+\-]|%[0-9A-Fa-f]{2}){12,}").expect("percent token regex")
});

const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const STD: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, LENIENT);
const URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, LENIENT);

/// An encoded token and its decoded bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub span: Range<usize>,
    pub encoding: Encoding,
    pub bytes: Vec<u8>,
}

/// Decoded text must be mostly printable to be worth scanning.
fn printable(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let total = s.chars().count();
    let ok = s
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .count();
    total >= 6 && ok * 10 >= total * 9
}

fn decode_b64(tok: &[u8]) -> Option<Vec<u8>> {
    let url = tok.iter().any(|&b| b == b'-' || b == b'_');
    let std = tok.iter().any(|&b| b == b'+' || b == b'/');
    if url && std {
        return None;
    }
    let engine = if url { URL } else { STD };
    // Plain words and identifiers decode to garbage; require some mix.
    let has_digit_or_upper = tok
        .iter()
        .any(|b| b.is_ascii_digit() || b.is_ascii_uppercase());
    let has_lower = tok.iter().any(u8::is_ascii_lowercase);
    if !(has_digit_or_upper && has_lower) {
        return None;
    }
    engine.decode(tok).ok().or_else(|| {
        // Not a multiple of 4 (e.g. JWT parts): try without the tail.
        let n = tok.len() - tok.len() % 4;
        general_purpose::STANDARD_NO_PAD.decode(&tok[..n]).ok()
    })
}

fn decode_hex(tok: &[u8]) -> Option<Vec<u8>> {
    tok.chunks(2)
        .map(|p| {
            let s = std::str::from_utf8(p).ok()?;
            u8::from_str_radix(s, 16).ok()
        })
        .collect()
}

fn decode_pct(tok: &[u8]) -> Option<Vec<u8>> {
    if tok.iter().filter(|&&b| b == b'%').count() < 2 {
        return None;
    }
    let mut out = Vec::with_capacity(tok.len());
    let mut i = 0;
    while i < tok.len() {
        match tok[i] {
            b'%' if i + 2 < tok.len() => {
                let h = std::str::from_utf8(&tok[i + 1..i + 3]).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Finds decodable tokens in `input` whose decoded form is printable text.
/// Hex is tried before base64 (a hex string is also valid base64).
pub fn find(input: &[u8]) -> Vec<Decoded> {
    let mut out: Vec<Decoded> = Vec::new();
    let mut taken: Vec<Range<usize>> = Vec::new();
    let mut push = |span: Range<usize>, encoding: Encoding, bytes: Option<Vec<u8>>| {
        if span.len() > MAX_TOKEN
            || taken
                .iter()
                .any(|t| t.start < span.end && span.start < t.end)
        {
            return;
        }
        if let Some(bytes) = bytes.filter(|b| printable(b)) {
            taken.push(span.clone());
            out.push(Decoded {
                span,
                encoding,
                bytes,
            });
        }
    };
    for m in HEX.find_iter(input) {
        push(m.range(), Encoding::Hex, decode_hex(m.as_bytes()));
    }
    if memchr::memchr(b'%', input).is_some() {
        for m in PCT.find_iter(input) {
            push(m.range(), Encoding::Percent, decode_pct(m.as_bytes()));
        }
    }
    for m in B64.find_iter(input) {
        push(m.range(), Encoding::Base64, decode_b64(m.as_bytes()));
    }
    out.sort_by_key(|d| d.span.start);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(s: &str) -> String {
        general_purpose::STANDARD.encode(s)
    }

    #[test]
    fn base64_tokens_decode() {
        let input = format!("data: {} end", enc("password=hunter2-xyz"));
        let d = find(input.as_bytes());
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].encoding, Encoding::Base64);
        assert_eq!(d[0].bytes, b"password=hunter2-xyz");
        assert_eq!(&input[d[0].span.clone()], enc("password=hunter2-xyz"));
    }

    #[test]
    fn hex_and_percent() {
        let hex: String = "token=abc123xyz789"
            .bytes()
            .map(|b| format!("{b:02x}"))
            .collect();
        let d = find(hex.as_bytes());
        assert_eq!(d[0].encoding, Encoding::Hex);
        assert_eq!(d[0].bytes, b"token=abc123xyz789");
        let d = find(b"q=%7B%22password%22%3A%22s3cret%22%7D");
        assert_eq!(d[0].encoding, Encoding::Percent);
        assert_eq!(d[0].bytes, br#"{"password":"s3cret"}"#);
    }

    #[test]
    fn binary_and_plain_words_are_skipped() {
        // Random bytes, plain identifiers, hashes.
        assert!(find(b"AAAAAAAAAAAAAAAAAAAAAAAA").is_empty());
        assert!(find(b"some_long_identifier_name_here").is_empty());
        assert!(
            find(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").is_empty()
        );
    }
}
