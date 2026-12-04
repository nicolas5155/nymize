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

/// Base64 tokens are what `(?-u)[A-Za-z0-9+/_\-]{16,}={0,2}` matches; see
/// [`b64_tokens`].
const MIN_B64: usize = 16;

/// Bytes of the base64 and base64url alphabets.
const B64_BYTE: [bool; 256] = {
    let mut t = [false; 256];
    let mut b = 0;
    while b < 256 {
        let c = b as u8;
        t[b] = c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'_' | b'-');
        b += 1;
    }
    t
};

/// Base64 token candidates: maximal runs of at least [`MIN_B64`] alphabet
/// bytes, plus up to two `=`. These are exactly the leftmost-first matches
/// of the regex above, found in one forward pass (the regex engine also
/// scans each match backwards to find its start).
fn b64_tokens(input: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        if !B64_BYTE[input[i] as usize] {
            i += 1;
            continue;
        }
        let start = i;
        while i < input.len() && B64_BYTE[input[i] as usize] {
            i += 1;
        }
        if i - start >= MIN_B64 {
            let pad = input[i..]
                .iter()
                .take(2)
                .take_while(|&&b| b == b'=')
                .count();
            i += pad;
            out.push(start..i);
        }
    }
    out
}
/// Hex tokens: whole words of 32+ hex digits, even length. Hex digits are
/// in the base64 alphabet, so every such word lies inside a base64 token;
/// [`hex_words`] picks them out, which saves a pass over the input.
const MIN_HEX: usize = 32;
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

/// Words of at least [`MIN_HEX`] hex digits and even length in a base64
/// token. Word boundaries are as in `(?-u)\b`: the token's ends border bytes
/// outside the base64 alphabet, which are not word bytes, and inside it
/// `+`, `/`, `-` and `=` are not word bytes either.
fn hex_words(tok: &[u8]) -> impl Iterator<Item = Range<usize>> + '_ {
    tok.split(|&b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .scan(0, |pos, word| {
            let start = *pos;
            *pos += word.len() + 1;
            Some(start..start + word.len())
        })
        .filter(move |w| {
            w.len() >= MIN_HEX
                && w.len() % 2 == 0
                && tok[w.clone()].iter().all(u8::is_ascii_hexdigit)
        })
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
    let tokens = b64_tokens(input);
    for t in &tokens {
        for w in hex_words(&input[t.clone()]) {
            let span = t.start + w.start..t.start + w.end;
            push(span.clone(), Encoding::Hex, decode_hex(&input[span]));
        }
    }
    if memchr::memchr(b'%', input).is_some() {
        for m in PCT.find_iter(input) {
            push(m.range(), Encoding::Percent, decode_pct(m.as_bytes()));
        }
    }
    for t in tokens {
        let bytes = decode_b64(&input[t.clone()]);
        push(t, Encoding::Base64, bytes);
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

    fn hex_spans(input: &[u8]) -> Vec<Range<usize>> {
        b64_tokens(input)
            .into_iter()
            .flat_map(|t| {
                hex_words(&input[t.clone()]).map(move |w| t.start + w.start..t.start + w.end)
            })
            .collect()
    }

    #[test]
    fn b64_tokens_match_the_regex() {
        let re = Regex::new(r"(?-u)[A-Za-z0-9+/_\-]{16,}={0,2}").unwrap();
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let alphabet: &[u8] = b"aZ09+/_-=== .:\xc3\xa9\n";
        let mut n = 0;
        for round in 0..3000 {
            let len = 10 + round % 150;
            let mut c = Vec::with_capacity(len);
            for _ in 0..len {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let i = (x >> 33) as usize;
                // Mostly alphabet bytes (7 in 8) so that long runs occur.
                c.push(if i.is_multiple_of(8) {
                    alphabet[i / 8 % alphabet.len()]
                } else {
                    alphabet[i / 8 % 8]
                });
            }
            let want: Vec<_> = re.find_iter(&c).map(|m| m.range()).collect();
            assert_eq!(b64_tokens(&c), want, "{:?}", String::from_utf8_lossy(&c));
            n += want.len();
        }
        assert!(n > 1000, "too few tokens to compare: {n}");
    }

    #[test]
    fn hex_words_match_the_hex_regex() {
        let old = Regex::new(r"(?-u)\b(?:[0-9a-fA-F]{2}){16,}\b").unwrap();
        let h32 = "0123456789abcdef".repeat(2);
        let cases = [
            h32.clone(),
            format!("{h32}0"),
            format!("{h32}00"),
            format!("x{h32}"),
            format!("_{h32}"),
            format!("{h32}_"),
            format!("{h32}g"),
            format!("a/{h32}/b"),
            format!("{h32}+{h32}-{h32}="),
            format!("{h32}=={h32}"),
            format!("ok {h32}, and \u{e9}{h32}\u{e9} end"),
            format!("key={h32}{h32}\n{h32}AB"),
            "ab".repeat(15),
        ];
        for c in &cases {
            let want: Vec<_> = old.find_iter(c.as_bytes()).map(|m| m.range()).collect();
            let got = hex_spans(c.as_bytes());
            assert_eq!(got, want, "{c:?}");
        }
        // Random strings over an alphabet that hits every boundary case.
        let alphabet: &[u8] = b"0123456789abcdefABCDEF______gz+/=- .\xc3\xa9";
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut hits = 0;
        for _ in 0..3000 {
            let len = 20 + (x % 200) as usize;
            let mut c = Vec::with_capacity(len);
            for _ in 0..len {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                // Mostly hex digits (15 in 16) so that long hex words occur.
                let i = (x >> 33) as usize;
                c.push(if i.is_multiple_of(16) {
                    alphabet[i / 4 % alphabet.len()]
                } else {
                    alphabet[i / 4 % 22]
                });
            }
            let want: Vec<_> = old.find_iter(&c).map(|m| m.range()).collect();
            let got = hex_spans(&c);
            assert_eq!(got, want, "{:?}", String::from_utf8_lossy(&c));
            hits += want.len();
        }
        assert!(hits > 500, "too few hex words to compare: {hits}");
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
