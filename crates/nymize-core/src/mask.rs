//! Masked previews: the only form in which a detected value may ever be shown.
//!
//! A [`MaskedPreview`] can only be built by [`mask`], which reveals at most a
//! quarter of the characters (and nothing for values shorter than 16 chars).

use std::fmt;

use serde::{Serialize, Serializer};

const ELLIPSIS: char = '…';
const HIDDEN: &str = "••••";

/// A display-safe stand-in for a sensitive value, e.g. `sk-pr…4bc` or `••••(8)`.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct MaskedPreview(String);

impl MaskedPreview {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// An empty preview, for a finding whose preview is set later.
    pub(crate) fn pending() -> MaskedPreview {
        MaskedPreview(String::new())
    }
}

impl fmt::Display for MaskedPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for MaskedPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MaskedPreview({:?})", self.0)
    }
}

impl Serialize for MaskedPreview {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

/// Builds a masked preview of `value` (bytes; invalid UTF-8 is replaced).
///
/// - ≥ 32 chars: first 5 + `…` + last 3 (≤ 25 % revealed)
/// - 16–31 chars: first 2 + `…` + last 2 (≤ 25 % revealed)
/// - < 16 chars: `••••(N)`, nothing revealed
///
/// Revealed characters that are not printable (controls, newlines, …) are
/// shown as `·` so previews cannot inject terminal escape sequences.
pub fn mask(value: &[u8]) -> MaskedPreview {
    let text = String::from_utf8_lossy(value);
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let (head, tail) = match n {
        32.. => (5, 3),
        16..=31 => (2, 2),
        _ => return MaskedPreview(format!("{HIDDEN}({n})")),
    };
    let mut out = String::with_capacity(head + tail + 3);
    out.extend(chars[..head].iter().map(|&c| safe_char(c)));
    out.push(ELLIPSIS);
    out.extend(chars[n - tail..].iter().map(|&c| safe_char(c)));
    MaskedPreview(out)
}

fn safe_char(c: char) -> char {
    if c.is_control() || c == '\u{FFFD}' || c.is_whitespace() && c != ' ' {
        '·'
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> String {
        mask(s.as_bytes()).to_string()
    }

    #[test]
    fn short_values_reveal_nothing() {
        assert_eq!(m(""), "••••(0)");
        assert_eq!(m("hunter2"), "••••(7)");
        assert_eq!(m("123456789012345"), "••••(15)");
    }

    #[test]
    fn medium_values() {
        assert_eq!(m("abcdefghijklmnop"), "ab…op");
    }

    #[test]
    fn long_values_match_spec_example() {
        assert_eq!(m("sk-proj-abcdefghijklmnopqrstuvwxyz0124bc"), "sk-pr…4bc");
    }

    #[test]
    fn never_reveals_more_than_a_quarter() {
        for n in 0..200 {
            let v: String = std::iter::repeat_n('x', n).collect();
            let shown = m(&v).chars().filter(|&c| c == 'x').count();
            assert!(shown * 4 <= n, "n={n} shown={shown}");
        }
    }

    #[test]
    fn multibyte_utf8_is_split_on_char_boundaries() {
        let v = "ääääääääääääääääääääääääääääääääääää"; // 36 chars, 72 bytes
        assert_eq!(m(v), "äääää…äää");
    }

    #[test]
    fn control_characters_are_neutralised() {
        let v = "\x1b[31mAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
        let p = m(v);
        assert!(!p.contains('\x1b') && !p.contains('\n'), "{p:?}");
    }

    #[test]
    fn invalid_utf8_does_not_panic() {
        let p = mask(&[0xff; 40]);
        assert!(p.as_str().starts_with("·····"));
    }
}
