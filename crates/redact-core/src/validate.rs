//! Value validators (Luhn, IBAN mod-97, JWT structure) and Shannon entropy.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::config::Validator;

/// Runs `v` on `value`. `Validator::None` always passes.
pub fn validate(v: Validator, value: &[u8]) -> bool {
    match v {
        Validator::None => true,
        Validator::Luhn => luhn(value),
        Validator::Iban => iban(value),
        Validator::Jwt => jwt(value),
    }
}

/// Luhn checksum over the digits of `value`; spaces and dashes are ignored.
/// Requires 12–19 digits (payment card lengths).
pub fn luhn(value: &[u8]) -> bool {
    let mut digits = Vec::with_capacity(19);
    for &b in value {
        match b {
            b'0'..=b'9' => digits.push(b - b'0'),
            b' ' | b'-' => {}
            _ => return false,
        }
    }
    if !(12..=19).contains(&digits.len()) {
        return false;
    }
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// IBAN check: 2 letters, 2 digits, 11–30 alphanumerics, mod 97 == 1.
/// Spaces are ignored; letters are case-insensitive.
pub fn iban(value: &[u8]) -> bool {
    let s: Vec<u8> = value
        .iter()
        .filter(|&&b| b != b' ')
        .map(u8::to_ascii_uppercase)
        .collect();
    if !(15..=34).contains(&s.len())
        || !s[..2].iter().all(u8::is_ascii_uppercase)
        || !s[2..4].iter().all(u8::is_ascii_digit)
        || !s.iter().all(u8::is_ascii_alphanumeric)
    {
        return false;
    }
    let mut rem: u32 = 0;
    for &b in s[4..].iter().chain(&s[..4]) {
        if b.is_ascii_digit() {
            rem = (rem * 10 + u32::from(b - b'0')) % 97;
        } else {
            let n = u32::from(b - b'A') + 10;
            rem = (rem * 100 + n) % 97;
        }
    }
    rem == 1
}

/// JWT/JWS structure: three base64url parts; header and payload decode to
/// JSON objects; the header has an `alg` field.
pub fn jwt(value: &[u8]) -> bool {
    let mut parts = value.split(|&b| b == b'.');
    let (Some(h), Some(p), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let obj = |part: &[u8]| -> Option<serde_json::Map<String, serde_json::Value>> {
        let raw = URL_SAFE_NO_PAD.decode(part).ok()?;
        match serde_json::from_slice(&raw).ok()? {
            serde_json::Value::Object(m) => Some(m),
            _ => None,
        }
    };
    matches!(obj(h), Some(m) if m.contains_key("alg")) && obj(p).is_some()
}

/// Shannon entropy in bits per byte (0.0 for empty input).
pub fn shannon_entropy(value: &[u8]) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in value {
        counts[usize::from(b)] += 1;
    }
    let n = value.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_cases() {
        assert!(luhn(b"4111111111111111")); // documented test card
        assert!(luhn(b"4111 1111 1111 1111"));
        assert!(luhn(b"5500-0000-0000-0004"));
        assert!(!luhn(b"4111111111111112"));
        assert!(!luhn(b"12345")); // too short
        assert!(!luhn(b"4111a11111111111"));
    }

    #[test]
    fn iban_cases() {
        assert!(iban(b"DE89370400440532013000")); // ECBS example IBAN
        assert!(iban(b"de89 3704 0044 0532 0130 00"));
        assert!(iban(b"GB82WEST12345698765432"));
        assert!(!iban(b"DE89370400440532013001"));
        assert!(!iban(b"DE8937040044"));
    }

    #[test]
    fn jwt_cases() {
        // {"alg":"HS256","typ":"JWT"} . {"sub":"1234567890"} . sig
        let t = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl";
        assert!(jwt(t));
        assert!(!jwt(b"eyJhbGciOiJIUzI1NiJ9.notjson.sig"));
        assert!(!jwt(b"a.b"));
        assert!(!jwt(b"eyJmb28iOjF9.eyJzdWIiOiIxIn0.x")); // header without alg
    }

    #[test]
    fn entropy_values() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"aaaa"), 0.0);
        assert!((shannon_entropy(b"abcd") - 2.0).abs() < 1e-9);
        assert!(shannon_entropy(b"x9Kq2LmP7vRt4ZbW8nYc3HdJ6sFg1AeQ") > 4.5);
    }
}
