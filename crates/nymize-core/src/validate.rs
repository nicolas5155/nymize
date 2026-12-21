//! Value validators (Luhn, IBAN mod-97, JWT structure, national ID
//! checksums) and Shannon entropy.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::config::Validator;

/// Runs `v` on `value`. `Validator::None` always passes.
pub fn validate(v: Validator, value: &[u8]) -> bool {
    match v {
        Validator::None => true,
        Validator::Luhn => luhn(value),
        Validator::Card => card(value),
        Validator::Iban => iban(value),
        Validator::Jwt => jwt(value),
        Validator::Ssn => ssn(value),
        Validator::Itin => itin(value),
        Validator::DeTaxId => de_tax_id(value),
        Validator::DeIdCard => de_id_card(value),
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

/// Payment card number. On top of [`luhn`], the number must look like a
/// card, so IDs, counters and zero runs that happen to pass the checksum are
/// not reported:
/// - 13–19 digits, first digit 2–6 (Mastercard 2/5, Amex/Diners/JCB 3,
///   Visa 4, Discover/UnionPay 6);
/// - not a single repeated digit;
/// - no separators, or one kind (space or dash) in card groups:
///   4-4-4-4, 4-4-4-4-3, 4-4-4-1 (13), 4-6-5 (Amex), 4-6-4 (Diners).
pub fn card(value: &[u8]) -> bool {
    if !luhn(value) {
        return false;
    }
    let digits: Vec<u8> = value.iter().copied().filter(u8::is_ascii_digit).collect();
    if !(13..=19).contains(&digits.len()) || !(b'2'..=b'6').contains(&digits[0]) {
        return false;
    }
    if digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let seps: Vec<u8> = value
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_digit())
        .collect();
    if seps.is_empty() {
        return true;
    }
    if seps.iter().any(|&b| b != seps[0]) {
        return false;
    }
    let groups: Vec<usize> = value.split(|&b| b == seps[0]).map(<[u8]>::len).collect();
    matches!(
        groups.as_slice(),
        [4, 4, 4, 4] | [4, 4, 4, 4, 3] | [4, 4, 4, 1] | [4, 6, 5] | [4, 6, 4]
    )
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

/// The digits of `value` if it has exactly `n` of them and otherwise only
/// spaces and dashes.
fn digits(value: &[u8], n: usize) -> Option<Vec<u8>> {
    let mut d = Vec::with_capacity(n);
    for &b in value {
        match b {
            b'0'..=b'9' => d.push(b - b'0'),
            b' ' | b'-' => {}
            _ => return None,
        }
    }
    (d.len() == n).then_some(d)
}

fn number(d: &[u8]) -> u32 {
    d.iter().fold(0, |n, &x| n * 10 + u32::from(x))
}

/// US SSN: 9 digits; area not 000, 666 or 900–999; group not 00; serial
/// not 0000. Numbers published as examples (078-05-1120, 219-09-9999) fail.
pub fn ssn(value: &[u8]) -> bool {
    let Some(d) = digits(value, 9) else {
        return false;
    };
    let (area, group, serial) = (number(&d[..3]), number(&d[3..5]), number(&d[5..]));
    area != 0
        && area != 666
        && area < 900
        && group != 0
        && serial != 0
        && !matches!((area, group, serial), (78, 5, 1120) | (219, 9, 9999))
}

/// US ITIN: 9 digits starting with 9; digits 4–5 in 50–65, 70–88, 90–92
/// or 94–99.
pub fn itin(value: &[u8]) -> bool {
    let Some(d) = digits(value, 9) else {
        return false;
    };
    let group = number(&d[3..5]);
    d[0] == 9 && matches!(group, 50..=65 | 70..=88 | 90..=92 | 94..=99)
}

/// German tax ID (Steuerliche Identifikationsnummer): 11 digits, first not
/// 0; in the first 10, one digit occurs two or three times (three times not
/// all in a row) and every other digit at most once; the last digit is the
/// ISO 7064 MOD 11,10 check digit.
pub fn de_tax_id(value: &[u8]) -> bool {
    let Some(d) = digits(value, 11) else {
        return false;
    };
    if d[0] == 0 {
        return false;
    }
    let mut count = [0u8; 10];
    for &x in &d[..10] {
        count[usize::from(x)] += 1;
    }
    let repeated: Vec<usize> = (0..10).filter(|&i| count[i] > 1).collect();
    match repeated.as_slice() {
        [r] if count[*r] == 2 => {}
        [r] if count[*r] == 3 => {
            let r = *r as u8;
            if d[..10].windows(3).any(|w| w.iter().all(|&x| x == r)) {
                return false;
            }
        }
        _ => return false,
    }
    let mut product = 10u32;
    for &x in &d[..10] {
        let mut sum = (u32::from(x) + product) % 10;
        if sum == 0 {
            sum = 10;
        }
        product = (sum * 2) % 11;
    }
    let check = (11 - product) % 10;
    check == u32::from(d[10])
}

/// German ID card number (since 2010): 9 characters from
/// `CFGHJKLMNPRTVWXYZ0-9`, then a check digit: weights 7, 3, 1 over the
/// character values (digits 0–9, letters A=10 … Z=35), sum mod 10.
pub fn de_id_card(value: &[u8]) -> bool {
    const LETTERS: &[u8] = b"CFGHJKLMNPRTVWXYZ";
    if value.len() != 10 || !value[9].is_ascii_digit() {
        return false;
    }
    let mut sum = 0u32;
    for (i, &b) in value[..9].iter().enumerate() {
        let v = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b if LETTERS.contains(&b) => u32::from(b - b'A') + 10,
            _ => return false,
        };
        sum += v * [7, 3, 1][i % 3];
    }
    sum % 10 == u32::from(value[9] - b'0')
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
    fn national_ids() {
        // Structure only: no real-looking SSNs in the repository.
        assert!(ssn(b"123-45-6789"));
        assert!(ssn(b"123 45 6789"));
        for bad in [
            "000-45-6789",
            "666-45-6789",
            "900-45-6789",
            "123-00-6789",
            "123-45-0000",
            "078-05-1120",
            "12-345-678",
            "123-45-678",
        ] {
            assert!(!ssn(bad.as_bytes()), "{bad}");
        }
        assert!(itin(b"912-70-1234"));
        assert!(itin(b"900-94-0000"));
        assert!(!itin(b"912-89-1234"));
        assert!(!itin(b"912-93-1234"));
        assert!(!itin(b"812-70-1234"));
        // Published specimens (Bundeszentralamt für Steuern; ID card
        // specimens 2010 and 2021).
        assert!(de_tax_id(b"86095742719"));
        assert!(de_tax_id(b"86 095 742 719"));
        assert!(!de_tax_id(b"86095742718")); // check digit
        assert!(!de_tax_id(b"06095742719")); // leading 0
        assert!(!de_tax_id(b"12345678903")); // no repeated digit
        assert!(!de_tax_id(b"11122345678")); // three in a row
        assert!(de_id_card(b"T220001293"));
        assert!(de_id_card(b"L01X00T471"));
        assert!(!de_id_card(b"L01X00T472"));
        assert!(!de_id_card(b"A01X00T471")); // A is not used
        assert!(!de_id_card(b"L01X00T47"));
    }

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
    fn card_cases() {
        assert!(card(b"4111111111111111"));
        assert!(card(b"4111 1111 1111 1111"));
        assert!(card(b"5500-0000-0000-0004"));
        assert!(card(b"3782 822463 10005")); // Amex test number, 4-6-5
        // Luhn-valid, but not card-shaped:
        assert!(!card(b"0000000000000000")); // zeros (and first digit 0)
        assert!(!card(b"0000-000000000000")); // the tail of a UUID
        assert!(!card(b"1000000000000009")); // first digit 1
        assert!(!card(b"4111-1111 1111-1111")); // mixed separators
        assert!(!card(b"41111-11111-111111")); // not card groups
        assert!(!card(b"4111111111111112")); // Luhn fails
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
