//! Deterministic fake-data generators for rule tests and the test corpus.
//!
//! Templates use `{{gen:NAME}}`, so no secret-shaped strings need to be
//! committed (GitHub push protection would otherwise reject them).
//!
//! Names: `alnumN`, `upperN`, `lowerN`, `hexN`, `digitsN`, `b64xN`,
//! `aws-akid`, `luhn16`, `iban-de`, `jwt`.

/// Small deterministic PRNG (SplitMix64). Not for cryptographic use.
#[derive(Debug, Clone)]
pub struct Gen(u64);

impl Gen {
    pub fn new(seed: u64) -> Self {
        Gen(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    /// `n` characters drawn from `alphabet`.
    pub fn chars(&mut self, alphabet: &[u8], n: usize) -> String {
        (0..n)
            .map(|_| char::from(alphabet[self.below(alphabet.len())]))
            .collect()
    }

    /// Generates one value by generator name, or `None` if unknown.
    pub fn generate(&mut self, name: &str) -> Option<String> {
        const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
        const DIGITS: &[u8] = b"0123456789";
        const HEX: &[u8] = b"0123456789abcdef";
        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        const UPPER_DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

        let sized = |prefix: &str| -> Option<usize> {
            name.strip_prefix(prefix)?
                .parse()
                .ok()
                .filter(|&n| (1..=4096).contains(&n))
        };
        // Check longer prefixes first ("alnum" before "lower" etc. are disjoint).
        if let Some(n) = sized("alnum") {
            return Some(self.chars(ALNUM, n));
        }
        if let Some(n) = sized("upper") {
            return Some(self.chars(UPPER, n));
        }
        if let Some(n) = sized("lower") {
            return Some(self.chars(LOWER, n));
        }
        if let Some(n) = sized("hex") {
            return Some(self.chars(HEX, n));
        }
        if let Some(n) = sized("digits") {
            return Some(self.chars(DIGITS, n));
        }
        if let Some(n) = sized("b64x") {
            return Some(self.chars(B64, n));
        }
        match name {
            "aws-akid" => Some(format!("AKIA{}", self.chars(UPPER_DIGITS, 16))),
            "luhn16" => Some(self.luhn(16)),
            "iban-de" => Some(self.iban_de()),
            "jwt" => Some(self.jwt()),
            _ => None,
        }
    }

    fn luhn(&mut self, len: usize) -> String {
        let mut d: Vec<u8> = vec![4];
        d.extend((1..len - 1).map(|_| self.below(10) as u8));
        // Compute check digit for the final position.
        let sum: u32 = d
            .iter()
            .rev()
            .enumerate()
            .map(|(i, &x)| {
                let x = u32::from(x);
                if i % 2 == 0 {
                    let y = x * 2;
                    if y > 9 { y - 9 } else { y }
                } else {
                    x
                }
            })
            .sum();
        d.push(((10 - sum % 10) % 10) as u8);
        d.iter().map(|x| char::from(b'0' + x)).collect()
    }

    fn iban_de(&mut self) -> String {
        let bban = self.chars(b"0123456789", 18);
        // Check digits: 98 - (BBAN + "DE00" as digits) mod 97; D=13, E=14.
        let num = format!("{bban}131400");
        let rem = num
            .bytes()
            .fold(0u32, |r, b| (r * 10 + u32::from(b - b'0')) % 97);
        format!("DE{:02}{bban}", 98 - rem)
    }

    fn jwt(&mut self) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let sub = self.chars(b"abcdefghijklmnopqrstuvwxyz0123456789", 10);
        let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"sub":"{sub}","iat":1700000000}}"#));
        let sig = self.chars(
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
            43,
        );
        format!("{header}.{payload}.{sig}")
    }
}

/// Error from [`expand`]: an unknown generator name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown test generator {0:?} in {{{{gen:…}}}}")]
pub struct UnknownGenerator(pub String);

/// Replaces every `{{gen:NAME}}` in `template` with generated data, then
/// applies encoders: `{{b64:TEXT}}`, `{{hex:TEXT}}`, `{{pct:TEXT}}` (TEXT is
/// the already-expanded content; encoders do not nest).
pub fn expand(template: &str, g: &mut Gen) -> Result<String, UnknownGenerator> {
    let generated = expand_generators(template, g)?;
    Ok(apply_encoders(&generated))
}

const OPEN: char = '⟦';
const CLOSE: char = '⟧';

/// One expected sensitive span in an instantiated corpus template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub rule: String,
    pub span: std::ops::Range<usize>,
}

/// Expands generators in a corpus template, then strips `⟦rule-id:VALUE⟧`
/// markers, recording where each value ended up.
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

fn apply_encoders(text: &str) -> String {
    use base64::Engine as _;
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let next = ["{{b64:", "{{hex:", "{{pct:"]
            .iter()
            .filter_map(|p| rest.find(p).map(|i| (i, *p)))
            .min_by_key(|(i, _)| *i);
        let Some((start, prefix)) = next else { break };
        let after = &rest[start + prefix.len()..];
        let Some(end) = after.find("}}") else { break };
        out.push_str(&rest[..start]);
        let inner = &after[..end];
        match prefix {
            "{{b64:" => out.push_str(&base64::engine::general_purpose::STANDARD.encode(inner)),
            "{{hex:" => out.extend(inner.bytes().map(|b| format!("{b:02x}"))),
            _ => out.extend(inner.bytes().map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn expand_generators(template: &str, g: &mut Gen) -> Result<String, UnknownGenerator> {
    let mut out = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(start) = rest.find("{{gen:") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 6..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = &after[..end];
        out.push_str(
            &g.generate(name)
                .ok_or_else(|| UnknownGenerator(name.to_owned()))?,
        );
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::{iban, jwt, luhn};

    #[test]
    fn expansion_is_deterministic() {
        let a = expand("k={{gen:alnum32}} h={{gen:hex8}}", &mut Gen::new(7)).unwrap();
        let b = expand("k={{gen:alnum32}} h={{gen:hex8}}", &mut Gen::new(7)).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), "k= h=".len() + 32 + 8);
        assert!(!a.contains("{{"));
    }

    #[test]
    fn generated_values_validate() {
        let mut g = Gen::new(1);
        for _ in 0..200 {
            assert!(luhn(g.generate("luhn16").unwrap().as_bytes()));
            assert!(iban(g.generate("iban-de").unwrap().as_bytes()));
            assert!(jwt(g.generate("jwt").unwrap().as_bytes()));
            let akid = g.generate("aws-akid").unwrap();
            assert!(akid.starts_with("AKIA") && akid.len() == 20);
        }
    }

    #[test]
    fn encoders() {
        let out = expand(
            "a {{b64:k={{gen:digits3}}}} b {{hex:hi}} c {{pct:a b&c}}",
            &mut Gen::new(1),
        )
        .unwrap();
        assert!(out.starts_with("a azz") || out.starts_with("a az"), "{out}");
        assert!(out.contains(" b 6869 c a%20b%26c"), "{out}");
    }

    #[test]
    fn unknown_generator() {
        let e = expand("{{gen:nope}}", &mut Gen::new(0)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "unknown test generator \"nope\" in {{gen:…}}"
        );
    }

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
}
