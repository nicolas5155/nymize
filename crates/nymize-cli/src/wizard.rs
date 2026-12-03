//! `nymize rules add`: derive a rule from one sample value.
//!
//! The sample only ever lives in memory. The rule keeps the fixed prefix
//! (e.g. `acme_live_`), the character set and the length of the random part,
//! and its tests use generated values (`{{gen:…}}`), never the sample.

use nymize_core::Severity;

/// Characters seen in the random part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// `[0-9a-f]`
    HexLower,
    /// `[0-9A-F]`
    HexUpper,
    /// Letters/digits as seen, plus these extra ASCII symbols.
    Mixed {
        lower: bool,
        upper: bool,
        digit: bool,
        dash: bool,
        underscore: bool,
        dot: bool,
        plus_slash: bool,
        equals: bool,
    },
}

const MAX_PREFIX: usize = 24;
const MIN_BODY: usize = 8;

impl Charset {
    /// Analyzes the random part. `None` if it has no letters or digits, or
    /// contains characters a token should not.
    pub fn of(body: &str) -> Option<Charset> {
        let b = body.as_bytes();
        let has = |f: fn(&u8) -> bool| b.iter().any(f);
        let all = |f: fn(&u8) -> bool| b.iter().all(f);
        if !has(u8::is_ascii_alphanumeric) {
            return None;
        }
        if b.len() >= 16 && has(u8::is_ascii_digit) {
            if all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
                && has(u8::is_ascii_lowercase)
            {
                return Some(Charset::HexLower);
            }
            if all(|c| c.is_ascii_digit() || (b'A'..=b'F').contains(c))
                && has(u8::is_ascii_uppercase)
            {
                return Some(Charset::HexUpper);
            }
        }
        if !all(|c| c.is_ascii_alphanumeric() || b"-_.+/=".contains(c)) {
            return None;
        }
        Some(Charset::Mixed {
            lower: has(u8::is_ascii_lowercase),
            upper: has(u8::is_ascii_uppercase),
            digit: has(u8::is_ascii_digit),
            dash: b.contains(&b'-'),
            underscore: b.contains(&b'_'),
            dot: b.contains(&b'.'),
            plus_slash: b.contains(&b'+') || b.contains(&b'/'),
            equals: b.contains(&b'='),
        })
    }

    /// Regex character class.
    pub fn class(&self) -> String {
        match *self {
            Charset::HexLower => "[0-9a-f]".into(),
            Charset::HexUpper => "[0-9A-F]".into(),
            Charset::Mixed {
                lower,
                upper,
                digit,
                dash,
                underscore,
                dot,
                plus_slash,
                equals,
            } => {
                let mut s = String::from("[");
                for (on, part) in [
                    (upper, "A-Z"),
                    (lower, "a-z"),
                    (digit, "0-9"),
                    (underscore, "_"),
                    (dot, "."),
                    (plus_slash, "+/"),
                    (equals, "="),
                    // Last, so it is a literal dash.
                    (dash, "-"),
                ] {
                    if on {
                        s.push_str(part);
                    }
                }
                s.push(']');
                s
            }
        }
    }

    /// Whether every character is a regex word character (`\b` works).
    fn word_only(&self) -> bool {
        match *self {
            Charset::HexLower | Charset::HexUpper => true,
            Charset::Mixed {
                dash,
                dot,
                plus_slash,
                equals,
                ..
            } => !(dash || dot || plus_slash || equals),
        }
    }

    /// Human description, e.g. "A-Z a-z 0-9".
    pub fn describe(&self) -> String {
        let c = self.class();
        c[1..c.len() - 1].to_owned()
    }

    /// A `{{gen:…}}` generator whose alphabet is inside this charset.
    fn generator(&self, n: usize) -> String {
        let name = match *self {
            Charset::HexLower => "hex",
            Charset::HexUpper => "digits",
            Charset::Mixed {
                lower,
                upper,
                digit,
                ..
            } => match (lower, upper, digit) {
                (true, true, true) => "alnum",
                (true, _, true) => "hex",
                (true, _, _) => "lower",
                (false, true, _) => "upper",
                (false, false, _) => "digits",
            },
        };
        format!("{{{{gen:{name}{n}}}}}")
    }
}

/// Characters allowed in a fixed prefix (printable, no quotes/space/braces).
pub fn valid_prefix(p: &str) -> bool {
    p.len() <= MAX_PREFIX
        && p.bytes()
            .all(|b| b.is_ascii_graphic() && !b"'\"\\{}`".contains(&b))
}

/// Suggests the fixed prefix: leading short all-lowercase or all-uppercase
/// segments that end in `_` or `-` (`ghp_`, `sk-proj-`, `ACME_LIVE_`),
/// leaving at least 8 characters of random part.
pub fn suggest_prefix(sample: &str) -> &str {
    let b = sample.as_bytes();
    let mut end = 0;
    let mut i = 0;
    while let Some(off) = b[i..].iter().position(|c| *c == b'_' || *c == b'-') {
        let seg = &b[i..i + off];
        let sep = i + off;
        let short_word = (1..=8).contains(&seg.len())
            && seg.iter().any(u8::is_ascii_alphabetic)
            && (seg
                .iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                || seg
                    .iter()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
        if !short_word || sep + 1 > MAX_PREFIX || b.len() - (sep + 1) < MIN_BODY {
            break;
        }
        end = sep + 1;
        i = sep + 1;
    }
    &sample[..end]
}

/// Parses a length answer: `32` or `20-40`.
pub fn parse_len(s: &str) -> Result<(usize, usize), String> {
    let err = || format!("{s:?}: give a length like 32 or a range like 20-40");
    let (a, b) = match s.split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (s.trim(), s.trim()),
    };
    let min: usize = a.parse().map_err(|_| err())?;
    let max: usize = b.parse().map_err(|_| err())?;
    if min == 0 || min > max || max > 4096 {
        return Err(err());
    }
    Ok((min, max))
}

/// `acme_live_` → `acme-live`.
pub fn suggest_id(prefix: &str) -> String {
    let s: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let s = s.trim_matches('-');
    let mut out = String::new();
    for c in s.chars() {
        if !(c == '-' && out.ends_with('-')) {
            out.push(c);
        }
    }
    if out.is_empty() {
        "custom-token".into()
    } else {
        format!("{out}-token")
    }
}

/// `acme-live-token` → `ACME_LIVE_TOKEN`.
pub fn suggest_label(id: &str) -> String {
    let mut s: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if !s.starts_with(|c: char| c.is_ascii_uppercase()) {
        s.insert_str(0, "T_");
    }
    s.truncate(32);
    s
}

/// The rule being built.
#[derive(Debug, Clone)]
pub struct Draft {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub prefix: String,
    pub charset: Charset,
    pub len: (usize, usize),
    pub label: String,
}

impl Draft {
    /// Regex: prefix, then the random part as group 1.
    pub fn pattern(&self) -> String {
        let class = self.charset.class();
        let rep = match self.len {
            (a, b) if a == b => format!("{{{a}}}"),
            (a, b) => format!("{{{a},{b}}}"),
        };
        // Word boundaries keep a longer token from matching only in part.
        // With symbols in the charset `\b` misfires, so spell the boundary
        // out (the extra character is outside the secret group).
        let not_class = format!("[^{}", &class[1..]);
        let start = match self.prefix.bytes().next() {
            Some(c) if c.is_ascii_alphanumeric() || c == b'_' => r"\b".to_owned(),
            Some(_) => String::new(),
            None if self.charset.word_only() => r"\b".to_owned(),
            None => format!("(?:^|{not_class})"),
        };
        let end = if self.charset.word_only() {
            r"\b".to_owned()
        } else {
            format!("(?:{not_class}|$)")
        };
        format!("{start}{}({class}{rep}){end}", regex::escape(&self.prefix))
    }

    fn keywords(&self) -> Option<String> {
        (self.prefix.len() >= 3).then(|| self.prefix.to_ascii_lowercase())
    }

    /// Without a prefix the pattern is broad: require some randomness.
    fn min_entropy(&self) -> Option<f64> {
        self.prefix.is_empty().then_some(3.0)
    }

    fn sample_len(&self) -> usize {
        self.len.1.min(self.len.0.max(16))
    }

    /// Inline tests with generated values.
    pub fn tests(&self) -> (Vec<String>, Vec<String>) {
        let n = self.sample_len();
        let matches = vec![format!(
            "token: {}{}",
            self.prefix,
            self.charset.generator(n)
        )];
        let mut no_match = Vec::new();
        if self.len.0 > 1 {
            no_match.push(format!(
                "token: {}{}",
                self.prefix,
                self.charset.generator(self.len.0 - 1)
            ));
        }
        (matches, no_match)
    }

    /// The rule as TOML (a `[[rules]]` table).
    pub fn toml(&self) -> String {
        let (m, nm) = self.tests();
        let list = |v: &[String]| v.iter().map(|s| quote(s)).collect::<Vec<_>>().join(", ");
        let mut s = String::from("[[rules]]\n");
        s += &format!("id = {}\n", quote(&self.id));
        s += &format!("description = {}\n", quote(&self.description));
        s += "category = \"secret\"\n";
        s += &format!("severity = \"{}\"\n", self.severity);
        if self.prefix.is_empty() {
            s += "confidence = \"medium\"\n";
        }
        s += &format!("pattern = '''{}'''\n", self.pattern());
        s += "secret_group = 1\n";
        if let Some(k) = self.keywords() {
            s += &format!("keywords = [{}]\n", quote(&k));
        }
        if let Some(e) = self.min_entropy() {
            s += &format!("min_entropy = {e:.1}\n");
        }
        s += &format!("placeholder = {}\n", quote(&self.label));
        s += "# Tests use generated values, not the sample you entered.\n";
        s += "[rules.tests]\n";
        s += &format!("match = [{}]\n", list(&m));
        if !nm.is_empty() {
            s += &format!("no_match = [{}]\n", list(&nm));
        }
        s
    }
}

/// TOML basic string.
pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nymize_core::testgen::{Gen, expand};
    use nymize_core::{Origin, ParsedFile, compile_rules};

    fn sample(t: &str) -> String {
        expand(t, &mut Gen::new(9)).unwrap()
    }

    #[test]
    fn prefixes() {
        let s = sample("acme_live_{{gen:alnum32}}");
        assert_eq!(suggest_prefix(&s), "acme_live_");
        let s = sample("sk-proj-{{gen:alnum40}}");
        assert_eq!(suggest_prefix(&s), "sk-proj-");
        let s = sample("ACME_{{gen:upper20}}");
        assert_eq!(suggest_prefix(&s), "ACME_");
        // No separator, or the random part would be too short.
        assert_eq!(suggest_prefix(&sample("{{gen:alnum32}}")), "");
        assert_eq!(suggest_prefix("abc_defg"), "");
        // Mixed-case segment is random, not a prefix.
        assert_eq!(suggest_prefix("tok_aBc_0123456789"), "tok_");
    }

    #[test]
    fn charsets() {
        assert_eq!(
            Charset::of(&sample("{{gen:hex32}}")),
            Some(Charset::HexLower)
        );
        assert_eq!(
            Charset::of(&sample("{{gen:alnum32}}")).unwrap().class(),
            "[A-Za-z0-9]"
        );
        assert_eq!(Charset::of("ab-c_d.e9").unwrap().class(), "[a-z0-9_.-]");
        assert_eq!(Charset::of("--__"), None);
        assert_eq!(Charset::of("abc def"), None);
    }

    #[test]
    fn lengths() {
        assert_eq!(parse_len("32"), Ok((32, 32)));
        assert_eq!(parse_len("20-40"), Ok((20, 40)));
        assert!(parse_len("40-20").is_err());
        assert!(parse_len("0").is_err());
        assert!(parse_len("x").is_err());
    }

    #[test]
    fn ids_and_labels() {
        assert_eq!(suggest_id("acme_live_"), "acme-live-token");
        assert_eq!(suggest_id(""), "custom-token");
        assert_eq!(suggest_label("acme-live-token"), "ACME_LIVE_TOKEN");
        assert_eq!(suggest_label("9x"), "T_9X");
        assert_eq!(quote("a\"b\\c"), r#""a\"b\\c""#);
    }

    /// The generated rule parses, its tests pass, it matches samples of the
    /// same shape but not longer or shorter random parts.
    fn check(prefix: &str, body_template: &str, len: (usize, usize)) {
        let body = sample(body_template);
        let sample = format!("{prefix}{body}");
        let d = Draft {
            id: suggest_id(prefix),
            description: "Test token".into(),
            severity: Severity::High,
            prefix: prefix.into(),
            charset: Charset::of(&body).unwrap(),
            len,
            label: "TEST_TOKEN".into(),
        };
        let src = format!("version = 1\n\n{}", d.toml());
        let f = ParsedFile::parse(Origin::User("t.toml".into()), src.clone())
            .unwrap_or_else(|e| panic!("{e}\n{src}"));
        let rules = compile_rules(&[f]).unwrap();
        let r = &rules[0];
        assert!(r.run_tests(1).is_empty(), "{src}");
        assert!(r.run_tests(2).is_empty(), "{src}");
        let found = r.find_all(format!("x={sample};").as_bytes());
        assert_eq!(found.len(), 1, "{src}");
        let text = format!("x={sample};");
        assert_eq!(&text[found[0].secret.clone()], body);
        // A longer random part (past the maximum) does not match in part.
        assert!(2 * body.len() > len.1);
        assert!(
            r.find_all(format!("{sample}{body}").as_bytes()).is_empty(),
            "{src}"
        );
        assert!(!src.contains(&body), "sample leaked into the rule");
    }

    #[test]
    fn drafts_compile_and_match() {
        check("acme_live_", "{{gen:alnum32}}", (32, 32));
        check("sk-proj-", "{{gen:alnum40}}", (40, 40));
        check("", "{{gen:hex40}}", (40, 40));
        check("tok_", "{{gen:alnum10}}-{{gen:alnum10}}", (21, 21));
        check("", "{{gen:alnum10}}.{{gen:alnum10}}", (21, 21));
        check("ACME_", "{{gen:upper24}}", (20, 30));
    }
}
