//! Key/value context: values assigned to secret-looking keys.
//!
//! Handles `key=value`, `key: value`, `key => value`, `key := value`,
//! `"key": "value"`, JSON escaped inside strings (`\"key\":\"value\"`),
//! `.env` / YAML / query strings (`?token=…&`), `Cookie:` headers, and
//! prose (`my password is hunter2`, `the API key was "…"`).
//! Values that are placeholders, references or code expressions are skipped.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use regex::bytes::{Regex, RegexBuilder};

use super::Candidate;
use crate::types::{Category, Confidence, Format, Layer, Severity};
use crate::validate::shannon_entropy;

/// Built-in key-name alternation (case-insensitive, matched inside longer
/// identifiers such as `DB_PASSWORD` or `stripeSecretKey`).
const KEY_NAMES: &str = r"password|passwd|pwd|passphrase|secret|token|api[_.\-]?key|access[_.\-]?key|auth[_.\-]?key|private[_.\-]?key|credentials?|session[_.\-]?id|sessionid";

/// Parts of key names that mean "metadata about a secret", not a secret.
const NON_SECRET_KEY_PARTS: &[&str] = &[
    "count",
    "max",
    "min",
    "length",
    "len",
    "type",
    "name",
    "file",
    "path",
    "expir",
    "ttl",
    "policy",
    "hint",
    "field",
    "label",
    "prompt",
    "reset",
    "tokenizer",
    "limit",
    "usage",
    "endpoint",
    "url",
    "uri",
    "header",
    "format",
    "regex",
    "pattern",
    "rotation",
    "enabled",
    "required",
    "strength",
    "_at",
    "created",
    "updated",
    "version",
    "kind",
    "mode",
];

/// Placeholder-ish literal values (lowercase, exact).
const PLACEHOLDER_VALUES: &[&str] = &[
    "null",
    "none",
    "nil",
    "true",
    "false",
    "undefined",
    "empty",
    "redacted",
    "changeme",
    "change_me",
    "password",
    "secret",
    "token",
    "example",
    "placeholder",
    "dummy",
    "test",
    "xxx",
    "todo",
    "tbd",
    "required",
    "optional",
    "string",
    "str",
    "int",
    "bool",
    "number",
    "any",
    "bytes",
    "secretstr",
    "secretstring",
];

/// Fragments of which every name in [`KEY_NAMES`] contains at least one,
/// plus `cookie`. Keep in sync with `KEY_NAMES` (a test checks it).
const PRECHECK: &[&str] = &[
    "pass",
    "pwd",
    "secret",
    "token",
    "api",
    "access",
    "auth",
    "private",
    "credential",
    "session",
    "cookie",
];

pub const KV_ID: &str = "kv.secret-assignment";
pub const CUSTOM_KEY_ID: &str = "kv.custom-key";
pub const COOKIE_ID: &str = "kv.cookie";

/// Words allowed between a key name and `is` in prose: `password for the
/// staging db is …`.
const PROSE_GAP_WORDS: usize = 4;

/// Compiled key/value detector.
#[derive(Debug, Clone)]
pub struct KvDetector {
    /// Pre-check: every match contains one of these (key-name fragments,
    /// `cookie`, custom keys), so only lines with a hit are scanned.
    keywords: AhoCorasick,
    assign: Regex,
    custom: Option<Regex>,
    cookie: Regex,
    prose: Regex,
}

/// Prose: `<key> [up to 4 words] is|was|equals|set to <value>`. Key names
/// may be spelled with spaces (`api key`, `access token`).
fn prose_regex() -> Regex {
    let names = KEY_NAMES.replace(r"[_.\-]?", r"[_.\- ]?");
    let pattern = format!(
        r#"(?i-u)\b(?P<key>[a-z0-9_\-]*?(?:{names})[a-z0-9_\-]*)(?P<gap>(?:[ \t]+[a-z0-9_.\-]+){{0,{PROSE_GAP_WORDS}}}?)[ \t]+(?:(?:is[ \t]+)?set[ \t]+to|is|was|equals)[ \t]+(?:"(?P<dq>[^"\n]+)"|'(?P<sq>[^'\n]+)'|`(?P<bq>[^`\n]+)`|(?P<bare>[^\s"'`<>]+))"#
    );
    RegexBuilder::new(&pattern)
        .build()
        .expect("built-in prose key/value regex compiles")
}

/// Builds the assignment regex for a key-name alternation.
fn assignment_regex(names: &str) -> Regex {
    // key: identifier containing a key name; then optional closing quote
    // (possibly JSON-escaped), separator, value in one of four forms.
    let pattern = format!(
        r#"(?i-u)(?P<pre>[?&])?\b(?P<key>[a-z0-9_.\-]*?(?:{names})[a-z0-9_.\-]*)(?:\\?["'])?[ \t]*(?:=>|:=|=|:)[ \t]*(?:\\"(?P<edq>[^"\\\n]*)\\"|"(?P<dq>(?:[^"\\\n]|\\.)*)"|'(?P<sq>[^'\n]*)'|(?P<bare>[^\s"'`,;&|<>(){{}}\[\]]+))"#
    );
    RegexBuilder::new(&pattern)
        .build()
        .expect("built-in key/value regex compiles")
}

impl KvDetector {
    /// `extra_keys`: user `[keys] names`, matched as whole key names
    /// (case-insensitive).
    pub fn new(extra_keys: &[String]) -> Self {
        let custom = (!extra_keys.is_empty()).then(|| {
            let alts: Vec<String> = extra_keys.iter().map(|k| regex::escape(k)).collect();
            // Custom keys are matched exactly: no surrounding identifier chars.
            let names = format!("(?:{})", alts.join("|"));
            let pattern = format!(
                r#"(?i-u)(?P<pre>[?&])?(?:^|[^a-z0-9_.\-])(?P<key>{names})(?:\\?["'])?[ \t]*(?:=>|:=|=|:)[ \t]*(?:\\"(?P<edq>[^"\\\n]*)\\"|"(?P<dq>(?:[^"\\\n]|\\.)*)"|'(?P<sq>[^'\n]*)'|(?P<bare>[^\s"'`,;&|<>(){{}}\[\]]+))"#
            );
            RegexBuilder::new(&pattern)
                .build()
                .expect("escaped custom keys compile")
        });
        let mut words: Vec<String> = PRECHECK.iter().map(|w| (*w).to_string()).collect();
        words.extend(
            extra_keys
                .iter()
                .filter(|k| !k.is_empty())
                .map(|k| k.to_ascii_lowercase()),
        );
        KvDetector {
            keywords: AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::LeftmostFirst)
                .kind(Some(AhoCorasickKind::DFA))
                .build(&words)
                .expect("key-name pre-check builds from plain strings"),
            assign: assignment_regex(KEY_NAMES),
            custom,
            cookie: RegexBuilder::new(
                // `curl -v` prefixes header lines with `> ` / `< `.
                r"(?im-u)^[ \t]*(?:[<>][ \t]*)?(?P<set>set-)?cookie[ \t]*:[ \t]*(?P<v>[^\r\n]+)",
            )
            .build()
            .expect("cookie regex compiles"),
            prose: prose_regex(),
        }
    }

    pub fn detect(&self, input: &[u8], out: &mut Vec<Candidate>) {
        // All four patterns match within one line, so a match lies on a line
        // with a pre-check hit. Scan those lines (merged into runs) only.
        let mut runs: Vec<std::ops::Range<usize>> = Vec::new();
        let mut pos = 0;
        while let Some(m) = self.keywords.find(&input[pos..]) {
            let (s, e) = (pos + m.start(), pos + m.end());
            let a = memchr::memrchr(b'\n', &input[..s]).map_or(0, |i| i + 1);
            let b = memchr::memchr(b'\n', &input[e..]).map_or(input.len(), |i| e + i);
            match runs.last_mut() {
                Some(r) if a <= r.end + 1 => r.end = b,
                _ => runs.push(a..b),
            }
            pos = b;
            if pos >= input.len() {
                break;
            }
        }
        // One pattern at a time over all runs: the same order as one pass
        // per pattern over the whole input.
        let each = |out: &mut Vec<Candidate>, f: &dyn Fn(&[u8], &mut Vec<Candidate>)| {
            for r in &runs {
                let first = out.len();
                f(&input[r.clone()], out);
                for c in &mut out[first..] {
                    c.span = c.span.start + r.start..c.span.end + r.start;
                }
            }
        };
        each(out, &|h, o| {
            self.detect_with(&self.assign, KV_ID, true, h, o)
        });
        if let Some(re) = &self.custom {
            each(out, &|h, o| {
                self.detect_with(re, CUSTOM_KEY_ID, false, h, o)
            });
        }
        each(out, &|h, o| self.detect_cookies(h, o));
        each(out, &|h, o| self.detect_prose(h, o));
    }

    fn detect_prose(&self, input: &[u8], out: &mut Vec<Candidate>) {
        for caps in self.prose.captures_iter(input) {
            let key = caps.name("key").map_or(&b""[..], |m| m.as_bytes());
            let gap = caps.name("gap").map_or(&b""[..], |m| m.as_bytes());
            let key_lower = key.to_ascii_lowercase();
            if is_non_secret_key(&key_lower) || is_non_secret_key(&gap.to_ascii_lowercase()) {
                continue;
            }
            let (value, bare) = match (caps.name("dq"), caps.name("sq"), caps.name("bq")) {
                (Some(m), _, _) | (_, Some(m), _) | (_, _, Some(m)) => (m, false),
                _ => match caps.name("bare") {
                    Some(m) => (m, true),
                    None => continue,
                },
            };
            let mut span = value.range();
            if bare {
                // End of sentence: `… is hunter2.` (a `!` may be part of it).
                while span.len() > 1
                    && matches!(input[span.end - 1], b'.' | b',' | b';' | b':' | b'?' | b')')
                {
                    span.end -= 1;
                }
            }
            let v = &input[span.clone()];
            // Prose about secrets (`the token is invalid`, `password is
            // required`) uses plain words; real values rarely do.
            if bare && is_word(v) {
                continue;
            }
            if bare && looks_like_code(v, input.get(value.end()).copied()) {
                continue;
            }
            if !plausible_value(v) {
                continue;
            }
            out.push(Candidate {
                detector: KV_ID,
                category: Category::Secret,
                severity: Severity::Medium,
                confidence: value_confidence(v, bare),
                layer: Layer::KeyValue,
                span,
                label: label_for_key(&key_lower).into(),
            });
        }
    }

    fn detect_with(
        &self,
        re: &Regex,
        id: &'static str,
        filter_keys: bool,
        input: &[u8],
        out: &mut Vec<Candidate>,
    ) {
        for caps in re.captures_iter(input) {
            let key = caps.name("key").map_or(&b""[..], |m| m.as_bytes());
            let key_lower = key.to_ascii_lowercase();
            if filter_keys && is_non_secret_key(&key_lower) {
                continue;
            }
            let (value, bare) = if let Some(m) = caps.name("edq") {
                (m, false)
            } else if let Some(m) = caps.name("dq") {
                (m, false)
            } else if let Some(m) = caps.name("sq") {
                (m, false)
            } else if let Some(m) = caps.name("bare") {
                (m, true)
            } else {
                continue;
            };
            let v = value.as_bytes();
            if bare && looks_like_code(v, input.get(value.end()).copied()) {
                continue;
            }
            if !plausible_value(v) {
                continue;
            }
            let format = if caps.name("pre").is_some() {
                Format::Url
            } else {
                Format::Text
            };
            out.push(Candidate {
                detector: id,
                category: Category::Secret,
                severity: if id == CUSTOM_KEY_ID {
                    Severity::High
                } else {
                    Severity::Medium
                },
                confidence: value_confidence(v, bare),
                layer: if format == Format::Url {
                    Layer::FormatAware(Format::Url)
                } else {
                    Layer::KeyValue
                },
                span: value.range(),
                label: label_for_key(&key_lower).into(),
            });
        }
    }

    fn detect_cookies(&self, input: &[u8], out: &mut Vec<Candidate>) {
        for caps in self.cookie.captures_iter(input) {
            let Some(v) = caps.name("v") else { continue };
            let is_set = caps.name("set").is_some();
            let base = v.start();
            let mut off = 0;
            for (n, part) in v.as_bytes().split(|&b| b == b';').enumerate() {
                let part_start = base + off;
                off += part.len() + 1;
                // Set-Cookie: only the first pair is the cookie; the rest are attributes.
                if is_set && n > 0 {
                    break;
                }
                let Some(eq) = memchr::memchr(b'=', part) else {
                    continue;
                };
                let raw = &part[eq + 1..];
                let lead = raw.len() - raw.trim_ascii_start().len();
                let val = raw.trim_ascii();
                // Short values (theme=dark, lang=en) are preferences, not secrets.
                if val.len() < 8 || !plausible_value(val) {
                    continue;
                }
                let s = part_start + eq + 1 + lead;
                out.push(Candidate {
                    detector: COOKIE_ID,
                    category: Category::Secret,
                    severity: Severity::High,
                    confidence: value_confidence(val, true),
                    layer: Layer::FormatAware(Format::Http),
                    span: s..s + val.len(),
                    label: "COOKIE".into(),
                });
            }
        }
    }
}

/// A plain word: letters only, cased like prose (`invalid`, `Required`,
/// `NULL`). Mixed case inside (`kTzQwPaL`) is not a word.
fn is_word(v: &[u8]) -> bool {
    let Some((_, rest)) = v.split_first() else {
        return false;
    };
    v.iter().all(u8::is_ascii_alphabetic)
        && (rest.iter().all(u8::is_ascii_lowercase) || v.iter().all(u8::is_ascii_uppercase))
}

fn is_non_secret_key(key: &[u8]) -> bool {
    let k = String::from_utf8_lossy(key);
    NON_SECRET_KEY_PARTS.iter().any(|p| k.contains(p))
}

fn label_for_key(key: &[u8]) -> &'static str {
    let k = String::from_utf8_lossy(key);
    if k.contains("pass") || k.contains("pwd") {
        "PASSWORD"
    } else if k.contains("api") {
        "API_KEY"
    } else if k.contains("token") {
        "TOKEN"
    } else if k.contains("cookie") || k.contains("session") {
        "SESSION"
    } else {
        "SECRET"
    }
}

/// Language keywords that start an expression (`token = await getToken()`).
const CODE_WORDS: &[&str] = &[
    "await", "new", "function", "async", "yield", "lambda", "typeof", "require", "import",
    "return", "self", "this", "fn", "func", "def", "let", "const", "var", "match", "if",
];

/// Unquoted values that are code, not data: calls, member access, types.
fn looks_like_code(v: &[u8], next: Option<u8>) -> bool {
    if matches!(next, Some(b'(' | b'[' | b'.')) {
        return true;
    }
    if CODE_WORDS
        .iter()
        .any(|w| v.eq_ignore_ascii_case(w.as_bytes()))
    {
        return true;
    }
    // Dotted identifier: config.password, self.token, os.environ.get
    v.contains(&b'.')
        && v.split(|&b| b == b'.').all(|p| {
            !p.is_empty()
                && (p[0].is_ascii_alphabetic() || p[0] == b'_')
                && p.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Rejects empty values, placeholders, references and our own placeholders.
/// Runs for every finding, so it does not allocate.
pub(crate) fn plausible_value(v: &[u8]) -> bool {
    let t = v.trim_ascii();
    if t.len() < 3 {
        return false;
    }
    if PLACEHOLDER_VALUES
        .iter()
        .any(|p| t.eq_ignore_ascii_case(p.as_bytes()))
    {
        return false;
    }
    let all = |f: fn(&u8) -> bool| t.iter().all(f);
    if all(|&b| b == b'*') || all(|&b| b == b'x' || b == b'X') || all(|&b| b == b'.') {
        return false;
    }
    if all(u8::is_ascii_digit) && t.len() < 6 {
        return false;
    }
    let starts = |p: &str| t.len() >= p.len() && t[..p.len()].eq_ignore_ascii_case(p.as_bytes());
    // References: $VAR, ${VAR}, %VAR%, {{ var }}, <your-token>, env(…)
    if starts("$") || starts("{{") || starts("<") || starts("%") && t.ends_with(b"%") {
        return false;
    }
    if starts("your") || starts("process.env") || starts("os.environ") || starts("env(") {
        return false;
    }
    if starts("...") || t.ends_with(b"...") {
        return false;
    }
    // Documentation values (AKIAIOSFODNN7EXAMPLE, …EXAMPLEKEY).
    if memchr::memmem::find(t, b"EXAMPLE").is_some() {
        return false;
    }
    true
}

fn value_confidence(v: &[u8], bare: bool) -> Confidence {
    let e = shannon_entropy(v);
    if v.len() >= 12 && e >= 3.5 {
        Confidence::High
    } else if bare && v.iter().all(|b| b.is_ascii_alphabetic()) {
        // A plain word (e.g. `password: admin`): weak password or prose.
        Confidence::Low
    } else {
        Confidence::Medium
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_with(d: &KvDetector, s: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        d.detect(s.as_bytes(), &mut out);
        out.into_iter()
            .map(|c| (c.label, s[c.span].to_string()))
            .collect()
    }

    #[test]
    fn precheck_covers_every_key_name() {
        // Each alternative of KEY_NAMES, with optional separators dropped.
        for name in KEY_NAMES.split('|') {
            let plain = name.replace(r"[_.\-]?", "").replace("s?", "");
            assert!(
                PRECHECK.iter().any(|w| plain.contains(w)),
                "{name} has no PRECHECK fragment"
            );
        }
    }

    #[test]
    fn precheck_keeps_matches_on_unrelated_lines_apart() {
        let s = "a=1\nnothing here\npassword=kT9zQwPaL3mX\nb=2\nAPI_KEY=Zx81kd02jfQ0\n";
        let got = run(s);
        assert_eq!(
            got,
            [
                ("PASSWORD".to_string(), "kT9zQwPaL3mX".to_string()),
                ("API_KEY".to_string(), "Zx81kd02jfQ0".to_string()),
            ]
        );
    }

    fn run(s: &str) -> Vec<(String, String)> {
        run_with(&KvDetector::new(&[]), s)
    }

    fn values(s: &str) -> Vec<String> {
        run(s).into_iter().map(|(_, v)| v).collect()
    }

    #[test]
    fn env_yaml_json_and_code_assignments() {
        assert_eq!(
            run("DB_PASSWORD=s3cr3t-Pa55"),
            [("PASSWORD".into(), "s3cr3t-Pa55".into())]
        );
        assert_eq!(
            values("api_key: \"k-1234567890abcdef\""),
            ["k-1234567890abcdef"]
        );
        assert_eq!(
            values(r#"{"client_secret": "abc123def456"}"#),
            ["abc123def456"]
        );
        assert_eq!(
            values("stripeSecretKey => 'zz-9988776655'"),
            ["zz-9988776655"]
        );
        assert_eq!(values("token := \"t0k3n-value\""), ["t0k3n-value"]);
    }

    #[test]
    fn json_escaped_inside_a_log_line() {
        let s = r#"msg="{\"user\":\"bob\",\"password\":\"hunter2-xyz\"}""#;
        assert_eq!(values(s), ["hunter2-xyz"]);
    }

    #[test]
    fn query_strings_stop_at_ampersand() {
        let r = {
            let mut out = Vec::new();
            KvDetector::new(&[]).detect(b"GET /cb?access_token=AbC123xyz789&state=1", &mut out);
            out
        };
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].layer, Layer::FormatAware(Format::Url));
        assert_eq!(r[0].span.len(), "AbC123xyz789".len());
    }

    #[test]
    fn skips_placeholders_references_and_code() {
        for s in [
            "password = ${DB_PASSWORD}",
            "password: \"<your-password>\"",
            "PASSWORD=********",
            "token = get_token()",
            "password = config.db.password",
            "password: str",
            "token: null",
            "api_key = \"\"",
            "password=changeme",
            "secret: {{ .Values.secret }}",
            "password = os.environ.get('X')",
            "OPENAI_API_KEY=sk-proj-...",
            "const token = await getToken();",
            "let secret = new Secret(x);",
            "password = <PASSWORD_1>",
            "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ] {
            assert!(run(s).is_empty(), "{s:?} -> {:?}", run(s));
        }
    }

    #[test]
    fn skips_metadata_keys() {
        for s in [
            "max_tokens: 4096",
            "password_min_length = 12",
            "token_type: bearer",
            "secret_name: my-k8s-secret",
            "password_file=/run/secrets/db",
            "token_count=123456789",
        ] {
            assert!(run(s).is_empty(), "{s:?} -> {:?}", run(s));
        }
    }

    #[test]
    fn plain_word_values_are_low_confidence() {
        let mut out = Vec::new();
        KvDetector::new(&[]).detect(b"password: admin", &mut out);
        assert_eq!(out[0].confidence, Confidence::Low);
        out.clear();
        KvDetector::new(&[]).detect(b"password: Xk9#mP2$vL7qR4!w", &mut out);
        assert_eq!(out[0].confidence, Confidence::High);
    }

    #[test]
    fn cookies() {
        let s = "Cookie: session=abcd1234efgh; theme=dark; csrftoken=Zz9Yy8Xx7\nSet-Cookie: sid=31d4d96e407aad42; Path=/; HttpOnly";
        let v: Vec<String> = run(s)
            .into_iter()
            .filter(|(l, _)| l == "COOKIE")
            .map(|(_, v)| v)
            .collect();
        assert_eq!(v, ["abcd1234efgh", "Zz9Yy8Xx7", "31d4d96e407aad42"]);
        // curl -v output.
        let s = "> Cookie: sid=abcd1234efgh\n< Set-Cookie: auth=1111111122222222; Path=/";
        let v: Vec<String> = run(s).into_iter().map(|(_, v)| v).collect();
        assert_eq!(v, ["abcd1234efgh", "1111111122222222"]);
        // The Cookie header itself is not taken as one big value.
        assert!(!values(s).iter().any(|v| v.contains('=')));
    }

    #[test]
    fn prose() {
        assert_eq!(
            run("my password is FAKE-hunter2-x9."),
            [("PASSWORD".into(), "FAKE-hunter2-x9".into())]
        );
        assert_eq!(values("The API key was \"k 12 34\""), ["k 12 34"]);
        assert_eq!(
            values("password for the staging db is Zq9-w8e7"),
            ["Zq9-w8e7"]
        );
        assert_eq!(values("access token is set to `t0k-3n1`"), ["t0k-3n1"]);
        assert_eq!(values("the secret is hunter2!"), ["hunter2!"]);
        assert_eq!(values("my password is kTzQwPaLmXbR"), ["kTzQwPaLmXbR"]);
        for s in [
            "the token is invalid",
            "The token is Expired",
            "the token is NULL",
            "password is required.",
            "the secret is 42",
            "token count is 1234",
            "the password is stored in ${DB_PASSWORD}",
            "the api key is <your-key>",
            "password reset link is ab12cd34ef",
            "the token is self.token",
            "this is a secret is it not",
        ] {
            assert!(run(s).is_empty(), "{s:?} -> {:?}", run(s));
        }
    }

    #[test]
    fn custom_keys_match_whole_names() {
        let d = KvDetector::new(&["x-internal-auth".into()]);
        let r = run_with(
            &d,
            "x-internal-auth: q1w2e3r4t5\nmy-x-internal-auth-flag: on",
        );
        assert_eq!(r, [("SECRET".into(), "q1w2e3r4t5".into())]);
    }
}
