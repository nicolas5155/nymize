//! Key/value context: values assigned to secret-looking keys.
//!
//! Handles `key=value`, `key: value`, `key => value`, `key := value`,
//! `"key": "value"`, JSON escaped inside strings (`\"key\":\"value\"`),
//! `.env` / YAML / query strings (`?token=…&`), and `Cookie:` headers.
//! Values that are placeholders, references or code expressions are skipped.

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

pub const KV_ID: &str = "kv.secret-assignment";
pub const CUSTOM_KEY_ID: &str = "kv.custom-key";
pub const COOKIE_ID: &str = "kv.cookie";

/// Compiled key/value detector.
#[derive(Debug, Clone)]
pub struct KvDetector {
    assign: Regex,
    custom: Option<Regex>,
    cookie: Regex,
}

/// Builds the assignment regex for a key-name alternation.
fn assignment_regex(names: &str) -> Regex {
    // key: identifier containing a key name; then optional closing quote
    // (possibly JSON-escaped), separator, value in one of four forms.
    let pattern = format!(
        r#"(?i-u)(?P<pre>[?&])?\b(?P<key>[a-z0-9_.\-]{{0,40}}?(?:{names})[a-z0-9_.\-]{{0,20}})(?:\\?["'])?[ \t]*(?:=>|:=|=|:)[ \t]*(?:\\"(?P<edq>[^"\\\n]*)\\"|"(?P<dq>(?:[^"\\\n]|\\.)*)"|'(?P<sq>[^'\n]*)'|(?P<bare>[^\s"'`,;&|<>(){{}}\[\]]+))"#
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
        KvDetector {
            assign: assignment_regex(KEY_NAMES),
            custom,
            cookie: RegexBuilder::new(
                r"(?im-u)^[ \t]*(?P<set>set-)?cookie[ \t]*:[ \t]*(?P<v>[^\r\n]+)",
            )
            .build()
            .expect("cookie regex compiles"),
        }
    }

    pub fn detect(&self, input: &[u8], out: &mut Vec<Candidate>) {
        self.detect_with(&self.assign, KV_ID, true, input, out);
        if let Some(re) = &self.custom {
            self.detect_with(re, CUSTOM_KEY_ID, false, input, out);
        }
        self.detect_cookies(input, out);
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
pub(crate) fn plausible_value(v: &[u8]) -> bool {
    let t = v.trim_ascii();
    if t.len() < 3 {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    let s = String::from_utf8_lossy(&lower);
    if PLACEHOLDER_VALUES.contains(&s.as_ref()) {
        return false;
    }
    let all = |f: fn(&u8) -> bool| t.iter().all(f);
    if all(|&b| b == b'*') || all(|&b| b == b'x' || b == b'X') || all(|&b| b == b'.') {
        return false;
    }
    if all(u8::is_ascii_digit) && t.len() < 6 {
        return false;
    }
    let starts = |p: &str| s.starts_with(p);
    // References: $VAR, ${VAR}, %VAR%, {{ var }}, <your-token>, env(…)
    if starts("$") || starts("{{") || starts("<") || starts("%") && s.ends_with('%') {
        return false;
    }
    if starts("your") || starts("process.env") || starts("os.environ") || starts("env(") {
        return false;
    }
    if starts("...") || s.ends_with("...") {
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
        // The Cookie header itself is not taken as one big value.
        assert!(!values(s).iter().any(|v| v.contains('=')));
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
