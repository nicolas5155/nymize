//! Placeholders (`<LABEL_N>`), shape-keeping formatters, the in-memory
//! store, and `unredact`.
//!
//! Formatters keep useful structure:
//! - `email`: `<EMAIL_1>@gmail.com` for public mail providers; otherwise
//!   `<EMAIL_1>@<DOMAIN_1>`, so addresses at one company stay linked
//! - `ipv4`: private/loopback addresses keep their /24 (`10.0.1.<IP_1>`);
//!   public addresses are fully replaced
//! - everything else (and any value a formatter cannot parse): `<LABEL_N>`
//!
//! Every replaced piece is stored, so `unredact` restores the exact input.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::bytes::Regex;

use crate::config::Formatter;

/// Placeholder grammar.
pub const PLACEHOLDER_PATTERN: &str = r"<[A-Z][A-Z0-9_]*_[0-9]+>";

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(PLACEHOLDER_PATTERN).expect("placeholder regex"));

/// Whether `text` contains something shaped like a placeholder.
pub fn contains(text: &str) -> bool {
    PLACEHOLDER.is_match(text.as_bytes())
}

/// Maps values to placeholders and back.
pub trait PlaceholderStore {
    /// Returns the placeholder for `value` under `label`, assigning the next
    /// number for that label if the value is new.
    fn get_or_assign(&mut self, label: &str, value: &[u8]) -> String;
    /// The value behind a placeholder, if known.
    fn resolve(&self, placeholder: &str) -> Option<Vec<u8>>;
}

/// Store that lives for one run: consistent placeholders within the run,
/// nothing persisted.
#[derive(Debug, Default, Clone)]
pub struct MemoryStore {
    by_value: HashMap<(String, Vec<u8>), String>,
    by_placeholder: HashMap<String, Vec<u8>>,
    counters: HashMap<String, u64>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.by_placeholder.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_placeholder.is_empty()
    }

    /// Restores an entry (used by persistent stores built on this one).
    /// Keeps the label counter above every restored number.
    pub fn insert(&mut self, placeholder: &str, value: Vec<u8>) -> bool {
        let Some((label, n)) = parse(placeholder) else {
            return false;
        };
        let c = self.counters.entry(label.to_owned()).or_default();
        *c = (*c).max(n);
        self.by_value
            .insert((label.to_owned(), value.clone()), placeholder.to_owned());
        self.by_placeholder.insert(placeholder.to_owned(), value);
        true
    }

    /// All entries (placeholder, value).
    pub fn entries(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.by_placeholder
            .iter()
            .map(|(p, v)| (p.as_str(), v.as_slice()))
    }
}

impl Drop for MemoryStore {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for ((_, mut v), _) in self.by_value.drain() {
            v.zeroize();
        }
        for (_, mut v) in self.by_placeholder.drain() {
            v.zeroize();
        }
    }
}

impl PlaceholderStore for MemoryStore {
    fn get_or_assign(&mut self, label: &str, value: &[u8]) -> String {
        let key = (label.to_owned(), value.to_vec());
        if let Some(p) = self.by_value.get(&key) {
            return p.clone();
        }
        let n = self.counters.entry(label.to_owned()).or_default();
        *n += 1;
        let p = format!("<{label}_{n}>");
        self.by_placeholder.insert(p.clone(), value.to_vec());
        self.by_value.insert(key, p.clone());
        p
    }

    fn resolve(&self, placeholder: &str) -> Option<Vec<u8>> {
        self.by_placeholder.get(placeholder).cloned()
    }
}

/// Splits `<LABEL_N>` into (`LABEL`, N).
pub fn parse(placeholder: &str) -> Option<(&str, u64)> {
    let inner = placeholder.strip_prefix('<')?.strip_suffix('>')?;
    let (label, n) = inner.rsplit_once('_')?;
    let ok =
        PLACEHOLDER.find(placeholder.as_bytes()).map(|m| m.range()) == Some(0..placeholder.len());
    ok.then_some(())?;
    Some((label, n.parse().ok()?))
}

/// Public mail providers: the domain is kept (it says nothing about the person).
const PUBLIC_MAIL: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "gmx.de",
    "gmx.net",
    "web.de",
    "mail.ru",
    "yandex.ru",
    "qq.com",
    "163.com",
];

fn parse_ipv4(v: &[u8]) -> Option<[u8; 4]> {
    let s = std::str::from_utf8(v).ok()?;
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for o in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *o = p.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn is_private_v4(ip: [u8; 4]) -> bool {
    matches!(ip, [10, ..] | [127, ..] | [192, 168, ..])
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
}

/// Replacement text for `value`, assigning placeholders in `store`.
pub fn render(
    formatter: Formatter,
    label: &str,
    value: &[u8],
    store: &mut dyn PlaceholderStore,
) -> String {
    match formatter {
        Formatter::Email => {
            if let Some(at) = value.iter().rposition(|&b| b == b'@')
                && at > 0
                && at + 1 < value.len()
                && let Ok(domain) = std::str::from_utf8(&value[at + 1..])
            {
                let local = store.get_or_assign(label, &value[..at]);
                let lower = domain.to_ascii_lowercase();
                if PUBLIC_MAIL.contains(&lower.as_str()) {
                    return format!("{local}@{domain}");
                }
                let d = store.get_or_assign("DOMAIN", domain.as_bytes());
                return format!("{local}@{d}");
            }
        }
        Formatter::Ipv4 => {
            if let Some(ip) = parse_ipv4(value)
                && is_private_v4(ip)
            {
                let dot = value.iter().rposition(|&b| b == b'.').expect("parsed ipv4");
                let prefix = std::str::from_utf8(&value[..=dot]).expect("ascii");
                return format!("{prefix}{}", store.get_or_assign(label, &value[dot + 1..]));
            }
        }
        Formatter::Plain | Formatter::Ipv6 | Formatter::UrlCred => {}
    }
    store.get_or_assign(label, value)
}

/// Result of [`unredact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unredacted {
    pub output: Vec<u8>,
    /// Number of placeholders restored.
    pub restored: usize,
    /// Placeholder-shaped tokens with no stored value (left as they were).
    pub unknown: Vec<String>,
}

/// Replaces every known placeholder in `text` with its value. Unknown
/// placeholders are left as-is and listed.
pub fn unredact(text: &[u8], store: &dyn PlaceholderStore) -> Unredacted {
    let mut output = Vec::with_capacity(text.len());
    let mut last = 0;
    let mut restored = 0;
    let mut unknown: Vec<String> = Vec::new();
    for m in PLACEHOLDER.find_iter(text) {
        let ph = std::str::from_utf8(m.as_bytes()).expect("placeholder is ascii");
        match store.resolve(ph) {
            Some(v) => {
                output.extend_from_slice(&text[last..m.start()]);
                output.extend_from_slice(&v);
                last = m.end();
                restored += 1;
            }
            None => {
                if !unknown.iter().any(|u| u == ph) {
                    unknown.push(ph.to_owned());
                }
            }
        }
    }
    output.extend_from_slice(&text[last..]);
    Unredacted {
        output,
        restored,
        unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering_is_per_label_and_stable() {
        let mut s = MemoryStore::new();
        assert_eq!(s.get_or_assign("EMAIL", b"a"), "<EMAIL_1>");
        assert_eq!(s.get_or_assign("EMAIL", b"b"), "<EMAIL_2>");
        assert_eq!(s.get_or_assign("IP", b"a"), "<IP_1>");
        assert_eq!(s.get_or_assign("EMAIL", b"a"), "<EMAIL_1>");
        assert_eq!(s.resolve("<EMAIL_2>").unwrap(), b"b");
        let mut t = MemoryStore::new();
        assert!(t.insert("<EMAIL_7>", b"x".to_vec()));
        assert!(!t.insert("EMAIL_7", b"x".to_vec()));
        assert_eq!(t.get_or_assign("EMAIL", b"y"), "<EMAIL_8>");
    }

    #[test]
    fn grammar() {
        assert_eq!(parse("<OPENAI_KEY_12>"), Some(("OPENAI_KEY", 12)));
        for bad in ["<x_1>", "<A1>", "<A_>", "A_1", "<A_1"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn formatters_keep_shape() {
        let mut s = MemoryStore::new();
        let r = |s: &mut MemoryStore, f, v: &str| {
            render(
                f,
                if f == Formatter::Ipv4 { "IP" } else { "EMAIL" },
                v.as_bytes(),
                s,
            )
        };
        assert_eq!(
            r(&mut s, Formatter::Email, "jane@gmail.com"),
            "<EMAIL_1>@gmail.com"
        );
        assert_eq!(
            r(&mut s, Formatter::Email, "bob@corp.example"),
            "<EMAIL_2>@<DOMAIN_1>"
        );
        assert_eq!(
            r(&mut s, Formatter::Email, "eve@corp.example"),
            "<EMAIL_3>@<DOMAIN_1>"
        );
        assert_eq!(r(&mut s, Formatter::Ipv4, "10.0.1.7"), "10.0.1.<IP_1>");
        assert_eq!(r(&mut s, Formatter::Ipv4, "172.20.3.9"), "172.20.3.<IP_2>");
        assert_eq!(r(&mut s, Formatter::Ipv4, "93.184.216.34"), "<IP_3>");
        // A value the formatter cannot parse falls back to plain.
        assert_eq!(r(&mut s, Formatter::Email, "not-an-email"), "<EMAIL_4>");
    }

    #[test]
    fn unredact_restores_and_reports_unknown() {
        let mut s = MemoryStore::new();
        let p = s.get_or_assign("TOKEN", b"v4lue");
        let text = format!("a {p} b <TOKEN_9> c {p} <TOKEN_9>");
        let u = unredact(text.as_bytes(), &s);
        assert_eq!(u.output, b"a v4lue b <TOKEN_9> c v4lue <TOKEN_9>");
        assert_eq!(u.restored, 2);
        assert_eq!(u.unknown, ["<TOKEN_9>"]);
    }
}
