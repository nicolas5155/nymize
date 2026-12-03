//! Findings: what the engine reports. A finding never holds the raw value.

use std::fmt;
use std::ops::Range;

use serde::{Serialize, Serializer};

use crate::mask::MaskedPreview;
use crate::types::{Action, Category, Confidence, Layer, RuleId, RuleSource, Severity};

/// Keyed hash of a detected value (HMAC-SHA256 with the project key), used for
/// safe-list entries and "remember my choice". Only a short prefix is ever shown.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValueHash(pub [u8; 32]);

impl ValueHash {
    /// Full lowercase hex, as stored in `sha256:` safe-list entries.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl fmt::Debug for ValueHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ValueHash({}…)", &self.to_hex()[..8])
    }
}

impl Serialize for ValueHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("sha256:{}", self.to_hex()))
    }
}

/// One detected sensitive value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: RuleId,
    pub source: RuleSource,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub layer: Layer,
    /// Byte span of the sensitive part in the original input.
    #[serde(serialize_with = "ser_span")]
    pub span: Range<usize>,
    pub preview: MaskedPreview,
    /// Set by the policy step; `Allow` until then.
    pub action: Action,
    pub value_hash: ValueHash,
    /// Placeholder label, e.g. `EMAIL` → `<EMAIL_1>`.
    pub label: String,
}

fn ser_span<S: Serializer>(span: &Range<usize>, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct;
    let mut st = s.serialize_struct("Span", 2)?;
    st.serialize_field("start", &span.start)?;
    st.serialize_field("end", &span.end)?;
    st.end()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mask::mask;

    const RAW: &str = "sk-proj-FAKEabcdefghijklmnopqrstuvwxyz0124bc";

    fn finding() -> Finding {
        Finding {
            rule_id: RuleId::new("openai.api-key"),
            source: RuleSource::Builtin {
                pack: "secrets".into(),
            },
            category: Category::Secret,
            severity: Severity::High,
            confidence: Confidence::High,
            layer: Layer::KnownFormat,
            span: 10..10 + RAW.len(),
            preview: mask(RAW.as_bytes()),
            action: Action::Redact,
            value_hash: ValueHash([0xab; 32]),
            label: "OPENAI_KEY".into(),
        }
    }

    /// Leak canary: no formatting of a finding may contain the raw value or a
    /// long substring of it.
    #[test]
    fn debug_and_json_never_contain_raw_value() {
        let f = finding();
        let outputs = [
            format!("{f:?}"),
            format!("{f:#?}"),
            serde_json::to_string(&f).unwrap(),
        ];
        for out in outputs {
            for w in RAW.as_bytes().windows(8) {
                let w = std::str::from_utf8(w).unwrap();
                assert!(!out.contains(w), "leaked {w:?} in {out}");
            }
        }
    }

    #[test]
    fn json_shape() {
        let v: serde_json::Value = serde_json::to_value(finding()).unwrap();
        assert_eq!(v["rule_id"], "openai.api-key");
        assert_eq!(v["source"]["kind"], "builtin");
        assert_eq!(v["span"]["start"], 10);
        assert_eq!(v["preview"], "sk-pr…4bc");
        assert_eq!(v["action"], "redact");
        assert!(v["value_hash"].as_str().unwrap().starts_with("sha256:abab"));
    }
}
