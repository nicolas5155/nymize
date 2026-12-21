//! `nymize explain`: why each finding was reported, and which candidates
//! were dropped and why. Like everything else, it never holds raw values.

use std::ops::Range;

use serde::Serialize;

use crate::config::Validator;
use crate::finding::Finding;
use crate::mask::MaskedPreview;
use crate::policy::LevelSource;
use crate::safe::SafeReason;
use crate::types::{Layer, Level, RuleId};

/// Why a candidate was not reported (on its own).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Reason {
    /// On the global or the rule's safe list.
    SafeListed {
        #[serde(rename = "list")]
        which: SafeReason,
    },
    /// Looks like a placeholder, variable reference or dummy value.
    NotAValue,
    /// Below the rule's `min_entropy`.
    LowEntropy { entropy: f64, min: f64 },
    /// The rule's validator (Luhn, IBAN, JWT) rejected it.
    ValidatorFailed(Validator),
    /// A number-like value (card, phone, national ID, IBAN) that is part of
    /// a longer identifier: a UUID, a hex ID or a dotted or dashed name.
    PartOfIdentifier,
    /// The rule's `paths` filter excludes this input's path.
    PathExcluded,
    /// A more specific rule that supersedes this one matched here.
    Superseded { by: RuleId },
    /// Overlapped a higher-ranked finding and was merged into it.
    MergedInto { rule: RuleId },
}

/// A dropped candidate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Suppressed {
    pub rule_id: RuleId,
    pub layer: Layer,
    #[serde(serialize_with = "ser_span")]
    pub span: Range<usize>,
    pub preview: MaskedPreview,
    #[serde(flatten)]
    pub reason: Reason,
}

/// A reported finding with the evidence behind it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExplainedFinding {
    #[serde(flatten)]
    pub finding: Finding,
    /// Where the rule is defined (`<builtin:secrets>:42:1`, `.nymize.toml:3:6`);
    /// `None` for built-in detectors (kv, PEM, entropy, terms).
    pub defined_at: Option<String>,
    /// The rule keyword found in the input, if the rule has keywords.
    pub keyword: Option<String>,
    /// Shannon entropy of the value (bits per byte).
    pub entropy: f64,
    pub min_entropy: Option<f64>,
    /// Validator that accepted the value, if the rule has one.
    pub validator: Option<Validator>,
}

/// Result of [`crate::Engine::explain`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Explanation {
    pub level: Level,
    pub level_source: LevelSource,
    pub findings: Vec<ExplainedFinding>,
    pub suppressed: Vec<Suppressed>,
}

fn ser_span<S: serde::Serializer>(span: &Range<usize>, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct;
    let mut st = s.serialize_struct("Span", 2)?;
    st.serialize_field("start", &span.start)?;
    st.serialize_field("end", &span.end)?;
    st.end()
}
