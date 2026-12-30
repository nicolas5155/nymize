//! Detection and redaction engine for `nymize`.
//!
//! This crate is WASM-compatible: it performs no filesystem, process,
//! environment, clipboard or keychain access. Clients provide those.

#![forbid(unsafe_code)]

pub mod config;
pub mod detect;
pub mod engine;
pub mod error;
pub mod explain;
pub mod finding;
pub mod mask;
pub mod placeholder;
pub mod policy;
pub mod rule;
pub mod safe;
pub mod stream;
pub mod testgen;
pub mod trust;
pub mod types;
pub mod validate;

pub use config::{ConfigFile, Formatter, NamedTerm, RuleDef, TermDef, Validator};
pub use engine::{Engine, EngineOptions, Redacted, ScanContext};
pub use error::{ConfigError, Origin};
pub use explain::{ExplainedFinding, Explanation, Reason, Suppressed};
pub use finding::{Finding, ValueHash};
pub use mask::{MaskedPreview, mask};
pub use placeholder::{MemoryStore, PlaceholderStore, Unredacted, unredact};
pub use policy::{LevelPolicy, LevelSource, action};
pub use rule::{
    LazyRegex, ParsedFile, PathFilter, Rule, RuleMatch, RuleTestFailure, check_rule_id,
    compile_rules,
};
pub use safe::{SafeList, safe_hash};
pub use stream::{StreamRedactor, StreamSummary};
pub use types::{
    Action, Category, Client, Confidence, Encoding, Format, Layer, Level, ParseEnumError, RuleId,
    RuleSource, Severity,
};
