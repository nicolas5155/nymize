//! Detection and redaction engine for `redact`.
//!
//! This crate is WASM-compatible: it performs no filesystem, process,
//! environment, clipboard or keychain access. Clients provide those.

#![forbid(unsafe_code)]

pub mod finding;
pub mod mask;
pub mod types;

pub use finding::{Finding, ValueHash};
pub use mask::{MaskedPreview, mask};
pub use types::{
    Action, Category, Client, Confidence, Encoding, Format, Layer, Level, ParseEnumError, RuleId,
    RuleSource, Severity,
};
