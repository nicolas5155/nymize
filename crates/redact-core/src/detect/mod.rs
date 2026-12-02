//! Built-in detectors that are not plain regex rules: PEM blocks, key/value
//! context, cookies and user terms. Each has a stable id usable in
//! `disable = [...]`.

use std::ops::Range;

use crate::types::{Category, Confidence, Layer, Severity};

pub mod encoded;
pub mod entropy;
pub mod kv;
pub mod pem;
pub mod terms;

/// A raw detection before it becomes a [`crate::Finding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub detector: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub layer: Layer,
    pub span: Range<usize>,
    pub label: String,
}

/// Description of a built-in detector, for `redact rules list`.
#[derive(Debug, Clone, Copy)]
pub struct DetectorInfo {
    pub id: &'static str,
    pub description: &'static str,
    pub category: Category,
    pub severity: Severity,
}

pub const DETECTORS: &[DetectorInfo] = &[
    DetectorInfo {
        id: pem::PRIVATE_KEY_ID,
        description: "PEM / OpenSSH / PGP private key block (also truncated)",
        category: Category::PrivateKey,
        severity: Severity::Critical,
    },
    DetectorInfo {
        id: pem::CERTIFICATE_ID,
        description: "PEM certificate block",
        category: Category::Certificate,
        severity: Severity::Low,
    },
    DetectorInfo {
        id: kv::KV_ID,
        description: "Value assigned to a secret-looking key (password=, token:, \"api_key\": …)",
        category: Category::Secret,
        severity: Severity::Medium,
    },
    DetectorInfo {
        id: kv::CUSTOM_KEY_ID,
        description: "Value assigned to a key listed in [keys] names",
        category: Category::Secret,
        severity: Severity::High,
    },
    DetectorInfo {
        id: kv::COOKIE_ID,
        description: "Cookie / Set-Cookie header values",
        category: Category::Secret,
        severity: Severity::High,
    },
    DetectorInfo {
        id: entropy::ENTROPY_ID,
        description: "Long random-looking token not matched by any other layer (low confidence)",
        category: Category::Generic,
        severity: Severity::Medium,
    },
    DetectorInfo {
        id: terms::TERM_ID,
        description: "Literal terms from [terms] values / files",
        category: Category::Term,
        severity: Severity::High,
    },
];
