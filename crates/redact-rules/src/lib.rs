//! Built-in rule packs for `redact`, embedded at compile time.

#![forbid(unsafe_code)]

use redact_core::{ConfigError, Origin, ParsedFile};

/// One built-in pack.
#[derive(Debug, Clone, Copy)]
pub struct Pack {
    pub name: &'static str,
    pub description: &'static str,
    /// Enabled when the config does not list `packs` explicitly.
    pub default_enabled: bool,
    pub source: &'static str,
}

/// All built-in packs, in load order (later packs can override earlier ids).
pub const PACKS: &[Pack] = &[
    Pack {
        name: "secrets",
        description: "API tokens and private keys with known formats",
        default_enabled: true,
        source: include_str!("../packs/secrets.toml"),
    },
    Pack {
        name: "cloud",
        description: "Cloud provider credentials (AWS, GCP, Azure)",
        default_enabled: true,
        source: include_str!("../packs/cloud.toml"),
    },
    Pack {
        name: "pii-common",
        description: "Email, phone, payment cards, IBAN, IP addresses",
        default_enabled: true,
        source: include_str!("../packs/pii-common.toml"),
    },
];

/// Looks up a pack by name.
pub fn pack(name: &str) -> Option<&'static Pack> {
    PACKS.iter().find(|p| p.name == name)
}

/// Parses the named packs (or all default packs if `names` is `None`).
/// Unknown names are an error.
pub fn load(names: Option<&[String]>) -> Result<Vec<ParsedFile>, ConfigError> {
    let selected: Vec<&Pack> = match names {
        None => PACKS.iter().filter(|p| p.default_enabled).collect(),
        Some(names) => names
            .iter()
            .map(|n| {
                pack(n).ok_or_else(|| ConfigError {
                    origin: "<config>".into(),
                    location: None,
                    message: format!(
                        "unknown pack {n:?}; available: {}",
                        PACKS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ")
                    ),
                })
            })
            .collect::<Result<_, _>>()?,
    };
    selected
        .into_iter()
        .map(|p| ParsedFile::parse(Origin::Builtin(p.name.into()), p.source))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use redact_core::{Engine, ScanContext, compile_rules};

    fn all_rules() -> Vec<redact_core::Rule> {
        compile_rules(&load(None).unwrap()).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn every_pack_parses_and_compiles() {
        for p in PACKS {
            let f = ParsedFile::parse(Origin::Builtin(p.name.into()), p.source)
                .unwrap_or_else(|e| panic!("{e}"));
            compile_rules(&[f]).unwrap_or_else(|e| panic!("{e}"));
        }
    }

    #[test]
    fn every_rule_has_tests_and_they_pass() {
        let rules = all_rules();
        let mut failures = Vec::new();
        for r in &rules {
            if r.tests.must_match.is_empty() {
                failures.push(format!("rule {} has no `match` test", r.id));
            }
            if r.description.is_empty() {
                failures.push(format!("rule {} has no description", r.id));
            }
            for seed in 0..20 {
                failures.extend(r.run_tests(seed).iter().map(ToString::to_string));
            }
        }
        failures.dedup();
        assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    }

    #[test]
    fn rule_ids_are_namespaced_and_unique() {
        let rules = all_rules();
        let mut ids: Vec<_> = rules.iter().map(|r| r.id.as_str()).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
        assert!(ids.iter().all(|i| i.contains('.')), "{ids:?}");
    }

    #[test]
    fn engine_finds_mixed_content() {
        let engine = Engine::new(all_rules(), [0; 32]);
        let mut g = redact_core::testgen::Gen::new(3);
        let text = redact_core::testgen::expand(
            "user jane.doe@corp-mail.com from 10.0.1.23 used ghp_{{gen:alnum36}} and card {{gen:luhn16}}",
            &mut g,
        )
        .unwrap();
        let ids: Vec<String> = engine
            .scan(text.as_bytes(), &ScanContext::default())
            .iter()
            .map(|f| f.rule_id.to_string())
            .collect();
        assert_eq!(
            ids,
            [
                "pii.email",
                "ip.v4",
                "secrets.github-token",
                "pii.credit-card"
            ]
        );
    }

    #[test]
    fn unknown_pack_is_an_error() {
        let e = load(Some(&["pii-xx".into()])).unwrap_err().to_string();
        assert!(e.contains("unknown pack \"pii-xx\""), "{e}");
    }
}
