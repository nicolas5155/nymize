//! Built-in rule packs for `nymize`, embedded at compile time.

#![forbid(unsafe_code)]

use nymize_core::{ConfigError, Origin, ParsedFile};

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
        name: "gitleaks",
        description: "Rules generated from the gitleaks default config (MIT); see THIRD_PARTY.md",
        default_enabled: true,
        source: include_str!("../packs/gitleaks.toml"),
    },
    Pack {
        name: "pii-common",
        description: "Email, phone, payment cards, IBAN, IP addresses",
        default_enabled: true,
        source: include_str!("../packs/pii-common.toml"),
    },
    Pack {
        name: "pii-us",
        description: "US national identifiers: SSN, ITIN (opt-in)",
        default_enabled: false,
        source: include_str!("../packs/pii-us.toml"),
    },
    Pack {
        name: "pii-de",
        description: "German national identifiers: tax ID, ID card number (opt-in)",
        default_enabled: false,
        source: include_str!("../packs/pii-de.toml"),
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
    use nymize_core::{Engine, ScanContext, compile_rules};

    fn all_rules() -> Vec<nymize_core::Rule> {
        compile_rules(&load(None).unwrap()).unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn every_pack_parses_and_compiles() {
        for p in PACKS {
            let f = ParsedFile::parse(Origin::Builtin(p.name.into()), p.source)
                .unwrap_or_else(|e| panic!("{e}"));
            let rules = compile_rules(std::slice::from_ref(&f)).unwrap_or_else(|e| panic!("{e}"));
            // Built-in rules compile lazily; force every pattern here so a bad
            // pattern can never surface at run time.
            for r in &rules {
                if let Err(e) = r.check_builtin() {
                    panic!("pack {}: rule {}: {e}", p.name, r.id);
                }
            }
            // Safe-list regexes (gitleaks allowlists) are lazy too.
            let safe = nymize_core::EngineOptions::from_files(std::slice::from_ref(&f))
                .unwrap_or_else(|e| panic!("{e}"))
                .safe;
            if let Err(e) = safe.check_builtin() {
                panic!("pack {}: safe-list regex {e}", p.name);
            }
        }
    }

    #[test]
    fn every_rule_has_tests_and_they_pass() {
        let rules = all_rules();
        let mut failures = Vec::new();
        for r in &rules {
            // Generated gitleaks rules have no test vectors; they are covered
            // by import validation and the corpus instead.
            let generated = r.id.as_str().starts_with("gitleaks.");
            if r.tests.must_match.is_empty() && !generated {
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
        let files = load(None).unwrap();
        let opts = nymize_core::EngineOptions::from_files(&files).unwrap();
        let engine = Engine::with_options(all_rules(), [0; 32], opts);
        let mut g = nymize_core::testgen::Gen::new(3);
        let text = nymize_core::testgen::expand(
            "user jane.doe@corp-mail.com from 10.0.1.23 used ghp_{{gen:alnum36}} and card {{gen:luhn16}}",
            &mut g,
        )
        .unwrap();
        let ids: Vec<String> = engine
            .scan(text.as_bytes(), &ScanContext::default())
            .iter()
            .map(|f| f.rule_id.to_string())
            .collect();
        // One finding per value: our rules supersede the overlapping
        // gitleaks rules and keep their shape (ghp_ prefix outside the span).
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
