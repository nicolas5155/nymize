//! `unredact(redact(x)) == x` over generated documents mixing fake
//! secrets, PII and noise.

use nymize_core::{
    Engine, EngineOptions, MemoryStore, ScanContext, StreamRedactor, compile_rules, unredact,
};
use proptest::prelude::*;

fn engine() -> &'static Engine {
    static ENGINE: std::sync::OnceLock<Engine> = std::sync::OnceLock::new();
    ENGINE.get_or_init(|| {
        let files = nymize_rules::load(None).unwrap();
        let opts = EngineOptions::from_files(&files).unwrap();
        Engine::with_options(compile_rules(&files).unwrap(), [7; 32], opts)
    })
}

fn strict() -> ScanContext {
    ScanContext {
        level: Some(nymize_core::Level::Strict),
        ..Default::default()
    }
}

fn fragment() -> impl Strategy<Value = String> {
    let alnum = "[A-Za-z0-9]{36}";
    prop_oneof![
        "[a-z]{1,10}",
        "[ \n\t,;:=\"'(){}]{1,3}",
        (
            "[a-z]{3,8}",
            prop::sample::select(vec!["gmail.com", "corp.example.net", "acme.io"])
        )
            .prop_map(|(l, d)| format!("{l}@{d}")),
        (0u8..=255, 0u8..=255, 1u8..=254).prop_map(|(b, c, d)| format!("10.{b}.{c}.{d}")),
        (1u8..=223, 0u8..=255, 1u8..=254).prop_map(|(a, c, d)| format!("{a}.77.{c}.{d}")),
        alnum.prop_map(|t| format!("ghp_{t}")),
        "[A-Za-z0-9]{24}".prop_map(|t| format!("password={t}")),
        "[A-Za-z0-9]{20}".prop_map(|t| format!("https://admin:{t}@db.internal/x")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    #[test]
    fn redact_then_unredact_is_identity(parts in prop::collection::vec(fragment(), 1..20)) {
        let e = engine();
        let input = parts.concat();
        let mut store = MemoryStore::new();
        let r = e.redact(input.as_bytes(), &strict(), &mut store);
        prop_assert!(r.findings.iter().all(|f| f.action.replaces()));
        let u = unredact(&r.output, &store);
        prop_assert!(u.unknown.is_empty(), "{:?}", u.unknown);
        prop_assert_eq!(String::from_utf8(u.output).unwrap(), input);
    }

    #[test]
    fn stream_equals_whole_document(
        lines in prop::collection::vec(prop::collection::vec(fragment(), 1..6), 1..30),
        chunk in 1usize..200,
    ) {
        let e = engine();
        let input: String = lines.iter().map(|l| l.concat() + "\n").collect();
        let whole = e.redact(input.as_bytes(), &ScanContext::default(), &mut MemoryStore::new());
        let mut store = MemoryStore::new();
        let mut s = StreamRedactor::new(e, ScanContext::default(), &mut store);
        let mut out = Vec::new();
        for c in input.as_bytes().chunks(chunk) {
            s.push(c, &mut out);
        }
        let (_, sum) = s.finish(&mut out);
        prop_assert_eq!(String::from_utf8(out).unwrap(), String::from_utf8(whole.output).unwrap());
        prop_assert_eq!(sum.findings as usize, whole.findings.len());
    }
}

#[test]
fn redact_keeps_shape() {
    let e = engine();
    let gh = format!("ghp_{}", "x7Y".repeat(12));
    let input = format!("from jane@gmail.com to bob@corp.example.net via 10.1.2.3, token {gh}\n");
    let mut store = MemoryStore::new();
    let r = e.redact(input.as_bytes(), &strict(), &mut store);
    let out = String::from_utf8(r.output.clone()).unwrap();
    assert_eq!(
        out,
        "from <EMAIL_1>@gmail.com to <EMAIL_2>@<DOMAIN_1> via 10.1.2.<IP_1>, token ghp_<GITHUB_TOKEN_1>\n"
    );
    assert_eq!(r.replaced(), 4);
    assert_eq!(unredact(out.as_bytes(), &store).output, input.as_bytes());
}
