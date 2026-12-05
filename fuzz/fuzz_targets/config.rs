//! Arbitrary config files: parsing, rule compilation, inline rule tests and
//! a scan with the result must never panic (errors are fine).

#![no_main]

use libfuzzer_sys::fuzz_target;
use nymize_core::rule::{ParsedFile, compile_rules};
use nymize_core::{Engine, EngineOptions, Origin, ScanContext};

const SAMPLE: &[u8] = b"user=jane@example.org password=Tr0ub4dor&3x token: abcDEF123456ghiJKL\n\
    Authorization: Bearer abc.def.ghi 10.0.1.23 +49 30 1234567\n";

fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(file) = ParsedFile::parse(Origin::User("fuzz.toml".into()), src) else {
        return;
    };
    let files = [file];
    let Ok(rules) = compile_rules(&files) else {
        return;
    };
    let Ok(opts) = EngineOptions::from_files(&files) else {
        return;
    };
    let engine = Engine::with_options(rules, [0; 32], opts);
    for rule in engine.rules() {
        let _ = rule.run_tests(1);
    }
    let _ = engine.scan(SAMPLE, &ScanContext::default());
});
