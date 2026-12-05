//! Arbitrary bytes through the built-in rules, whole-document and streamed.
//!
//! Checks: no panic; findings are in bounds, sorted and disjoint; and when
//! the input holds no `<` (so no placeholder-shaped text of its own),
//! unredacting the output gives back the input exactly.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use nymize_core::rule::compile_rules;
use nymize_core::{Engine, EngineOptions, MemoryStore, ScanContext, StreamRedactor, unredact};

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let all: Vec<String> = nymize_rules::PACKS
            .iter()
            .map(|p| p.name.to_owned())
            .collect();
        let files = nymize_rules::load(Some(&all)).expect("built-in packs load");
        let rules = compile_rules(&files).expect("built-in rules compile");
        let opts = EngineOptions::from_files(&files).expect("built-in options");
        Engine::with_options(rules, [7; 32], opts)
    })
}

fuzz_target!(|data: &[u8]| {
    let engine = engine();
    let round_trips = !data.contains(&b'<');

    let mut store = MemoryStore::new();
    let r = engine.redact(data, &ScanContext::default(), &mut store);
    let mut end = 0;
    for f in &r.findings {
        assert!(
            end <= f.span.start && f.span.start < f.span.end && f.span.end <= data.len(),
            "bad span {:?} after {end} (input {} bytes)",
            f.span,
            data.len()
        );
        end = f.span.end;
    }
    if round_trips {
        assert_eq!(
            unredact(&r.output, &store).output,
            data,
            "whole-document round trip"
        );
    }

    // Streamed in two pushes, split at a point the input chooses.
    let split = data
        .first()
        .map_or(0, |&b| usize::from(b) % (data.len() + 1));
    let mut store = MemoryStore::new();
    let mut out = Vec::new();
    let mut s = StreamRedactor::new(engine, ScanContext::default(), &mut store);
    s.push(&data[..split], &mut out);
    s.push(&data[split..], &mut out);
    s.finish(&mut out);
    if round_trips {
        assert_eq!(unredact(&out, &store).output, data, "streamed round trip");
    }
});
