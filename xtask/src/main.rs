#![allow(clippy::print_stderr, clippy::print_stdout)] // xtask is a developer CLI
//! Developer tasks. Run with `cargo xtask <task>`.
//!
//! - `gen-schema [--check]`: (re)generate `schema/redact-config.v1.json`
//! - `import-gitleaks [--check]`: regenerate the gitleaks pack from third_party/gitleaks
//! - `gen-corpus [--seeds N] [--out DIR]`: write the expanded corpus to disk
//! - `compare-gitleaks [--seeds N]`: score a gitleaks binary on the same corpus
//! - `eval [--check] [--update-baseline] [--json PATH] [--seeds N]`: corpus precision/recall

use std::path::PathBuf;
use std::process::ExitCode;

mod bench;
mod compare;
mod corpus;
mod eval;
mod gitleaks;
mod schema;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let check = args.iter().any(|a| a == "--check");
    match args.first().map(String::as_str) {
        Some("gen-schema") => schema::run(check),
        Some("eval") => eval::run(&args[1..]),
        Some("bench-stream") => bench::run(&args[1..]),
        Some("gen-corpus") => compare::gen_corpus(&args[1..]),
        Some("compare-gitleaks") => compare::compare_gitleaks(&args[1..]),
        Some("import-gitleaks") => gitleaks::run(check),
        other => {
            eprintln!(
                "usage: cargo xtask <gen-schema|import-gitleaks|eval|gen-corpus|compare-gitleaks|bench-stream> [flags]   (got {other:?})"
            );
            ExitCode::from(2)
        }
    }
}

/// Workspace root (parent of the xtask crate).
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask has a parent dir")
        .to_path_buf()
}
