#![allow(clippy::print_stderr, clippy::print_stdout)] // xtask is a developer CLI
//! Developer tasks. Run with `cargo xtask <task>`.
//!
//! - `gen-schema [--check]`: (re)generate `schema/redact-config.v1.json`
//! - `eval [--check] [--update-baseline] [--json PATH] [--seeds N]`: corpus precision/recall

use std::path::PathBuf;
use std::process::ExitCode;

mod corpus;
mod eval;
mod schema;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let check = args.iter().any(|a| a == "--check");
    match args.first().map(String::as_str) {
        Some("gen-schema") => schema::run(check),
        Some("eval") => eval::run(&args[1..]),
        other => {
            eprintln!("usage: cargo xtask <gen-schema|eval> [flags]   (got {other:?})");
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
