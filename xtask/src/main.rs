#![allow(clippy::print_stderr, clippy::print_stdout)] // xtask is a developer CLI
//! Developer tasks: import-gitleaks, gen-corpus, eval, compare-gitleaks, gen-schema.

fn main() {
    let task = std::env::args().nth(1).unwrap_or_default();
    eprintln!("xtask: unknown task {task:?} (none implemented yet)");
    std::process::exit(2);
}
