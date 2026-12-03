//! `redact` command-line interface.

#![forbid(unsafe_code)]

mod args;
mod cmd_explain;
mod cmd_redact;
mod cmd_scan;
mod cmd_unredact;
mod error;
mod io;
mod report;
mod session;
mod store;

use std::process::ExitCode;

use clap::Parser;

use crate::args::{Cli, Command};
use crate::session::{Session, note};

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.command.is_some() && cli.redact.any_set() {
        note(
            "options of plain `redact` (FILE, -o, --clipboard, --diff, --stream, --fail-on) go after the subcommand, or are not available for it",
        );
        return ExitCode::from(error::code::USAGE);
    }
    let result = Session::open(cli.global).and_then(|s| match &cli.command {
        None => cmd_redact::run(&s, &cli.redact),
        Some(Command::Scan(a)) => cmd_scan::run(&s, a),
        Some(Command::Unredact(a)) => cmd_unredact::run(&s, a),
        Some(Command::Explain(a)) => cmd_explain::run(&s, a),
    });
    match result {
        Ok(code) => code,
        Err(e) if e.code == 0 => ExitCode::SUCCESS,
        Err(e) => {
            note(&e.message);
            e.exit_code()
        }
    }
}
