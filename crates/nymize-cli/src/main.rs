//! `nymize` command-line interface.

#![forbid(unsafe_code)]

/// A line for the user on stderr (prompts, confirmations, results of
/// commands that change config). Never pass raw findings.
macro_rules! say {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($t)*);
    }};
}

mod args;
mod cfgfile;
mod cmd_config;
mod cmd_explain;
mod cmd_hook;
mod cmd_lists;
mod cmd_redact;
mod cmd_rules;
mod cmd_scan;
mod cmd_serve;
mod cmd_setup;
mod cmd_trust;
mod cmd_unredact;
mod cmd_vault;
mod error;
mod io;
mod prompt;
mod report;
mod session;
mod store;
mod wizard;

use std::process::ExitCode;

use clap::Parser;

use crate::args::{Cli, Command};
use crate::session::{Base, Session, note};

/// `--extra-terms`: they are read before the engine is built.
fn extra_terms(mut b: Base, a: &args::RedactArgs) -> error::Result<Base> {
    // Not available with a subcommand (`any_set`).
    if a.extra_terms {
        b.loaded.run_terms = cmd_redact::read_extra_terms()?;
    }
    Ok(b)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.command.is_some() && cli.redact.any_set() {
        note(
            "options of plain `nymize` (FILE, -o, --clipboard, --diff, --stream, --fail-on) go after the subcommand, or are not available for it",
        );
        return ExitCode::from(error::code::USAGE);
    }
    if let Some(Command::Hook(c)) = &cli.command {
        // Hooks answer in the agent's protocol, even on errors.
        return cmd_hook::run(cli.global, c);
    }
    let result = Base::open(cli.global).and_then(|b| match &cli.command {
        // Commands that only read or change configuration.
        Some(Command::Rules(c)) => cmd_rules::run(&b, c),
        Some(Command::Trust(a)) => cmd_trust::run(&b, a),
        Some(Command::Safe(c)) => cmd_lists::safe(&b, c),
        Some(Command::Terms(c)) => cmd_lists::terms(&b, c),
        Some(Command::Config(c)) => cmd_config::run(&b, c),
        Some(Command::Vault(c)) => cmd_vault::run(&b, c),
        Some(Command::Setup(c)) => cmd_setup::run(&b, c),
        // Detection only: no vault, and no key for one.
        Some(Command::Serve(_)) => Session::without_vault(b).and_then(|s| cmd_serve::run(&s)),
        // Commands that scan text.
        cmd => extra_terms(b, &cli.redact)
            .and_then(Session::from_base)
            .and_then(|s| match cmd {
                None => cmd_redact::run(&s, &cli.redact),
                Some(Command::Scan(a)) => cmd_scan::run(&s, a),
                Some(Command::Unredact(a)) => cmd_unredact::run(&s, a),
                Some(Command::Explain(a)) => cmd_explain::run(&s, a),
                Some(_) => unreachable!("handled above"),
            }),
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
