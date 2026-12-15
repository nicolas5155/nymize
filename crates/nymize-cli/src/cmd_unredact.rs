//! `nymize unredact [FILE]`: restore values behind known placeholders.

use std::process::ExitCode;

use nymize_core::unredact;
use nymize_platform::VaultHandle;
use serde::Serialize;

use crate::args::UnredactArgs;
use crate::error::{CliError, Result, code};
use crate::io::{Input, Output};
use crate::session::{Session, VaultChoice, note};

/// Unknown placeholders listed by name on stderr (the rest are counted).
const LIST_UNKNOWN: usize = 10;

pub fn run(s: &Session, a: &UnredactArgs) -> Result<ExitCode> {
    let VaultChoice::On { name, key, ttl } = &s.vault else {
        return Err(CliError::vault(
            "the vault is off (--no-vault or [vault] enabled = false): there is nothing to restore from",
        ));
    };
    if s.global.json && a.clipboard {
        return Err(CliError::usage(
            "--json cannot be combined with --clipboard (the JSON carries the output)",
        ));
    }
    let input = Input::from_arg(a.file.as_deref(), a.clipboard);
    let text = input.read_all()?;
    let vault = VaultHandle::open(&s.dirs, name, key.clone(), *ttl)?;
    let u = unredact(&text, &vault);
    // Saves expiry clean-up, if any, and unlocks.
    vault.save()?;
    if s.global.json {
        #[derive(Serialize)]
        struct Doc<'a> {
            version: u32,
            output: String,
            restored: usize,
            unknown: &'a [String],
            vault: &'a str,
        }
        let doc = Doc {
            version: 1,
            output: String::from_utf8_lossy(&u.output).into_owned(),
            restored: u.restored,
            unknown: &u.unknown,
            vault: name,
        };
        let mut json = serde_json::to_vec_pretty(&doc).map_err(CliError::io)?;
        json.push(b'\n');
        let mut out = Output::open(a.output.as_deref())?;
        out.write(&json)?;
        out.flush()?;
    } else if a.clipboard {
        nymize_platform::clipboard::write(&u.output)?;
    } else {
        let mut out = Output::open(a.output.as_deref())?;
        out.write(&u.output)?;
        out.flush()?;
    }
    let notes = !s.global.quiet && !s.global.json;
    if notes && (s.global.verbose || u.restored > 0 || !u.unknown.is_empty()) {
        note(&format!("restored {} placeholder(s)", u.restored));
    }
    if notes && !u.unknown.is_empty() {
        let mut list = u.unknown[..u.unknown.len().min(LIST_UNKNOWN)].join(", ");
        if u.unknown.len() > LIST_UNKNOWN {
            list.push_str(&format!(", … ({} more)", u.unknown.len() - LIST_UNKNOWN));
        }
        note(&format!(
            "{} placeholder(s) not in vault {name:?}, left as they were: {list}",
            u.unknown.len()
        ));
    }
    Ok(if a.strict && !u.unknown.is_empty() {
        ExitCode::from(code::CONFIG)
    } else {
        ExitCode::SUCCESS
    })
}
