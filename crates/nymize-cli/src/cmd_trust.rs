//! `nymize trust [--show|--revoke]`: let this project's `.nymize.toml`
//! weaken protection. Trust is tied to the file's exact contents; any change
//! makes it untrusted again.

use std::fmt::Write as _;
use std::process::ExitCode;

use nymize_platform::TrustStore;
use nymize_platform::fsutil::sha256_hex;

use crate::args::TrustArgs;
use crate::error::{CliError, Result};
use crate::io::{print, print_json};
use crate::prompt::Prompter;
use crate::session::Base;

pub fn run(base: &Base, a: &TrustArgs) -> Result<ExitCode> {
    let Some(pc) = &base.loaded.project_config else {
        let msg = match &base.loaded.project {
            Some(_) => "this project has no .nymize.toml; nothing to trust",
            None => "not inside a project (no .git or .nymize.toml above this directory)",
        };
        if base.global.json {
            print_json(&serde_json::json!({ "version": 1, "file": null, "message": msg }))?;
        } else {
            say!("{msg}");
        }
        return Ok(ExitCode::SUCCESS);
    };
    let shown = base.display_path(&pc.path);
    let mut store = TrustStore::open(&base.dirs).map_err(CliError::config)?;

    if a.revoke {
        let was = store.revoke(&pc.path);
        store.save().map_err(CliError::config)?;
        say!(
            "{shown}: {}",
            if was {
                "no longer trusted; its weakening settings are ignored"
            } else {
                "was not trusted"
            }
        );
        return Ok(ExitCode::SUCCESS);
    }

    let outdated = !pc.trusted && store.entry(&pc.path).is_some();
    if base.global.json {
        print_json(&serde_json::json!({
            "version": 1,
            "file": shown,
            "sha256": pc.sha256,
            "trusted": pc.trusted && !pc.weakenings.is_empty(),
            "changed_since_trusted": outdated,
            "weakening": pc.weakenings.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }))?;
        if a.show || pc.weakenings.is_empty() || pc.trusted {
            return Ok(ExitCode::SUCCESS);
        }
    }

    let mut o = String::new();
    if pc.weakenings.is_empty() {
        let _ = writeln!(
            o,
            "{shown} has no settings that weaken protection; nothing to trust"
        );
    } else {
        let state = if pc.trusted {
            "trusted"
        } else if outdated {
            "not trusted (changed since it was trusted)"
        } else {
            "not trusted"
        };
        let _ = writeln!(o, "{shown}: {state}");
        let _ = writeln!(o, "settings that weaken protection:");
        for w in &pc.weakenings {
            let _ = writeln!(o, "  - {w}");
        }
    }
    if !base.global.json {
        print(&o)?;
    }
    if a.show || pc.weakenings.is_empty() || pc.trusted {
        return Ok(ExitCode::SUCCESS);
    }

    let mut p = Prompter::new();
    let q = format!(
        "Apply these settings? Anyone who can change {shown} could otherwise use it to\n\
         switch off detection; trust lasts until the file changes."
    );
    if !p.confirm(&q, a.yes)? {
        say!("cancelled; nothing changed");
        return Ok(ExitCode::SUCCESS);
    }
    // The file must still be what was shown.
    let now = std::fs::read(&pc.path).map_err(|e| CliError::io_on(&shown, e))?;
    if sha256_hex(&now) != pc.sha256 {
        return Err(CliError::config(format!(
            "{shown} changed while waiting for confirmation; run `nymize trust` again"
        )));
    }
    store.trust(&pc.path, &pc.sha256);
    store.save().map_err(CliError::config)?;
    say!("trusted {shown} (sha256 {}…)", &pc.sha256[..12]);
    Ok(ExitCode::SUCCESS)
}
