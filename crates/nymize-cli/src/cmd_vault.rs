//! `nymize vault status|clear|ttl`.

use std::fmt::Write as _;
use std::process::ExitCode;

use nymize_platform::vault::{list, now, remove, vault_dir};
use nymize_platform::{GLOBAL, KeySource, VaultHandle};
use serde::Serialize;

use crate::args::{VaultClearArgs, VaultCommand, VaultTtlArgs};
use crate::cfgfile::Target;
use crate::cmd_config::fmt_ttl;
use crate::error::{CliError, Result};
use crate::io::{print, print_json};
use crate::prompt::Prompter;
use crate::session::{Base, note};

pub fn run(base: &Base, cmd: &VaultCommand) -> Result<ExitCode> {
    match cmd {
        VaultCommand::Status => status(base),
        VaultCommand::Clear(a) => clear(base, a),
        VaultCommand::Ttl(a) => ttl(base, a),
    }
}

/// Coarse age, stable enough for messages: `<1h`, `5h`, `3d`.
fn age(secs: u64) -> String {
    match secs {
        s if s < 3_600 => "<1h".into(),
        s if s < 86_400 => format!("{}h", s / 3_600),
        s => format!("{}d", s / 86_400),
    }
}

#[derive(Serialize)]
struct Status {
    version: u32,
    enabled: bool,
    name: String,
    /// "project" or "global" or "named".
    scope: &'static str,
    path: String,
    exists: bool,
    entries: Option<usize>,
    oldest_entry_age: Option<String>,
    ttl: String,
    key: Option<String>,
    other_vaults: usize,
}

fn status(base: &Base) -> Result<ExitCode> {
    let (enabled, ttl) = base.loaded.vault_settings();
    let name = base.vault_name()?;
    let scope = if base.global.vault.is_some() {
        "named"
    } else if name == GLOBAL {
        "global"
    } else {
        "project"
    };
    let path = vault_dir(&base.dirs).join(format!("{name}.vault"));
    let exists = path.is_file();
    let all = list(&base.dirs)?;
    let other_vaults = all.iter().filter(|n| **n != name).count();
    let (mut entries, mut oldest, mut key) = (None, None, None);
    if exists {
        // Only touch the key when there is something to open (status should
        // not create a key).
        let (k, source) = base.vault_key()?;
        key = Some(match source {
            KeySource::Keychain => "OS keychain".to_owned(),
            KeySource::File(p) => format!("key file {} (no OS keychain)", p.display()),
        });
        // Opened read-only: dropping the handle releases the lock unsaved.
        let h = VaultHandle::open(&base.dirs, &name, k, ttl)?;
        entries = Some(h.vault().len());
        oldest = h.vault().oldest().map(|t| age(now().saturating_sub(t)));
    }
    let s = Status {
        version: 1,
        enabled: enabled && !base.global.no_vault,
        name,
        scope,
        path: path.display().to_string(),
        exists,
        entries,
        oldest_entry_age: oldest,
        ttl: fmt_ttl(ttl),
        key,
        other_vaults,
    };
    if base.global.json {
        print_json(&s)?;
        return Ok(ExitCode::SUCCESS);
    }
    let mut o = String::new();
    if !s.enabled {
        let _ = writeln!(
            o,
            "vault:    off (placeholders last for one run and cannot be unredacted)"
        );
    }
    let what = match s.scope {
        "project" => "this project's vault",
        "global" => "global vault (outside any project)",
        _ => "named with --vault",
    };
    let _ = writeln!(o, "vault:    {} ({what})", s.name);
    let _ = writeln!(o, "file:     {}", s.path);
    match s.entries {
        Some(n) => {
            let _ = write!(o, "entries:  {n}");
            if let Some(a) = &s.oldest_entry_age {
                let _ = write!(o, " (oldest created {a} ago)");
            }
            o.push('\n');
        }
        None => {
            let _ = writeln!(o, "entries:  0 (no vault file yet)");
        }
    }
    let _ = writeln!(o, "ttl:      {} since last use", s.ttl);
    if let Some(k) = &s.key {
        let _ = writeln!(o, "key:      {k}");
    }
    let _ = writeln!(o, "other vaults: {}", s.other_vaults);
    print(&o)?;
    Ok(ExitCode::SUCCESS)
}

fn clear(base: &Base, a: &VaultClearArgs) -> Result<ExitCode> {
    let names = if a.all {
        list(&base.dirs)?
    } else {
        let n = base.vault_name()?;
        if vault_dir(&base.dirs).join(format!("{n}.vault")).is_file() {
            vec![n]
        } else {
            Vec::new()
        }
    };
    if names.is_empty() {
        say!("no vault to clear");
        return Ok(ExitCode::SUCCESS);
    }
    let what = if a.all {
        format!("all {} vault(s)", names.len())
    } else {
        format!("vault {}", names[0])
    };
    let q = format!(
        "Delete {what}? Text that still contains its placeholders can no longer be unredacted."
    );
    if !Prompter::new().confirm(&q, a.yes)? {
        say!("cancelled; nothing deleted");
        return Ok(ExitCode::SUCCESS);
    }
    let mut n = 0;
    for name in &names {
        if remove(&base.dirs, name)? {
            n += 1;
        }
    }
    say!("deleted {n} vault(s)");
    Ok(ExitCode::SUCCESS)
}

fn ttl(base: &Base, a: &VaultTtlArgs) -> Result<ExitCode> {
    let Some(new) = &a.ttl else {
        let (_, ttl) = base.loaded.vault_settings();
        print(&format!("{}\n", fmt_ttl(ttl)))?;
        return Ok(ExitCode::SUCCESS);
    };
    let secs = nymize_core::config::parse_duration(new).map_err(CliError::usage)?;
    // Default: the user config (the vault is per user, not per repository).
    let target = Target::choose(base, &a.scope, false)?;
    let text = target.read()?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| CliError::config(format!("{}: {e}", base.display_path(&target.path))))?;
    let vault = doc
        .entry("vault")
        .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()));
    let Some(table) = vault.as_table_like_mut() else {
        return Err(CliError::config(format!(
            "{}: `vault` is not a table",
            base.display_path(&target.path)
        )));
    };
    table.insert("ttl", toml_edit::value(new.as_str()));
    target.write(base, &doc.to_string())?;
    let shown = base.display_path(&target.path);
    say!(
        "vault ttl set to {} in {shown} (applies the next time the vault is opened)",
        fmt_ttl(secs)
    );
    // A later layer may still override it.
    if !target.project
        && let Some(pc) = &base.loaded.project_config
        && base.loaded.files.iter().any(|f| {
            matches!(f.origin, nymize_core::Origin::Project(_))
                && f.config.vault.as_ref().is_some_and(|v| v.ttl.is_some())
        })
    {
        note(&format!(
            "{} sets its own vault ttl, which takes precedence in this project",
            base.display_path(&pc.path)
        ));
    }
    Ok(ExitCode::SUCCESS)
}
