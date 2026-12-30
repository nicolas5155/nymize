//! `nymize-desktop --self-test`: redact and restore fake text through the
//! bundled CLI, in throwaway config and data directories (never the user's
//! vault or keychain). Used by the Release workflow on the built app.

use std::io::Write;

use crate::cli::{Cli, Custom, Opts, Term};

pub fn run() -> i32 {
    let mut err = std::io::stderr().lock();
    match check() {
        Ok(msg) => {
            let _ = writeln!(err, "self-test passed: {msg}");
            0
        }
        Err(e) => {
            let _ = writeln!(err, "self-test FAILED: {e}");
            1
        }
    }
}

fn check() -> Result<String, String> {
    let dir = std::env::temp_dir().join(format!("nymize-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let result = check_in(&dir);
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn check_in(dir: &std::path::Path) -> Result<String, String> {
    let cli = Cli::bundled()?
        .with_env("NYMIZE_CONFIG_DIR", dir.join("config"))
        .with_env("NYMIZE_DATA_DIR", dir.join("data"))
        .with_env("NYMIZE_NO_KEYCHAIN", "1");
    let version = cli.version()?;
    // Fake values, assembled here so no secret-shaped string is committed.
    let password = ["Xk9p", "Q2mZ", "7vLr"].concat();
    let text = format!("db password={password}\nmail jane.doe@acme-corp.io\n");
    let opts = Opts {
        cwd: dir.to_path_buf(),
        level: None,
    };
    let r = cli.redact(&text, &opts, &[], &[], &[])?;
    if r.output.contains(&password) || r.replaced < 2 {
        return Err(format!("redaction kept a value ({} replaced)", r.replaced));
    }
    let u = cli.restore(&r.output, &opts)?;
    if u.output != text || !u.unknown.is_empty() {
        return Err("restore did not give back the original text".into());
    }
    let replaced = r.replaced;
    // Always ignore the address, always hide a term; then undo both.
    let mail = "jane.doe@acme-corp.io".to_owned();
    let term = Term {
        value: "Project Larkspur".into(),
        name: Some("project x".into()),
        text: None,
    };
    let text = format!("{mail} works on {}\n", term.value);
    // Hide the term in one run only.
    let r = cli.redact(&text, &opts, &[], std::slice::from_ref(&term), &[])?;
    if !r.output.contains("<PROJECT_X_1>") || r.output.contains(&term.value) {
        return Err("redacting a selection once did not apply".into());
    }
    // The same with the user's own text instead of a placeholder.
    let own = Custom {
        rule_id: "term".into(),
        value: term.value.clone(),
        text: "the client".into(),
    };
    let r = cli.redact(&text, &opts, &[], std::slice::from_ref(&term), &[own])?;
    if !r.output.ends_with(" works on the client\n") {
        return Err("replacing a selection with own text did not apply".into());
    }
    if !cli
        .redact(&text, &opts, &[], &[], &[])?
        .output
        .contains(&term.value)
    {
        return Err("a selection redacted once was hidden again".into());
    }
    cli.safe(std::slice::from_ref(&mail), true, &opts)?;
    cli.term(&term, true, &opts)?;
    let r = cli.redact(&text, &opts, &[], &[], &[])?;
    if !r.output.contains(&mail) || !r.output.contains("<PROJECT_X_1>") {
        return Err("the safe value or the term did not apply".into());
    }
    cli.safe(std::slice::from_ref(&mail), false, &opts)?;
    cli.term(&term, false, &opts)?;
    let r = cli.redact(&text, &opts, &[], &[], &[])?;
    if r.output.contains(&mail) || !r.output.contains(&term.value) {
        return Err("removing the safe value or the term did not apply".into());
    }
    // Always use the user's own text for it.
    let exact = Term {
        name: None,
        text: Some("the client".into()),
        ..term
    };
    cli.term(&exact, true, &opts)?;
    let r = cli.redact(&text, &opts, &[], &[], &[])?;
    cli.term(&exact, false, &opts)?;
    if !r.output.ends_with(" works on the client\n") || !r.findings.iter().any(|f| f.custom) {
        return Err("saving own text for a term did not apply".into());
    }
    Ok(format!(
        "{version}, {replaced} values replaced and restored, ignore and redact-selection work"
    ))
}
