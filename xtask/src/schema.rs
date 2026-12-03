//! JSON schema for config files, for editor autocomplete (Taplo / Even Better TOML).

use std::process::ExitCode;

use nymize_core::ConfigFile;

pub const PATH: &str = "schema/nymize-config.v1.json";

/// Renders the schema as pretty JSON with a trailing newline.
pub fn render() -> String {
    let mut schema = schemars::schema_for!(ConfigFile);
    schema.insert("title".into(), "nymize config (version 1)".into());
    schema.insert(
        "description".into(),
        "Config and rule file for nymize: ~/.config/nymize/config.toml, .nymize.toml, or built-in packs."
            .into(),
    );
    let value = serde_json::to_value(&schema).expect("schema serializes");
    let mut s = serde_json::to_string_pretty(&sorted(value)).expect("schema serializes");
    s.push('\n');
    s
}

/// Sorts object keys recursively. Without this the output depends on
/// whether serde_json's `preserve_order` feature is on in the build (the
/// CLI turns it on to keep the key order of settings files it edits, so a
/// workspace build and an xtask-only build would disagree).
fn sorted(v: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut entries: Vec<(String, Value)> = m.into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            Value::Object(entries.into_iter().map(|(k, v)| (k, sorted(v))).collect())
        }
        Value::Array(a) => Value::Array(a.into_iter().map(sorted).collect()),
        other => other,
    }
}

pub fn run(check: bool) -> ExitCode {
    let path = crate::root().join(PATH);
    let new = render();
    let old = std::fs::read_to_string(&path).unwrap_or_default();
    if old == new {
        println!("{PATH} is up to date");
        return ExitCode::SUCCESS;
    }
    if check {
        eprintln!("{PATH} is out of date; run `cargo xtask gen-schema`");
        return ExitCode::FAILURE;
    }
    std::fs::write(&path, new).expect("write schema");
    println!("wrote {PATH}");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    #[test]
    fn checked_in_schema_is_up_to_date() {
        let path = crate::root().join(super::PATH);
        let on_disk = std::fs::read_to_string(path).unwrap_or_default();
        assert!(
            on_disk == super::render(),
            "schema is out of date; run `cargo xtask gen-schema`"
        );
    }
}
