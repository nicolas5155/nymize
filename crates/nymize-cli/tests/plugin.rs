//! The Claude Code plugin package (plugin/nymize): manifest and hooks match
//! the CLI, and the hook shim finds nymize, checks its version and fails
//! closed (or open, if configured).

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::Env;
use nymize_agent::claude_code::Event;
use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn json(rel: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(root().join(rel)).unwrap()).unwrap()
}

#[test]
fn manifest_matches_the_cli() {
    let plugin = json("plugin/nymize/.claude-plugin/plugin.json");
    assert_eq!(plugin["name"], "nymize");
    assert_eq!(plugin["version"], env!("CARGO_PKG_VERSION"));
    // The macOS app ships with this CLI: same version.
    let app = std::fs::read_to_string(root().join("apps/desktop/Cargo.toml")).unwrap();
    let app_version = app
        .lines()
        .find_map(|l| l.strip_prefix("version = "))
        .map(|v| v.trim_matches('"'));
    assert_eq!(
        app_version,
        Some(env!("CARGO_PKG_VERSION")),
        "apps/desktop/Cargo.toml"
    );
    let market = json(".claude-plugin/marketplace.json");
    assert_eq!(market["plugins"][0]["source"], "./plugin/nymize");

    // Every event the CLI handles is hooked, with the shim, failing closed.
    let hooks = json("plugin/nymize/hooks/hooks.json");
    let map = hooks["hooks"].as_object().unwrap();
    for e in Event::ALL {
        let entries = map
            .get(e.as_str())
            .unwrap_or_else(|| panic!("{e} not hooked"));
        let h = &entries[0]["hooks"][0];
        assert_eq!(h["command"], "${CLAUDE_PLUGIN_ROOT}/scripts/nymize-hook");
        assert_eq!(h["args"], serde_json::json!([e.as_str()]));
        assert_eq!(h["onFailure"], "block");
    }
    assert_eq!(map.len(), Event::ALL.len());

    // The shim accepts this CLI version.
    let shim = std::fs::read_to_string(root().join("plugin/nymize/scripts/nymize-hook")).unwrap();
    let (major, rest) = env!("CARGO_PKG_VERSION").split_once('.').unwrap();
    let minor = rest.split('.').next().unwrap();
    assert!(shim.contains(&format!("\nwant={major}.{minor}\n")));
}

/// Runs the shim with a fresh environment (no nymize on PATH).
fn shim(e: &Env, event: &str, opts: &[(&str, &str)], stdin: &str) -> common::Out {
    let mut c = Command::new(root().join("plugin/nymize/scripts/nymize-hook"));
    c.arg(event)
        .current_dir(&e.proj)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", e.tmp.path().join("home"))
        .env("NYMIZE_CONFIG_DIR", e.tmp.path().join("cfg"))
        .env("NYMIZE_DATA_DIR", e.tmp.path().join("data"))
        .env("NYMIZE_NO_KEYCHAIN", "1")
        .env("NYMIZE_NO_CLIPBOARD", "1");
    for (k, v) in opts {
        c.env(k, v);
    }
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    common::Out {
        code: o.status.code().unwrap_or(-1),
        stdout: e.norm(&String::from_utf8_lossy(&o.stdout)),
        stderr: e.norm(&String::from_utf8_lossy(&o.stderr)),
    }
}

#[test]
fn shim_runs_the_cli_and_fails_closed() {
    let e = Env::new();
    let bin = env!("CARGO_BIN_EXE_nymize");
    let start = format!(
        r#"{{"hook_event_name":"SessionStart","cwd":{:?},"source":"startup"}}"#,
        e.proj
    );
    let path = ("CLAUDE_PLUGIN_OPTION_NYMIZE_PATH", bin);

    let o = shim(&e, "SessionStart", &[path], &start);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(o.stdout.contains("additionalContext"));

    let o = shim(
        &e,
        "PostToolUse",
        &[path],
        r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":"ok","stderr":""}}"#,
    );
    assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{o:?}");

    // Missing binary: blocks (exit 2) with an install hint.
    let gone = ("CLAUDE_PLUGIN_OPTION_NYMIZE_PATH", "/nonexistent/nymize");
    let o = shim(&e, "PreToolUse", &[gone], "{}");
    assert_eq!(o.code, 2);
    assert!(o.stderr.contains("not executable") && o.stderr.contains("cargo install"));
    let o = shim(&e, "PreToolUse", &[], "{}");
    assert_eq!(o.code, 2);
    assert!(o.stderr.contains("nymize CLI was not found"), "{o:?}");
    // ... prompts with a JSON block that keeps the raw prompt out of the
    // transcript (exit 2 would not).
    for event in ["UserPromptSubmit", "UserPromptExpansion"] {
        let o = shim(&e, event, &[], "{}");
        assert_eq!(o.code, 0, "{o:?}");
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["decision"], "block");
        let reason = v["reason"].as_str().unwrap();
        assert!(reason.contains("not found") && reason.contains("cargo install"));
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], event);
        assert_eq!(v["hookSpecificOutput"]["suppressOriginalPrompt"], true);
    }

    // fail_mode=open: continue, and say so at session start.
    let open = ("CLAUDE_PLUGIN_OPTION_FAIL_MODE", "open");
    let o = shim(&e, "UserPromptSubmit", &[gone, open], "{}");
    assert_eq!((o.code, o.stdout.as_str()), (0, ""));
    let o = shim(&e, "SessionStart", &[gone, open], &start);
    assert_eq!(o.code, 0);
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    assert!(
        v["systemMessage"]
            .as_str()
            .unwrap()
            .contains("NOT redacted")
    );
    // ... and nymize's own failures do not block either.
    let o = shim(&e, "UserPromptSubmit", &[path, open], "not json");
    assert_eq!(o.code, 0);

    // A nymize the plugin does not know.
    let fake = e.tmp.path().join("old-nymize");
    std::fs::write(&fake, "#!/bin/sh\necho 'nymize 9.9.0'\n").unwrap();
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let o = shim(
        &e,
        "SessionStart",
        &[("CLAUDE_PLUGIN_OPTION_NYMIZE_PATH", fake.to_str().unwrap())],
        &start,
    );
    assert_eq!(o.code, 2);
    let minor = env!("CARGO_PKG_VERSION").rsplit_once('.').unwrap().0;
    assert!(
        o.stderr.contains(&format!("needs nymize {minor}.x")),
        "{o:?}"
    );
}
