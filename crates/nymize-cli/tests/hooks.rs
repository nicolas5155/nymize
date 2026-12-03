//! `nymize hook claude-code <EVENT>` on the payloads captured from Claude
//! Code (testdata/hooks/claude-code), for every event and action.
//!
//! Each test snapshots a series of cases: the exit code, the response
//! (pretty-printed) and stderr. Sample secrets are generated at run time;
//! nothing secret-shaped is committed.

mod common;

use std::fmt::Write as _;

use common::Env;
use nymize_core::testgen::Gen;
use serde_json::{Value, json};

/// The test file Claude reads in the captured session.
const APP_ENV: &str =
    "DB_HOST=10.0.1.23\nDB_PASSWORD=FAKE-hunter2-not-real-9f8e7d\nCONTACT=jane.doe@example.org\n";

/// A captured payload, moved into the test project.
fn fixture(e: &Env, name: &str) -> Value {
    let path = format!(
        "{}/../../testdata/hooks/claude-code/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text.replace("/home/user/project", e.proj.to_str().unwrap())).unwrap()
}

fn pem(g: &mut Gen) -> String {
    let kind = "OPENSSH PRIVATE KEY";
    let body: Vec<String> = (0..4).map(|_| g.generate("b64x64").unwrap()).collect();
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        body.join("\n")
    )
}

/// Runs the hook and appends a snapshot section.
fn case(e: &Env, out: &mut String, title: &str, event: &str, payload: &Value) -> Value {
    let o = e.run(&["hook", "claude-code", event], Some(&payload.to_string()));
    let response: Value = if o.stdout.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&o.stdout).unwrap_or_else(|_| panic!("not JSON: {}", o.stdout))
    };
    let shown = if response.is_null() {
        "(no output)\n".to_owned()
    } else {
        format!("{}\n", serde_json::to_string_pretty(&response).unwrap())
    };
    let _ = write!(out, "### {title}\nexit: {}\n{}", o.code, e.norm(&shown));
    if !o.stderr.is_empty() {
        let _ = write!(out, "--- stderr\n{}", o.stderr);
    }
    out.push('\n');
    response
}

fn setup() -> Env {
    let e = Env::new();
    e.write("app.env", APP_ENV);
    e
}

fn reason(v: &Value) -> &str {
    v["reason"].as_str().unwrap()
}

#[test]
fn session_start() {
    let e = setup();
    let mut s = String::new();
    let p = fixture(&e, "sessionstart");
    case(&e, &mut s, "default", "SessionStart", &p);
    e.write(".nymize.toml", "version = 1\ndisable = [\"pii.email\"]\n");
    case(&e, &mut s, "untrusted project settings", "SessionStart", &p);
    e.write(".nymize.toml", "version = 1\nlevel = \"loud\"\n");
    case(&e, &mut s, "config error", "SessionStart", &p);
    insta::assert_snapshot!(s);
}

#[test]
fn user_prompt_submit() {
    let e = setup();
    let mut g = Gen::new(11);
    let mut s = String::new();
    let base = fixture(&e, "userpromptsubmit");
    let with = |text: &str| {
        let mut p = base.clone();
        p["prompt"] = json!(text);
        p
    };
    case(
        &e,
        &mut s,
        "clean (captured prompt)",
        "UserPromptSubmit",
        &base,
    );
    case(
        &e,
        &mut s,
        "warn: allowed with a note",
        "UserPromptSubmit",
        &with("write to jane.doe@example.org about the outage"),
    );

    let secret = format!(
        "why does login fail?\nsession_secret = {}",
        g.generate("alnum32").unwrap()
    );
    let v = case(
        &e,
        &mut s,
        "nymize: blocked, cleaned copy",
        "UserPromptSubmit",
        &with(&secret),
    );
    let cleaned =
        std::fs::read_to_string(e.tmp.path().join("data/claude-code/cleaned-prompt.txt")).unwrap();
    assert_eq!(
        cleaned,
        "why does login fail?\nsession_secret = <SESSION_1>"
    );
    assert!(!reason(&v).contains(&secret[30..]));
    case(
        &e,
        &mut s,
        "resubmitted with nymize:allow",
        "UserPromptSubmit",
        &with(&format!("nymize:allow {secret}")),
    );
    case(
        &e,
        &mut s,
        "nymize:allow again: the block was used up",
        "UserPromptSubmit",
        &with(&format!("nymize:allow {secret}")),
    );
    case(
        &e,
        &mut s,
        "nymize:allow-always",
        "UserPromptSubmit",
        &with(&format!("nymize:allow-always {secret}")),
    );
    let user = std::fs::read_to_string(e.tmp.path().join("cfg/config.toml")).unwrap();
    assert!(
        user.contains("[safe]") && user.contains("hashes = [\"sha256:"),
        "{user}"
    );
    case(
        &e,
        &mut s,
        "safe-listed value is no longer flagged",
        "UserPromptSubmit",
        &with(&secret),
    );

    let key = format!("please fix ssh with this key:\n{}", pem(&mut g));
    let v = case(
        &e,
        &mut s,
        "block: critical",
        "UserPromptSubmit",
        &with(&key),
    );
    assert!(!reason(&v).contains(&key[60..90]));
    case(
        &e,
        &mut s,
        "block: nymize:allow is refused",
        "UserPromptSubmit",
        &with(&format!("nymize:allow {key}")),
    );
    case(
        &e,
        &mut s,
        "@file mention",
        "UserPromptSubmit",
        &with("what is wrong in @app.env?"),
    );
    insta::assert_snapshot!(s);
}

#[test]
fn user_prompt_expansion() {
    let e = setup();
    let mut g = Gen::new(12);
    let mut s = String::new();
    let p = |args: &str| {
        json!({
            "session_id": "00000000-0000-0000-0000-000000000000",
            "cwd": e.proj,
            "permission_mode": "default",
            "hook_event_name": "UserPromptExpansion",
            "expansion_type": "slash_command",
            "command_name": "deploy",
            "command_args": args,
            "command_source": "plugin",
            "prompt": format!("/deploy {args}"),
        })
    };
    case(&e, &mut s, "clean", "UserPromptExpansion", &p("staging"));
    let args = format!("staging --token={}", g.generate("alnum32").unwrap());
    case(&e, &mut s, "blocked", "UserPromptExpansion", &p(&args));
    insta::assert_snapshot!(s);
}

#[test]
fn pre_tool_use() {
    let e = setup();
    let mut g = Gen::new(13);
    let mut s = String::new();
    let read = fixture(&e, "pretooluse-read");
    let bash = fixture(&e, "pretooluse-bash");
    case(
        &e,
        &mut s,
        "Read: values are redacted afterwards",
        "PreToolUse",
        &read,
    );
    e.write("id_ed25519", &pem(&mut g));
    let mut p = read.clone();
    p["tool_input"]["file_path"] = json!(e.proj.join("id_ed25519"));
    let v = case(&e, &mut s, "Read: private key is denied", "PreToolUse", &p);
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    p["tool_input"]["file_path"] = json!("missing.txt");
    case(&e, &mut s, "Read: missing file", "PreToolUse", &p);
    case(&e, &mut s, "Bash: cat app.env asks", "PreToolUse", &bash);
    let mut b = bash.clone();
    b["tool_input"]["command"] = json!("cargo test");
    case(&e, &mut s, "Bash: harmless", "PreToolUse", &b);
    case(
        &e,
        &mut s,
        "Grep: no opinion",
        "PreToolUse",
        &fixture(&e, "pretooluse-grep"),
    );

    // Strict for agents: low-confidence values ask, risky commands are denied.
    e.write(
        ".nymize.toml",
        "version = 1\n[levels]\nagent = \"strict\"\n",
    );
    e.write(
        "build.txt",
        &format!("build id {}\n", g.generate("alnum40").unwrap()),
    );
    p["tool_input"]["file_path"] = json!("build.txt");
    let v = case(&e, &mut s, "strict: Read asks", "PreToolUse", &p);
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask");
    case(&e, &mut s, "strict: Bash is denied", "PreToolUse", &bash);
    insta::assert_snapshot!(s);
}

#[test]
fn post_tool_use() {
    let e = setup();
    let mut s = String::new();
    let mut rewritten = Vec::new();
    for (name, tool) in [
        ("posttooluse-read", "Read"),
        ("posttooluse-bash", "Bash"),
        ("posttooluse-grep", "Grep"),
    ] {
        let v = case(&e, &mut s, tool, "PostToolUse", &fixture(&e, name));
        let out = &v["hookSpecificOutput"]["updatedToolOutput"];
        assert!(!out.to_string().contains("hunter2"));
        rewritten.push(out.clone());
    }
    let mut p = fixture(&e, "posttooluse-bash");
    p["tool_response"]["stdout"] = json!("all good");
    case(&e, &mut s, "nothing found", "PostToolUse", &p);
    let mut m = p.clone();
    m["tool_name"] = json!("mcp__db__query");
    m["tool_response"] =
        json!([{"type": "text", "text": "DB_PASSWORD=FAKE-hunter2-not-real-9f8e7d"}]);
    case(&e, &mut s, "MCP content blocks", "PostToolUse", &m);
    m["tool_name"] = json!("Bash");
    m["tool_response"] = json!("Error: login failed for DB_PASSWORD=FAKE-hunter2-not-real-9f8e7d");
    case(&e, &mut s, "failed call (error string)", "PostToolUse", &m);

    // The placeholders match across hooks: same vault.
    assert_eq!(
        rewritten[0]["file"]["content"]
            .as_str()
            .unwrap()
            .lines()
            .nth(1),
        Some("DB_PASSWORD=<PASSWORD_1>")
    );

    e.write(
        ".nymize.toml",
        "version = 1\n[[rules]]\nid = \"x\"\npattern = '('\n",
    );
    case(
        &e,
        &mut s,
        "config error: output withheld",
        "PostToolUse",
        &fixture(&e, "posttooluse-bash"),
    );
    insta::assert_snapshot!(s);
}

#[test]
fn post_tool_batch() {
    let e = setup();
    let mut s = String::new();
    let raw = fixture(&e, "posttoolbatch");
    case(
        &e,
        &mut s,
        "raw values (rewrite failed)",
        "PostToolBatch",
        &raw,
    );
    let mut clean = raw.clone();
    for call in clean["tool_calls"].as_array_mut().unwrap() {
        let t = call["tool_response"].as_str().unwrap();
        call["tool_response"] = json!(t.replace("FAKE-hunter2-not-real-9f8e7d", "<PASSWORD_1>"));
    }
    case(
        &e,
        &mut s,
        "rewritten output passes",
        "PostToolBatch",
        &clean,
    );
    insta::assert_snapshot!(s);
}

#[test]
fn bad_input_fails_closed() {
    let e = setup();
    let mut s = String::new();
    let o = e.run(
        &["hook", "claude-code", "UserPromptSubmit"],
        Some("not json"),
    );
    let _ = write!(s, "### payload is not JSON\n{}\n", o.snap());
    let o = e.run(
        &["hook", "claude-code", "PreToolUse"],
        Some(&fixture(&e, "userpromptsubmit").to_string()),
    );
    let _ = write!(s, "### wrong event\n{}\n", o.snap());
    let o = e.run(&["hook", "claude-code", "Stop"], Some("{}"));
    let _ = write!(s, "### unknown event\n{}\n", o.snap());
    e.write(".nymize.toml", "version = 1\nlevel = \"loud\"\n");
    let o = e.run(
        &["hook", "claude-code", "UserPromptSubmit"],
        Some(&fixture(&e, "userpromptsubmit").to_string()),
    );
    let _ = write!(s, "### config error blocks the prompt\n{}\n", o.snap());
    insta::assert_snapshot!(s);
}
