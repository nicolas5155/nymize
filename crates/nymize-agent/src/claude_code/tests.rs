use std::collections::HashMap;

use nymize_core::testgen::Gen;
use nymize_core::{
    Action, Client, Engine, EngineOptions, MemoryStore, Redacted, ScanContext, compile_rules,
};
use serde_json::{Value, json};

use super::prompt::mentions;
use super::tools::testing::{flat, strip};
use super::*;

struct Fake {
    engine: Engine,
    store: MemoryStore,
    files: HashMap<String, Vec<u8>>,
    blocked: HashMap<String, (u64, Action)>,
    now: u64,
    cleaned: Option<Vec<u8>>,
    safe: Vec<String>,
}

impl Fake {
    fn new() -> Fake {
        let files = nymize_rules::load(None).unwrap();
        let engine = Engine::with_options(
            compile_rules(&files).unwrap(),
            [7; 32],
            EngineOptions::from_files(&files).unwrap(),
        );
        Fake {
            engine,
            store: MemoryStore::new(),
            files: HashMap::new(),
            blocked: HashMap::new(),
            now: 1_000_000,
            cleaned: None,
            safe: Vec::new(),
        }
    }
}

impl Host for Fake {
    fn engine(&self) -> &Engine {
        &self.engine
    }
    fn context(&self, path: Option<&str>) -> ScanContext {
        ScanContext {
            path: path.map(str::to_owned),
            client: Client::Agent("claude-code"),
            ..ScanContext::default()
        }
    }
    fn redact(&mut self, text: &[u8], ctx: &ScanContext) -> Redacted {
        self.engine.redact(text, ctx, &mut self.store)
    }
    fn read_file(&self, path: &str, max: u64) -> FileProbe {
        match self.files.get(path) {
            Some(t) if t.len() as u64 > max => FileProbe::TooLarge,
            Some(t) => FileProbe::Text(t.clone()),
            None => FileProbe::Unavailable,
        }
    }
    fn now(&self) -> u64 {
        self.now
    }
    fn put_blocked(&mut self, sha256: &str, max_action: Action, at: u64) {
        self.blocked.insert(sha256.to_owned(), (at, max_action));
    }
    fn take_blocked(&mut self, sha256: &str) -> Option<(u64, Action)> {
        self.blocked.remove(sha256)
    }
    fn save_cleaned(&mut self, text: &[u8]) -> Saved {
        self.cleaned = Some(text.to_vec());
        Saved {
            file: Some("cleaned.txt".into()),
            clipboard: false,
        }
    }
    fn remember_safe(&mut self, hashes: &[String]) -> Result<String, String> {
        self.safe.extend(hashes.iter().cloned());
        Ok("config.toml".into())
    }
    fn session_notes(&mut self) -> Vec<String> {
        vec!["a note".into()]
    }
}

fn run(host: &mut Fake, event: Event, payload: Value) -> Option<Value> {
    handle(event, &payload, host).unwrap()
}

fn prompt(p: &str) -> Value {
    json!({ "hook_event_name": "UserPromptSubmit", "cwd": "/p", "prompt": p })
}

/// A password line the key/value layer replaces at the balanced level.
fn password(g: &mut Gen) -> String {
    format!("db_password={}", g.generate("alnum24").unwrap())
}

/// A generated private key (critical: never sent as-is).
fn pem(g: &mut Gen) -> String {
    let kind = "RSA PRIVATE KEY";
    let body: Vec<String> = (0..4).map(|_| g.generate("b64x64").unwrap()).collect();
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        body.join("\n")
    )
}

fn s(v: &Value, ptr: &str) -> String {
    v.pointer(ptr)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no string at {ptr} in {v}"))
        .to_owned()
}

#[test]
fn event_names() {
    for e in Event::ALL {
        assert_eq!(e.as_str().parse::<Event>().unwrap(), *e);
    }
    assert_eq!("pre-tool-use".parse::<Event>().unwrap(), Event::PreToolUse);
    assert!("Stop".parse::<Event>().is_err());
    let mut h = Fake::new();
    let err = handle(
        Event::PreToolUse,
        &json!({"hook_event_name": "PostToolUse"}),
        &mut h,
    )
    .unwrap_err();
    assert!(err.0.contains("PostToolUse"));
}

#[test]
fn session_start_gives_context_and_notes() {
    let mut h = Fake::new();
    let v = run(
        &mut h,
        Event::SessionStart,
        json!({"hook_event_name": "SessionStart"}),
    )
    .unwrap();
    assert_eq!(
        s(&v, "/hookSpecificOutput/additionalContext"),
        PLACEHOLDER_CONTEXT
    );
    assert_eq!(s(&v, "/systemMessage"), "nymize: a note");
}

#[test]
fn clean_prompt_passes() {
    let mut h = Fake::new();
    assert_eq!(
        run(&mut h, Event::UserPromptSubmit, prompt("fix the build")),
        None
    );
}

#[test]
fn prompt_block_then_allow() {
    let mut h = Fake::new();
    let mut g = Gen::new(1);
    let line = password(&mut g);
    let text = format!("please check {line}");
    let v = run(&mut h, Event::UserPromptSubmit, prompt(&text)).unwrap();
    assert_eq!(v["decision"], "block");
    assert_eq!(v["hookSpecificOutput"]["suppressOriginalPrompt"], true);
    let reason = s(&v, "/reason");
    assert!(!reason.contains(&line), "raw value in reason");
    assert!(reason.contains("db_password=<PASSWORD_1>"), "{reason}");
    assert!(reason.contains("nymize:allow"));
    let cleaned = String::from_utf8(h.cleaned.clone().unwrap()).unwrap();
    assert_eq!(cleaned, "please check db_password=<PASSWORD_1>");

    // Resubmitted unchanged: allowed once.
    let again = format!("{ALLOW}{text}");
    let v = run(&mut h, Event::UserPromptSubmit, prompt(&again)).unwrap();
    assert!(v.get("decision").is_none());
    assert!(s(&v, "/hookSpecificOutput/additionalContext").contains("confirmed"));
    // The record is used up: a second resubmission is blocked again.
    let v = run(&mut h, Event::UserPromptSubmit, prompt(&again)).unwrap();
    assert_eq!(v["decision"], "block");
    assert!(s(&v, "/reason").contains("unchanged prompt within 10 minutes"));
}

#[test]
fn allow_expires_and_needs_the_same_text() {
    let mut h = Fake::new();
    let mut g = Gen::new(2);
    let text = password(&mut g);
    run(&mut h, Event::UserPromptSubmit, prompt(&text)).unwrap();
    let edited = format!("{ALLOW}{text} ");
    assert_eq!(
        run(&mut h, Event::UserPromptSubmit, prompt(&edited)).unwrap()["decision"],
        "block"
    );
    run(&mut h, Event::UserPromptSubmit, prompt(&text)).unwrap();
    h.now += PENDING_TTL_SECS + 1;
    let v = run(
        &mut h,
        Event::UserPromptSubmit,
        prompt(&format!("{ALLOW}{text}")),
    )
    .unwrap();
    assert_eq!(v["decision"], "block");
}

#[test]
fn allow_always_remembers_hashes() {
    let mut h = Fake::new();
    let mut g = Gen::new(3);
    let text = password(&mut g);
    run(&mut h, Event::UserPromptSubmit, prompt(&text)).unwrap();
    let v = run(
        &mut h,
        Event::UserPromptSubmit,
        prompt(&format!("{ALLOW_ALWAYS}{text}")),
    )
    .unwrap();
    assert!(s(&v, "/systemMessage").contains("1 value was added to the safe list"));
    let value = text.split_once('=').unwrap().1;
    assert_eq!(h.safe, [nymize_core::safe_hash(value.as_bytes())]);
}

#[test]
fn critical_prompt_cannot_be_sent_as_is() {
    let mut h = Fake::new();
    let mut g = Gen::new(4);
    let text = format!("my key:\n{}", pem(&mut g));
    let v = run(&mut h, Event::UserPromptSubmit, prompt(&text)).unwrap();
    let reason = s(&v, "/reason");
    assert!(reason.contains("cannot be sent as written"), "{reason}");
    assert!(!reason.contains("nymize:allow"));
    let v = run(
        &mut h,
        Event::UserPromptSubmit,
        prompt(&format!("{ALLOW}{text}")),
    )
    .unwrap();
    assert_eq!(v["decision"], "block");
    assert!(s(&v, "/reason").contains("never sent as-is"));
}

#[test]
fn file_mentions_are_scanned() {
    let mut h = Fake::new();
    let mut g = Gen::new(5);
    let line = password(&mut g);
    h.files.insert(
        "conf/app.env".into(),
        format!("# app\n{line}\n").into_bytes(),
    );
    let v = run(
        &mut h,
        Event::UserPromptSubmit,
        prompt("what is wrong with @conf/app.env?"),
    )
    .unwrap();
    let reason = s(&v, "/reason");
    assert!(reason.contains("conf/app.env:2: "), "{reason}");
    assert!(reason.contains("ask without the @"));
    assert!(!reason.contains("Cleaned prompt"));
    assert!(h.cleaned.is_none());
}

#[test]
fn mention_parsing() {
    assert_eq!(
        mentions("see @src/a.rs, @\"my dir/b.txt\" and @c.md#L3-9. mail me@x.org (@d)"),
        ["src/a.rs", "my dir/b.txt", "c.md", "d"]
    );
    assert!(mentions("no mentions").is_empty());
}

#[test]
fn expansion_blocks_arguments() {
    let mut h = Fake::new();
    let mut g = Gen::new(6);
    let args = password(&mut g);
    let v = run(
        &mut h,
        Event::UserPromptExpansion,
        json!({"hook_event_name": "UserPromptExpansion", "command_name": "deploy",
               "command_args": args, "prompt": format!("/deploy {args}")}),
    )
    .unwrap();
    assert_eq!(v["decision"], "block");
    let reason = s(&v, "/reason");
    assert!(reason.starts_with("nymize blocked /deploy"));
    assert!(reason.contains("db_password=<PASSWORD_1>") && !reason.contains(&args));
}

fn pre(tool: &str, input: Value) -> Value {
    json!({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input})
}

#[test]
fn pre_read_denies_critical_files() {
    let mut h = Fake::new();
    let mut g = Gen::new(7);
    let key = pem(&mut g);
    h.files.insert("/p/id_rsa".into(), key.clone().into_bytes());
    let v = run(
        &mut h,
        Event::PreToolUse,
        pre("Read", json!({"file_path": "/p/id_rsa"})),
    )
    .unwrap();
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = s(&v, "/hookSpecificOutput/permissionDecisionReason");
    assert!(
        reason.contains("line 1: ") && !reason.contains(&key[40..60]),
        "{reason}"
    );
    // Files with replaceable values are read; the output gets redacted.
    h.files
        .insert("/p/db.env".into(), password(&mut g).into_bytes());
    assert_eq!(
        run(
            &mut h,
            Event::PreToolUse,
            pre("Read", json!({"file_path": "/p/db.env"}))
        ),
        None
    );
    assert_eq!(
        run(
            &mut h,
            Event::PreToolUse,
            pre("Read", json!({"file_path": "/p/missing"}))
        ),
        None
    );
}

#[test]
fn pre_bash_asks_for_risky_commands() {
    let mut h = Fake::new();
    let v = run(
        &mut h,
        Event::PreToolUse,
        pre("Bash", json!({"command": "cat .env"})),
    )
    .unwrap();
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "ask");
    assert!(s(&v, "/hookSpecificOutput/permissionDecisionReason").contains("reads .env"));
    assert_eq!(
        run(
            &mut h,
            Event::PreToolUse,
            pre("Bash", json!({"command": "ls"}))
        ),
        None
    );
    assert_eq!(
        run(
            &mut h,
            Event::PreToolUse,
            pre("Grep", json!({"pattern": "x"}))
        ),
        None
    );
}

fn post(tool: &str, response: Value) -> Value {
    json!({"hook_event_name": "PostToolUse", "tool_name": tool,
           "tool_input": {"file_path": "/p/app.env"}, "tool_response": response})
}

#[test]
fn post_keeps_the_shape() {
    let mut h = Fake::new();
    let mut g = Gen::new(8);
    let line = password(&mut g);
    let resp = json!({"type": "text", "file": {"filePath": "/p/app.env", "content": format!("{line}\n"),
                      "numLines": 2, "startLine": 1, "totalLines": 2}});
    let v = run(&mut h, Event::PostToolUse, post("Read", resp.clone())).unwrap();
    let out = &v["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(out["file"]["content"], "db_password=<PASSWORD_1>\n");
    let mut expect = resp;
    expect["file"]["content"] = out["file"]["content"].clone();
    assert_eq!(*out, expect);
    assert!(s(&v, "/systemMessage").contains("replaced 1 value in Read output (PASSWORD)"));

    // MCP content blocks and error strings.
    let v = run(
        &mut h,
        Event::PostToolUse,
        post("mcp__x__y", json!([{"type": "text", "text": line.clone()}])),
    )
    .unwrap();
    assert_eq!(
        v["hookSpecificOutput"]["updatedToolOutput"],
        json!([{"type": "text", "text": "db_password=<PASSWORD_1>"}])
    );
    let v = run(&mut h, Event::PostToolUse, post("Bash", json!(line))).unwrap();
    assert_eq!(
        v["hookSpecificOutput"]["updatedToolOutput"],
        "db_password=<PASSWORD_1>"
    );
    // Nothing found: no output.
    assert_eq!(
        run(
            &mut h,
            Event::PostToolUse,
            post("Bash", json!({"stdout": "ok", "stderr": ""}))
        ),
        None
    );
    // Images are left alone.
    assert_eq!(
        run(
            &mut h,
            Event::PostToolUse,
            post("Read", json!({"type": "image", "file": {"base64": line}}))
        ),
        None
    );
}

#[test]
fn batch_blocks_raw_values_only() {
    let mut h = Fake::new();
    let mut g = Gen::new(9);
    let line = password(&mut g);
    let call = |resp: Value| {
        json!({"hook_event_name": "PostToolBatch", "tool_calls": [
            {"tool_name": "Read", "tool_input": {"file_path": "/p/a"}, "tool_response": "1\tok\n"},
            {"tool_name": "Bash", "tool_input": {"command": "x"}, "tool_response": resp},
        ]})
    };
    assert_eq!(
        run(
            &mut h,
            Event::PostToolBatch,
            call(json!("db_password=<PASSWORD_1>"))
        ),
        None
    );
    let v = run(&mut h, Event::PostToolBatch, call(json!(line))).unwrap();
    assert_eq!(v["decision"], "block");
    let reason = s(&v, "/reason");
    assert!(reason.contains("Bash: ") && reason.contains("/rewind") && !reason.contains(&line));
    let v = run(
        &mut h,
        Event::PostToolBatch,
        call(json!([{"type": "text", "text": line}])),
    );
    assert!(v.is_some());
}

#[test]
fn read_prefixes_and_flattening() {
    assert_eq!(strip("1\ta\n  12\tb\n3→c\nplain\n"), "a\nb\nc\nplain\n");
    // Key order depends on serde_json's preserve_order feature.
    let f = flat(&json!({"stdout": "a", "stderr": "b", "interrupted": false, "type": "x"}));
    assert!(f == "a\nb" || f == "b\na", "{f}");
}

#[test]
fn failures_fail_closed() {
    // Prompts: a JSON block that keeps the raw prompt out of the transcript.
    let (v, code) = failure(Event::UserPromptSubmit, None, "bad config");
    let v = v.unwrap();
    assert_eq!(code, 0);
    assert_eq!(v["decision"], "block");
    assert_eq!(v["hookSpecificOutput"]["suppressOriginalPrompt"], true);
    assert!(
        v["reason"]
            .as_str()
            .unwrap()
            .starts_with("nymize: bad config\n")
    );
    let (v, code) = failure(Event::UserPromptExpansion, None, "bad config");
    let v = v.unwrap();
    assert_eq!((v["decision"].as_str(), code), (Some("block"), 0));
    assert_eq!(v["hookSpecificOutput"]["suppressOriginalPrompt"], true);
    assert_eq!(failure(Event::PreToolUse, None, "bad config"), (None, 2));
    let payload = post(
        "Bash",
        json!({"stdout": "secret", "stderr": "", "isImage": false}),
    );
    let (v, code) = failure(Event::PostToolUse, Some(&payload), "bad config");
    assert_eq!(code, 0);
    let out = &v.unwrap()["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(out["stdout"], "[output withheld: nymize: bad config]");
    assert_eq!(out["stderr"], "");
    assert_eq!(out["isImage"], false);
    let (v, code) = failure(Event::SessionStart, None, "bad config");
    assert_eq!(code, 0);
    assert!(
        v.unwrap()["systemMessage"]
            .as_str()
            .unwrap()
            .contains("bad config")
    );
}
