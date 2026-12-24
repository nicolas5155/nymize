//! `nymize serve --stdio`: protocol, offsets, placeholders and leaks.
//! Sample secrets are generated at run time.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::Stdio;

use common::{Env, Out};
use nymize_core::testgen::{Gen, expand};
use serde_json::{Value, json};

fn fake(template: &str, seed: u64) -> String {
    expand(template, &mut Gen::new(seed)).unwrap()
}

/// Sends the lines and returns the run with one parsed reply per line.
fn serve(e: &Env, args: &[&str], lines: &[String]) -> (Out, Vec<Value>) {
    let o = e.run(
        &[args, &["serve", "--stdio"]].concat(),
        Some(&(lines.join("\n") + "\n")),
    );
    assert_eq!(o.code, 0, "{}", o.stderr);
    let replies = o
        .stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (o, replies)
}

fn request(id: i64, texts: &[&str]) -> String {
    json!({"id": id, "texts": texts}).to_string()
}

/// The findings of one text as (value, kind).
fn found<'a>(text: &'a str, findings: &'a Value) -> Vec<(&'a str, &'a str)> {
    findings
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let at = |k: &str| usize::try_from(f[k].as_u64().unwrap()).unwrap();
            (&text[at("start")..at("end")], f["kind"].as_str().unwrap())
        })
        .collect()
}

#[test]
fn replies_have_the_documented_shape() {
    let e = Env::new();
    let o = e.run(
        &["serve", "--stdio"],
        // No newline after the last request.
        Some(
            "{\"id\":1,\"texts\":[\"jo@initech.io hi\",\"nothing\"]}\n{\"id\":-2,\"texts\":[]}\r\n{\"texts\":[\"\"],\"id\":3}",
        ),
    );
    assert_eq!(
        o.snap(),
        "exit: 0\n--- stdout\n\
         {\"id\":1,\"findings\":[[{\"start\":0,\"end\":13,\"kind\":\"EMAIL\"}],[]]}\n\
         {\"id\":-2,\"findings\":[]}\n\
         {\"id\":3,\"findings\":[[]]}\n\
         --- stderr\n"
    );
    assert_eq!(e.run(&["serve"], None).code, 2);
    assert_eq!(
        e.run(&["serve", "--stdio"], None).snap(),
        "exit: 0\n--- stdout\n--- stderr\n"
    );
}

/// Each reply arrives while stdin is still open, and config is read once.
#[test]
fn answers_at_once_and_keeps_its_rules() {
    let e = Env::new();
    let mut child = e
        .command(&["serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |line: &str| {
        writeln!(stdin, "{line}").unwrap();
        let mut reply = String::new();
        stdout.read_line(&mut reply).unwrap();
        serde_json::from_str::<Value>(&reply).unwrap()
    };
    let text = "mail jo@initech.io";
    let first = ask(&request(1, &[text]));
    assert_eq!(found(text, &first["findings"][0]).len(), 1);
    assert!(ask("oops")["error"].is_string());
    e.write(".nymize.toml", "not toml [");
    assert_eq!(ask(&request(1, &[text])), first);
    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn bad_requests_get_an_error_that_quotes_nothing() {
    let e = Env::new();
    let secret = fake("{{gen:alnum24}}", 5);
    let bad = [
        (String::new(), Value::Null),
        (format!("password={secret}"), Value::Null),
        (format!("{{\"id\":1,\"texts\":[\"{secret}\""), Value::Null),
        (format!("[1,[\"{secret}\"]]"), Value::Null),
        (format!("\"{secret}\""), Value::Null),
        (json!({"id": secret, "texts": []}).to_string(), Value::Null),
        (json!({"id": 1.5, "texts": []}).to_string(), Value::Null),
        (json!({"texts": [secret]}).to_string(), Value::Null),
        (json!({"id": 4, "texts": secret}).to_string(), json!(4)),
        (json!({"id": 5, "texts": [secret, 7]}).to_string(), json!(5)),
        (json!({"id": 6, "text": [secret]}).to_string(), json!(6)),
        // A lone surrogate is no valid text.
        ("{\"id\":7,\"texts\":[\"\\ud800\"]}".into(), json!(7)),
    ];
    let mut lines: Vec<String> = bad.iter().map(|(l, _)| l.clone()).collect();
    lines.push(request(99, &["ok"]));
    let (o, replies) = serve(&e, &[], &lines);
    assert_eq!(replies.len(), lines.len());
    for ((line, id), r) in bad.iter().zip(&replies) {
        assert_eq!(&r["id"], id, "{line}");
        assert!(r["error"].is_string(), "{line}");
        assert!(r.get("findings").is_none());
    }
    assert_eq!(
        replies.last().unwrap(),
        &json!({"id": 99, "findings": [[]]})
    );
    assert!(!o.stdout.contains(&secret) && !o.stderr.contains(&secret));

    // Bytes that are not UTF-8.
    let mut child = e
        .command(&["serve", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(b"{\"id\":8,\"texts\":[\"\xff\"]}\n")
        .unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!((&r["id"], r["error"].is_string()), (&json!(8), true));
}

/// Only what `nymize` would replace with the same config and options.
#[test]
fn follows_the_config() {
    let e = Env::new();
    let text = "a@initech.io b@initech.io Zebrafish 93.184.216.34";
    let req = [request(1, &[text])];
    let user = e.tmp.path().join("cfg");
    std::fs::create_dir_all(&user).unwrap();
    std::fs::write(
        user.join("config.toml"),
        "version = 1\n[terms]\nvalues = [\"zebrafish\"]\nlabel = \"PROJECT\"\n[safe]\nregexes = [\"^b@initech\\\\.io$\"]\n",
    )
    .unwrap();
    for level in ["strict", "balanced", "relaxed"] {
        let (_, r) = serve(&e, &["--level", level], &req);
        let got = &r[0]["findings"][0];
        let o = e.run(&["--level", level, "--no-vault", "--json"], Some(text));
        let doc: Value = serde_json::from_str(&o.stdout).unwrap();
        let want: Vec<Value> = doc["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| !f["replacement"].is_null())
            .map(|f| json!([f["start"], f["end"]]))
            .collect();
        let spans: Vec<Value> = got
            .as_array()
            .unwrap()
            .iter()
            .map(|f| json!([f["start"], f["end"]]))
            .collect();
        assert_eq!(spans, want, "{level}");
        let values = found(text, got);
        assert!(values.contains(&("Zebrafish", "PROJECT")), "{level}");
        assert!(!values.iter().any(|(v, _)| v.starts_with("b@")), "{level}");
    }
}

#[test]
fn offsets_are_utf8_bytes_sorted_without_overlap() {
    let e = Env::new();
    let key = fake("{{gen:alnum24}}", 9);
    let text = format!(
        "héllo 🦀 jo@initech.io → password=\"{key}\"\n日本 https://bob:{key}@db.example/ jo@initech.io"
    );
    let (_, r) = serve(&e, &[], &[request(1, &[&text])]);
    let list = r[0]["findings"][0].as_array().unwrap();
    let values = found(&text, &r[0]["findings"][0]);
    assert!(
        values.contains(&("jo@initech.io", "EMAIL")),
        "{}",
        list.len()
    );
    assert!(values.iter().filter(|(v, _)| v.contains(&key)).count() == 2);
    for w in list.windows(2) {
        assert!(w[0]["end"].as_u64() <= w[1]["start"].as_u64());
    }
}

#[test]
fn placeholders_are_left_alone() {
    let e = Env::new();
    // Terms and a rule that also match inside placeholders.
    let cfg = e.write(
        "t.toml",
        r#"version = 1
[terms]
values = ["to <EMAIL_7f3a1c> now"]
[[rules]]
id = "hex"
category = "secret"
severity = "high"
pattern = "[0-9a-f]{6,}"
[[rules]]
id = "word"
category = "secret"
severity = "high"
pattern = "(?i)email"
"#,
    );
    let args = ["--level", "strict", "--config", cfg.to_str().unwrap()];
    let clean = "<EMAIL_7f3a1c> <EMAIL_1>@<DOMAIN_2> password=<PASSWORD_0a1b2c> \
                 token: \"<API_KEY_12>\" https://bob:<URL_PASSWORD_ab12cd>@<HOST_1>/";
    let mixed = "email <EMAIL_7f3a1c> jo@initech.io";
    let around = "to <EMAIL_7f3a1c> now";
    let lookalike = "<KEY_00aa11bb22cc33dd44ee>";
    let (_, r) = serve(&e, &args, &[request(1, &[clean, mixed, around, lookalike])]);
    let f = &r[0]["findings"];
    assert_eq!(found(clean, &f[0]), []);
    assert_eq!(
        found(mixed, &f[1]),
        [("email", "WORD"), ("jo@initech.io", "EMAIL")]
    );
    // The rest of a finding around a placeholder is still reported.
    assert_eq!(found(around, &f[2]), [("to ", "HEX"), (" now", "HEX")]);
    // A value that only looks like a placeholder is not.
    assert!(!found(lookalike, &f[3]).is_empty());
}

/// Nothing raw in the output, and no vault, key or other file.
#[test]
fn leaves_no_trace() {
    let e = Env::new();
    let key = fake("{{gen:alnum24}}", 11);
    let text = format!("password={key} canary.person@initech.io");
    let (o, r) = serve(&e, &["--verbose"], &[request(1, &[&text])]);
    assert_eq!(r[0]["findings"][0].as_array().unwrap().len(), 2);
    for raw in [key.as_str(), "canary.person"] {
        assert!(!o.stdout.contains(raw) && !o.stderr.contains(raw));
    }
    assert!(!e.tmp.path().join("data").exists());
}

/// Every built-in rule's kind has the documented form.
#[test]
fn kinds_are_well_formed() {
    let rules = nymize_core::compile_rules(&nymize_rules::load(None).unwrap()).unwrap();
    assert!(rules.len() > 200);
    for r in rules {
        nymize_core::config::check_label(&r.label).unwrap();
    }
}
