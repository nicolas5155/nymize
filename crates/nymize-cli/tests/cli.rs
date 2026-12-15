//! End-to-end tests of the `nymize` binary: snapshots of every command and
//! output mode, exit codes, and a leak canary over the test corpus.
//!
//! Inputs are generated (fake) data; nothing secret-shaped is committed.

use std::path::Path;

use nymize_core::testgen::{Gen, expand, instantiate};

mod common;
use common::Env;

/// A small support-ticket style document with generated values.
fn sample() -> String {
    expand(
        "From: {{gen:lower6}}.{{gen:lower5}}@corp-mail.example.net\n\
         Host 10.20.30.40 failed; retry from 93.184.{{gen:digits2}}.7\n\
         export GITHUB_TOKEN=ghp_{{gen:alnum36}}\n\
         card {{gen:luhn16}} on file\n\
         nothing else here\n",
        &mut Gen::new(42),
    )
    .unwrap()
}

#[test]
fn redact_file_and_modes() {
    let e = Env::new();
    e.write("ticket.txt", &sample());
    insta::assert_snapshot!("redact_plain", e.run(&["ticket.txt"], None).snap());
    insta::assert_snapshot!("redact_diff", e.run(&["--diff", "ticket.txt"], None).snap());
    insta::assert_snapshot!(
        "redact_json",
        e.run(&["--json", "--vault", "t", "ticket.txt"], None)
            .snap()
    );
    insta::assert_snapshot!(
        "redact_strict_verbose",
        e.run(
            &["--level", "strict", "-v", "--vault", "t", "ticket.txt"],
            None
        )
        .snap()
    );
    insta::assert_snapshot!(
        "redact_stream_stdin",
        e.run(
            &["--stream", "always", "-v", "--vault", "t"],
            Some(&sample())
        )
        .snap()
    );
    // Quiet + fail-on.
    let o = e.run(&["-q", "--fail-on", "redact", "ticket.txt"], None);
    assert_eq!((o.code, o.stderr.as_str()), (1, ""));
    let o = e.run(&["-q", "--fail-on", "block", "ticket.txt"], None);
    assert_eq!(o.code, 0);
}

#[test]
fn stream_and_whole_agree() {
    let e = Env::new();
    let text = sample().repeat(20);
    e.write("big.txt", &text);
    let whole = e.run(&["--no-vault", "--stream", "never", "big.txt"], None);
    let stream = e.run(&["--no-vault", "--stream", "always", "big.txt"], None);
    assert_eq!(whole.stdout, stream.stdout);
    assert_eq!(whole.code, 0);
}

#[test]
fn threads_do_not_change_stream_output() {
    let e = Env::new();
    // About 1 MiB with distinct values, more than one batch for 3 threads.
    let mut text = String::new();
    for seed in 0..4000 {
        text.push_str(
            &expand(
                "user {{gen:lower6}}@corp-mail.example.net from 93.184.{{gen:digits2}}.7\n\
             export GITHUB_TOKEN=ghp_{{gen:alnum36}}\n\
             ordinary log line number {{gen:digits4}} with nothing in it\n",
                &mut Gen::new(seed % 1500),
            )
            .unwrap(),
        );
    }
    e.write("big.txt", &text);
    let one = e.run(
        &[
            "--no-vault",
            "--threads",
            "1",
            "--stream",
            "always",
            "big.txt",
        ],
        None,
    );
    let three = e.run(
        &["--no-vault", "--threads", "3", "--stream", "always"],
        Some(&text),
    );
    assert_eq!(one.code, 0);
    assert!(
        one.stdout.matches('<').count() > 8000,
        "values were not replaced"
    );
    assert!(one.stdout == three.stdout, "output differs with 3 threads");
    assert_eq!(one.stderr, three.stderr);
    let scan = |t: &str| {
        e.run(&["scan", "--json", "--threads", t, "-"], Some(&text))
            .stdout
    };
    assert!(
        scan("1") == scan("3"),
        "scan findings differ with 3 threads"
    );
}

#[test]
fn scan_text_json_and_exit_codes() {
    let e = Env::new();
    e.write("ticket.txt", &sample());
    e.write("clean.txt", "just words\n");
    insta::assert_snapshot!(
        "scan_text",
        e.run(&["scan", "ticket.txt", "clean.txt"], None).snap()
    );
    insta::assert_snapshot!(
        "scan_json",
        e.run(&["scan", "--json", "ticket.txt"], None).snap()
    );
    let o = e.run(&["scan", "clean.txt"], None);
    assert_eq!(o.code, 0);
    let o = e.run(&["scan", "--fail-on", "block", "ticket.txt"], None);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = e.run(
        &[
            "--level",
            "strict",
            "scan",
            "--fail-on",
            "block",
            "ticket.txt",
        ],
        None,
    );
    assert_eq!(o.code, 1);
    // stdin with a path hint.
    let o = e.run(&["--path-hint", "logs/app.log", "scan"], Some(&sample()));
    assert_eq!(o.code, 1);
    assert!(o.stdout.starts_with("logs/app.log:@"), "{}", o.stdout);
}

#[test]
fn unredact_round_trip_and_strict() {
    let e = Env::new();
    let text = sample();
    e.write("ticket.txt", &text);
    let r = e.run(
        &["--level", "strict", "-o", "clean.txt", "ticket.txt"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let clean = std::fs::read_to_string(e.proj.join("clean.txt")).unwrap();
    assert_ne!(clean, text);
    let u = e.run(&["unredact", "clean.txt"], None);
    assert_eq!(
        (u.code, u.stdout.as_str()),
        (0, text.as_str()),
        "{}",
        u.stderr
    );
    insta::assert_snapshot!("unredact_stderr", u.stderr);

    let u = e.run(&["unredact", "--strict"], Some("keep <NOPE_3> as is\n"));
    assert_eq!(u.code, 3);
    assert_eq!(u.stdout, "keep <NOPE_3> as is\n");
    // Placeholders from another vault are unknown here.
    let u = e.run(&["--vault", "other", "unredact"], Some(&clean));
    assert_eq!(u.stdout, clean);

    // JSON: the output plus counts, nothing on stderr; --strict still exits 3.
    let input = format!("{clean}and <NOPE_3>\n");
    let u = e.run(&["--json", "unredact", "--strict"], Some(&input));
    assert_eq!((u.code, u.stderr.as_str()), (3, ""), "{}", u.stderr);
    let doc: serde_json::Value = serde_json::from_str(&u.stdout).unwrap();
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["output"], format!("{text}and <NOPE_3>\n"));
    assert!(doc["restored"].as_u64().unwrap() > 0);
    assert_eq!(doc["unknown"], serde_json::json!(["<NOPE_3>"]));
    assert!(doc["vault"].is_string());
    let u = e.run(&["--json", "unredact", "--clipboard"], None);
    assert_eq!(u.code, 2, "{}", u.stderr);
}

#[test]
fn explain_text_and_json() {
    let e = Env::new();
    // AWS's documented example key id (safe-listed), assembled at run time.
    let example_key = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    let doc = format!(
        "{}aws_key = {example_key}\npassword=${{DB_PASSWORD}}\n",
        sample()
    );
    e.write("doc.txt", &doc);
    insta::assert_snapshot!(
        "explain_text",
        e.run(&["explain", "--file", "doc.txt"], None).snap()
    );
    let j = e.run(&["--json", "explain", "--file", "doc.txt"], None);
    assert_eq!(j.code, 0);
    let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    assert_eq!(v["version"], 1);
    assert!(!v["findings"].as_array().unwrap().is_empty());
    assert!(!v["suppressed"].as_array().unwrap().is_empty());
}

#[test]
fn usage_config_and_io_errors() {
    let e = Env::new();
    let cases: Vec<(Vec<&str>, i32)> = vec![
        (vec!["missing.txt"], 4),
        (vec!["scan", "."], 4),
        (vec!["--level", "extreme"], 2),
        (vec!["--diff", "scan"], 2),
        (vec!["--stream", "always", "--json"], 2),
        (vec!["--no-vault", "unredact"], 5),
        (vec!["--vault", "Bad/Name"], 2),
    ];
    for (args, code) in cases {
        let o = e.run(&args, Some("x\n"));
        assert_eq!(o.code, code, "{args:?}: {}", o.stderr);
    }
    let bad = e.write(
        "bad.toml",
        "version = 1\n[[rules]]\nid = \"bad\"\npattern = \"(\"\n",
    );
    let o = e.run(&["--config", bad.to_str().unwrap()], Some("x\n"));
    assert_eq!(o.code, 3, "{}", o.stderr);
    assert!(o.stderr.contains("bad.toml:3:6"), "{}", o.stderr);
}

#[test]
fn untrusted_project_settings_are_reported_and_ignored() {
    let e = Env::new();
    e.write(
        ".nymize.toml",
        "version = 1\ndisable = [\"pii.email\"]\nlevel = \"relaxed\"\n",
    );
    let o = e.run(&["--no-vault"], Some("mail ab.cd@corp-mail.example.net\n"));
    assert!(o.stdout.contains("<EMAIL_1>"), "{}", o.stdout);
    assert!(o.stderr.contains("nymize trust"), "{}", o.stderr);
}

// ---------------------------------------------------------------- canary

fn corpus_doc(seed: u64) -> (String, Vec<String>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/templates");
    let mut files = Vec::new();
    let mut stack = vec![root];
    while let Some(d) = stack.pop() {
        for ent in std::fs::read_dir(d).unwrap().flatten() {
            let p = ent.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "txt") {
                files.push(p);
            }
        }
    }
    files.sort();
    let mut doc = String::new();
    let mut values = Vec::new();
    for f in files {
        let (text, expected) = instantiate(&std::fs::read_to_string(&f).unwrap(), seed).unwrap();
        for x in expected {
            values.push(text[x.span].to_owned());
        }
        doc.push_str(&text);
        doc.push_str("\n\n");
    }
    // Short values (e.g. "10.1.2.3") can occur by chance; long ones cannot.
    values.retain(|v| v.len() >= 10);
    values.sort();
    values.dedup();
    (doc, values)
}

/// No sensitive value from the corpus ever appears in reports, diffs,
/// explanations, summaries or JSON metadata, in any mode. In cleaned output
/// a value may appear only if a kept (warn/allow) finding covers it.
#[test]
fn leak_canary() {
    let e = Env::new();
    for seed in 0..2 {
        let (doc, values) = corpus_doc(seed);
        assert!(values.len() > 50, "corpus too small: {}", values.len());
        e.write("corpus.txt", &doc);
        let modes: &[&[&str]] = &[
            &["corpus.txt"],
            &["-v", "corpus.txt"],
            &["--level", "strict", "-v", "corpus.txt"],
            &["--level", "relaxed", "-v", "corpus.txt"],
            &["--stream", "always", "-v", "corpus.txt"],
            &["--diff", "corpus.txt"],
            &["--json", "corpus.txt"],
            &["scan", "corpus.txt"],
            &["scan", "--json", "corpus.txt"],
            &["-v", "explain", "--file", "corpus.txt"],
            &["--json", "explain", "--file", "corpus.txt"],
        ];
        for args in modes {
            let o = e.run(args, None);
            let cleaned_mode = !args
                .iter()
                .any(|a| ["scan", "explain", "--diff", "--json"].contains(a));
            let json_mode = args[0] == "--json" && args[1] == "corpus.txt";
            let level = args
                .iter()
                .position(|a| *a == "--level")
                .map_or("balanced", |i| args[i + 1]);
            let kept = if cleaned_mode || json_mode {
                kept_values(&e, &values, level)
            } else {
                Vec::new()
            };
            for v in &values {
                assert!(
                    !o.stderr.contains(v.as_str()),
                    "{args:?}: stderr leaks a value"
                );
                let in_stdout = o.stdout.contains(v.as_str());
                if cleaned_mode {
                    assert!(
                        !in_stdout || kept.contains(v),
                        "{args:?}: cleaned output leaks a replaced value (seed {seed})"
                    );
                } else if json_mode {
                    // Only the `output` field may hold kept values.
                    let j: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
                    let meta = j["findings"].to_string() + &j["summary"].to_string();
                    assert!(
                        !meta.contains(v.as_str()),
                        "{args:?}: JSON metadata leaks a value"
                    );
                    let out = j["output"].as_str().unwrap();
                    assert!(!out.contains(v.as_str()) || kept.contains(v));
                } else {
                    assert!(!in_stdout, "{args:?}: report leaks a value (seed {seed})");
                }
            }
        }
    }
}

/// Values that `level` keeps (warn/allow) or does not detect, per
/// `nymize --json` (whose metadata is itself checked not to leak).
fn kept_values(e: &Env, values: &[String], level: &str) -> Vec<String> {
    let doc = std::fs::read_to_string(e.proj.join("corpus.txt")).unwrap();
    let mut kept = Vec::new();
    {
        let o = e.run(
            &["--level", level, "--json", "--no-vault", "corpus.txt"],
            None,
        );
        let j: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        let replaced: Vec<(usize, usize)> = j["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| !f["replacement"].is_null())
            .map(|f| {
                (
                    f["start"].as_u64().unwrap() as usize,
                    f["end"].as_u64().unwrap() as usize,
                )
            })
            .collect();
        for v in values {
            for (at, _) in doc.match_indices(v.as_str()) {
                let covered = replaced
                    .iter()
                    .any(|&(s, en)| s <= at && at + v.len() <= en);
                if !covered && !kept.contains(v) {
                    kept.push(v.clone());
                }
            }
        }
    }
    kept
}
