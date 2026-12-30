//! `nymize rules|trust|config|vault|setup`: snapshots, exit codes, and the
//! `rules add` wizard driven both by piped answers and through a real
//! terminal (`script(1)`).
//!
//! Sample values are generated at run time; nothing secret-shaped is
//! committed.

mod common;

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::Env;
use nymize_core::testgen::{Gen, expand};

fn fake(template: &str, seed: u64) -> String {
    expand(template, &mut Gen::new(seed)).unwrap()
}

// ------------------------------------------------------------------ rules

#[test]
fn rules_list_and_test() {
    let e = Env::new();
    insta::assert_snapshot!(
        "rules_list_cloud",
        e.run(&["rules", "list", "--pack", "cloud"], None).snap()
    );
    let j = e.run(&["--json", "rules", "list"], None);
    assert_eq!(j.code, 0);
    let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    let rules = v["rules"].as_array().unwrap();
    assert!(rules.len() > 200);
    assert!(rules.iter().any(|r| r["id"] == "pii.email"));
    assert_eq!(e.run(&["rules", "list", "--pack", "nope"], None).code, 2);

    let o = e.run(&["rules", "test"], None);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.ends_with("all passed\n"), "{}", o.stdout);
    let o = e.run(&["rules", "test", "--rule", "pii.email"], None);
    insta::assert_snapshot!("rules_test_one", o.snap());
    assert_eq!(e.run(&["rules", "test", "--rule", "nope"], None).code, 2);

    // A file with a failing test, a passing one and an untested rule;
    // disabled built-ins and overrides show up in `rules list`.
    let f = e.write(
        "mine.toml",
        r#"version = 1
disable = ["pii.phone"]

[[rules]]
id = "acme-key"
category = "secret"
severity = "high"
pattern = '''\bacme_([a-z]{8})\b'''
secret_group = 1
[rules.tests]
match = ["acme_{{gen:lower8}}", "acme_{{gen:upper8}}"]
no_match = ["acme_{{gen:lower4}}"]

[[rules]]
id = "acme-untested"
category = "secret"
severity = "low"
pattern = '''\bzz_[0-9]{6}\b'''

[[rules]]
id = "pii.email"
severity = "high"
"#,
    );
    let o = e.run(&["rules", "test", f.to_str().unwrap()], None);
    insta::assert_snapshot!("rules_test_failing_file", o.snap());
    assert_eq!(o.code, 3);
    let j = e.run(&["--json", "rules", "test", f.to_str().unwrap()], None);
    let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    assert_eq!(v["failures"].as_array().unwrap().len(), 1);
    assert_eq!(v["untested"], serde_json::json!(["acme-untested"]));

    let o = e.run(
        &[
            "--config",
            f.to_str().unwrap(),
            "rules",
            "list",
            "--pack",
            "pii-common",
        ],
        None,
    );
    insta::assert_snapshot!("rules_list_changed", o.snap());
}

/// Answers for the wizard: sample, then defaults, then the confirmation.
fn wizard_answers(sample: &str, confirm: &str) -> String {
    format!("{sample}\n\n\n\n\n\n\n{confirm}\n")
}

#[test]
fn rules_add_with_piped_answers() {
    let e = Env::new();
    let body = fake("{{gen:alnum32}}", 7);
    let sample = format!("acme_live_{body}");

    // Cancel: nothing written.
    let o = e.run(&["rules", "add"], Some(&wizard_answers(&sample, "n")));
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!e.proj.join(".nymize.toml").exists());

    let o = e.run(&["rules", "add"], Some(&wizard_answers(&sample, "y")));
    assert!(!o.stderr.contains(&body) && !o.stdout.contains(&body));
    insta::assert_snapshot!("rules_add_piped", o.snap());
    let file = std::fs::read_to_string(e.proj.join(".nymize.toml")).unwrap();
    assert!(!file.contains(&body), "sample written to the config");
    insta::assert_snapshot!("rules_add_file", file);

    // The new rule redacts values of that shape with its own label.
    let other = format!("acme_live_{}", fake("{{gen:alnum32}}", 8));
    let r = e.run(&["--no-vault"], Some(&format!("key {other}\n")));
    assert_eq!(
        r.stdout, "key acme_live_<ACME_LIVE_TOKEN_1>\n",
        "{}",
        r.stderr
    );
    assert_eq!(e.run(&["rules", "test", ".nymize.toml"], None).code, 0);

    // Same id again: refused (piped answers do not loop).
    let o = e.run(&["rules", "add"], Some(&wizard_answers(&sample, "y")));
    assert_eq!(o.code, 2);
    assert!(o.stderr.contains("already exists"), "{}", o.stderr);

    // To the user config with custom answers; a prefix the sample does not
    // have is rejected.
    let o = e.run(
        &["rules", "add", "--user"],
        Some(&format!("{sample}\nnope_\n")),
    );
    assert_eq!(o.code, 2);
    assert!(o.stderr.contains("does not start with"), "{}", o.stderr);
    let o = e.run(
        &["rules", "add", "--user", "--yes"],
        Some(&format!(
            "{sample}\nacme_\n20-40\nacme-any\nACME token\ncritical\nACME\n"
        )),
    );
    assert_eq!(o.code, 0, "{}", o.stderr);
    let user = std::fs::read_to_string(e.tmp.path().join("cfg/config.toml")).unwrap();
    assert!(
        user.contains(r#"pattern = '''\bacme_([A-Za-z0-9_]{20,40})\b'''"#),
        "{user}"
    );
    assert!(user.contains("severity = \"critical\""), "{user}");
    assert!(!user.contains(&body));

    // Input that ends early is a usage error.
    assert_eq!(e.run(&["rules", "add"], Some("")).code, 2);
}

/// Runs `nymize <args>` in a pseudo-terminal via `script(1)`, answering
/// each prompt only after it appears (so echo state is real). Returns the
/// terminal transcript, or `None` if util-linux `script` is unavailable
/// (the BSD `script` on macOS takes different arguments).
#[allow(clippy::print_stderr)]
fn in_terminal(e: &Env, args: &str, steps: &[(&str, &str)]) -> Option<(i32, String)> {
    let util_linux = Command::new("script")
        .arg("--version")
        .output()
        .is_ok_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("util-linux")
        });
    if !util_linux {
        eprintln!("skipping: util-linux script(1) not available");
        return None;
    }
    let base = e.command(&[]);
    let mut cmd = Command::new("script");
    cmd.args(["-q", "-e", "-c"])
        .arg(format!("'{}' {args}", env!("CARGO_BIN_EXE_nymize")))
        .arg("/dev/null")
        .current_dir(&e.proj)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in base.get_envs() {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    let mut child = cmd.spawn().unwrap();
    let mut out = child.stdout.take().unwrap();
    let buf = Arc::new(Mutex::new(Vec::new()));
    let reader = {
        let buf = buf.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = out.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        })
    };
    let mut stdin = child.stdin.take().unwrap();
    let mut seen = 0;
    for (prompt, answer) in steps {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let text = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
            if let Some(i) = text[seen..].find(prompt) {
                seen += i + prompt.len();
                break;
            }
            assert!(
                Instant::now() < deadline,
                "prompt {prompt:?} not seen; transcript:\n{}",
                e.norm(&text)
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Give the program a moment to switch the terminal mode after
        // printing the prompt.
        std::thread::sleep(Duration::from_millis(100));
        stdin.write_all(answer.as_bytes()).unwrap();
        stdin.write_all(b"\r").unwrap();
        stdin.flush().unwrap();
    }
    let status = child.wait().unwrap();
    drop(stdin);
    reader.join().unwrap();
    let text = String::from_utf8_lossy(&buf.lock().unwrap()).into_owned();
    Some((status.code().unwrap_or(-1), e.norm(&text)))
}

#[test]
fn rules_add_in_a_terminal_hides_the_sample() {
    let e = Env::new();
    let body = fake("{{gen:alnum32}}", 11);
    let sample = format!("tok_{body}");
    let Some((code, transcript)) = in_terminal(
        &e,
        "rules add",
        &[
            ("(hidden): ", &sample),
            ("[tok_]: ", ""),
            ("[32]: ", ""),
            ("[tok-token]: ", ""),
            ("Description", ""),
            ("Severity", "medium"),
            ("label", ""),
            ("[y/N]: ", "y"),
        ],
    ) else {
        return;
    };
    assert_eq!(code, 0, "{transcript}");
    assert!(!transcript.contains(&body), "sample echoed:\n{transcript}");
    // Other answers are echoed normally.
    assert!(transcript.contains("medium"), "{transcript}");
    assert!(transcript.contains("added rule tok-token"), "{transcript}");
    let file = std::fs::read_to_string(e.proj.join(".nymize.toml")).unwrap();
    assert!(file.contains("severity = \"medium\""));
    assert!(!file.contains(&body));
}

// ------------------------------------------------------------------ trust

const WEAKENING: &str = "version = 1\nlevel = \"relaxed\"\ndisable = [\"pii.email\"]\n";

#[test]
fn trust_show_confirm_revoke() {
    let e = Env::new();
    let o = e.run(&["trust"], None);
    insta::assert_snapshot!("trust_no_file", o.snap());

    e.write(".nymize.toml", WEAKENING);
    let mail = "mail ab.cd@corp-mail.example.net\n";
    let redacted = |e: &Env| e.run(&["--no-vault", "-q"], Some(mail)).stdout;
    assert!(redacted(&e).contains("<EMAIL_1>"));

    insta::assert_snapshot!(
        "trust_show_untrusted",
        e.run(&["trust", "--show"], None).snap()
    );
    let o = e.run(&["trust"], Some("n\n"));
    insta::assert_snapshot!("trust_cancel", o.snap());
    assert!(redacted(&e).contains("<EMAIL_1>"));
    // No answer at all: refuses rather than trusting.
    assert_eq!(e.run(&["trust"], Some("")).code, 2);

    let o = e.run(&["trust"], Some("y\n"));
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stderr.contains("trusted .nymize.toml (sha256 "),
        "{}",
        o.stderr
    );
    assert_eq!(redacted(&e), mail, "disable applies once trusted");
    let j = e.run(&["--json", "trust", "--show"], None);
    let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    assert_eq!(v["trusted"], true);

    // Any change makes the file untrusted again.
    e.write(".nymize.toml", &format!("{WEAKENING}# edited\n"));
    assert!(redacted(&e).contains("<EMAIL_1>"));
    let o = e.run(&["trust", "--show"], None);
    assert!(
        o.stdout.contains("changed since it was trusted"),
        "{}",
        o.stdout
    );
    assert_eq!(e.run(&["trust", "--yes"], None).code, 0);
    assert_eq!(redacted(&e), mail);

    let o = e.run(&["trust", "--revoke"], None);
    insta::assert_snapshot!("trust_revoke", o.snap());
    assert!(redacted(&e).contains("<EMAIL_1>"));

    // A file with nothing weakening needs no trust.
    e.write(".nymize.toml", "version = 1\nlevel = \"strict\"\n");
    let o = e.run(&["trust"], None);
    assert!(o.stdout.contains("nothing to trust"), "{}", o.stdout);
}

// ----------------------------------------------------------------- config

#[test]
fn config_show_and_schema() {
    let e = Env::new();
    insta::assert_snapshot!(
        "config_show_defaults",
        e.run(&["config", "show"], None).snap()
    );

    let cfg = e.tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(
        cfg.join("config.toml"),
        "version = 1\n[levels]\nagent = \"strict\"\n[vault]\nttl = \"2d\"\n\
         [terms]\nvalues = [\"Project Nightingale\"]\n[keys]\nnames = [\"x-internal-auth\"]\n",
    )
    .unwrap();
    e.write(
        ".nymize.toml",
        "version = 1\nlevel = \"relaxed\"\ndisable = [\"pii.email\"]\n\
         [[levels.paths]]\nglob = \"**/*.log\"\nlevel = \"strict\"\n\
         [safe]\nregexes = ['^test$']\n",
    );
    let o = e.run(&["config", "show"], None);
    assert!(!o.stdout.contains("Nightingale"), "terms must not be shown");
    insta::assert_snapshot!("config_show_layers", o.snap());
    let j = e.run(&["--json", "config", "show"], None);
    assert!(!j.stdout.contains("Nightingale"));
    insta::assert_snapshot!("config_show_json", j.stdout);

    let s = e.run(&["config", "schema"], None);
    assert_eq!(s.code, 0);
    let on_disk = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/nymize-config.v1.json"),
    )
    .unwrap();
    assert_eq!(s.stdout, on_disk);
}

// ------------------------------------------------------------------ vault

#[test]
fn vault_status_ttl_clear() {
    let e = Env::new();
    let name = {
        let j = e.run(&["--json", "vault", "status"], None);
        let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
        assert_eq!(v["exists"], false);
        v["name"].as_str().unwrap().to_owned()
    };
    let snap = |o: common::Out| o.snap().replace(&name, "[PROJECT]");
    insta::assert_snapshot!(
        "vault_status_empty",
        snap(e.run(&["vault", "status"], None))
    );
    assert!(
        !e.tmp.path().join("data/vault.key").exists(),
        "status must not create a key"
    );

    let mail = "mail ab.cd@corp-mail.example.net\n";
    assert_eq!(e.run(&["-q"], Some(mail)).code, 0);
    insta::assert_snapshot!("vault_status_used", snap(e.run(&["vault", "status"], None)));

    // ttl: show, set in the user config (default), set in the project.
    assert_eq!(e.run(&["vault", "ttl"], None).stdout, "7d\n");
    let o = e.run(&["vault", "ttl", "36h"], None);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(e.run(&["vault", "ttl"], None).stdout, "36h\n");
    let user = std::fs::read_to_string(e.tmp.path().join("cfg/config.toml")).unwrap();
    assert!(user.contains("[vault]\nttl = \"36h\"\n"), "{user}");
    assert_eq!(e.run(&["vault", "ttl", "soon"], None).code, 2);
    e.write(
        ".nymize.toml",
        "version = 1 # keep\n\n[vault]\nenabled = true\n",
    );
    let o = e.run(&["vault", "ttl", "1d", "--project"], None);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(
        std::fs::read_to_string(e.proj.join(".nymize.toml")).unwrap(),
        "version = 1 # keep\n\n[vault]\nenabled = true\nttl = \"1d\"\n"
    );
    let o = e.run(&["vault", "ttl", "2d"], None);
    assert!(o.stderr.contains("takes precedence"), "{}", o.stderr);

    // clear: cancel, then confirm; --all.
    assert_eq!(e.run(&["vault", "clear"], Some("n\n")).code, 0);
    assert!(
        e.run(&["vault", "status"], None)
            .stdout
            .contains("entries:  2")
    );
    assert_eq!(e.run(&["--vault", "other", "-q"], Some(mail)).code, 0);
    let o = e.run(&["vault", "clear"], Some("y\n"));
    assert!(o.stderr.contains("deleted 1 vault(s)"), "{}", o.stderr);
    assert!(
        e.run(&["vault", "status"], None)
            .stdout
            .contains("no vault file yet")
    );
    let o = e.run(&["vault", "clear", "--all", "--yes"], None);
    assert!(o.stderr.contains("deleted 1 vault(s)"), "{}", o.stderr);
    let o = e.run(&["vault", "clear", "--yes"], None);
    assert!(o.stderr.contains("no vault to clear"), "{}", o.stderr);
}

// ------------------------------------------------------------------ setup

#[test]
fn setup_claude_code() {
    let e = Env::new();
    let settings = e.tmp.path().join("home/.claude/settings.json");
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(
        &settings,
        r#"{"theme":"dark","permissions":{"allow":["Bash(ls)"],"deny":["Read(**/.env)"]}}"#,
    )
    .unwrap();

    let o = e.run(&["setup", "claude-code", "--dry-run"], None);
    insta::assert_snapshot!("setup_dry_run", o.snap());
    let o = e.run(&["setup", "claude-code"], Some("n\n"));
    assert_eq!(o.code, 0);
    assert!(
        std::fs::read_to_string(&settings)
            .unwrap()
            .starts_with(r#"{"theme""#)
    );

    let o = e.run(&["setup", "claude-code"], Some("y\n"));
    insta::assert_snapshot!("setup_write", o.snap());
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(v["theme"], "dark");
    assert_eq!(v["permissions"]["allow"], serde_json::json!(["Bash(ls)"]));
    let deny = v["permissions"]["deny"].as_array().unwrap();
    assert_eq!(deny[0], "Read(**/.env)");
    assert_eq!(deny.iter().filter(|r| *r == "Read(**/.env)").count(), 1);
    assert!(deny.iter().any(|r| r == "Read(**/*.pem)"));

    // Idempotent.
    let o = e.run(&["setup", "claude-code"], None);
    assert!(o.stderr.contains("already has all"), "{}", o.stderr);

    // Project scope.
    let o = e.run(&["setup", "claude-code", "--project", "--yes"], None);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(e.proj.join(".claude/settings.json").is_file());

    // Invalid JSON is left alone.
    std::fs::write(&settings, "{ not json").unwrap();
    let o = e.run(&["setup", "claude-code", "--yes"], None);
    assert_eq!(o.code, 3, "{}", o.stderr);
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), "{ not json");
}

// ------------------------------------------------------------ safe, terms, rules on/off

#[test]
fn safe_terms_and_rule_toggles() {
    let e = Env::new();
    let mail = fake("{{gen:lower6}}.{{gen:lower5}}@corp-mail.example.net", 7);
    let text = format!("contact {mail} about Project Larkspur\n");
    let rules = |stdin: &str| -> Vec<String> {
        let o = e.run(&["--json", "scan"], Some(stdin));
        let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap().to_owned())
            .collect()
    };
    let user = || std::fs::read_to_string(e.tmp.path().join("cfg/config.toml")).unwrap();
    assert_eq!(rules(&text), ["pii.email"]);

    // safe add: only the hash is stored, nothing echoes the value.
    let o = e.run(&["safe", "add"], Some(&format!("{mail}\n")));
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stdout.contains(&mail) && !o.stderr.contains(&mail));
    assert!(o.stderr.contains("1 safe value added to"), "{}", o.stderr);
    assert!(
        !user().contains(&mail) && user().contains("sha256:"),
        "{}",
        user()
    );
    assert!(rules(&text).is_empty());
    // Adding again changes nothing; remove brings the finding back.
    let o = e.run(&["--json", "safe", "add"], Some(&mail));
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(
        (v["changed"].as_u64(), v["total"].as_u64()),
        (Some(0), Some(1))
    );
    assert_eq!(e.run(&["-q", "safe", "remove"], Some(&mail)).code, 0);
    assert_eq!(rules(&text), ["pii.email"]);

    // terms: NUL-separated input, case-insensitive duplicates, remove.
    let o = e.run(
        &["terms", "add", "-0"],
        Some("Project Larkspur\0project larkspur\0"),
    );
    assert!(o.stderr.contains("1 term added to"), "{}", o.stderr);
    assert_eq!(rules(&text), ["pii.email", "term"]);
    assert_eq!(
        e.run(&["-q", "terms", "remove"], Some("PROJECT LARKSPUR\n"))
            .code,
        0
    );
    assert_eq!(rules(&text), ["pii.email"]);
    // In the project file, with a warning that it is stored as written.
    let o = e.run(&["terms", "add", "--project"], Some("Project Larkspur\n"));
    assert!(o.stderr.contains("stored as written"), "{}", o.stderr);
    assert!(
        std::fs::read_to_string(e.proj.join(".nymize.toml"))
            .unwrap()
            .contains("Project Larkspur")
    );
    std::fs::remove_file(e.proj.join(".nymize.toml")).unwrap();

    // rules disable / enable.
    let o = e.run(&["rules", "disable", "pii.email"], None);
    assert!(
        o.stderr.contains("1 disabled rule added to"),
        "{}",
        o.stderr
    );
    assert!(rules(&text).is_empty());
    assert!(user().contains("disable = [\"pii.email\"]"), "{}", user());
    assert_eq!(e.run(&["-q", "rules", "enable", "pii.email"], None).code, 0);
    assert_eq!(rules(&text), ["pii.email"]);
    let o = e.run(&["rules", "disable", "no.such-rule"], None);
    assert_eq!(o.code, 2, "{}", o.stderr);

    // Errors: no values, too long.
    assert_eq!(e.run(&["safe", "add"], Some("\n\n")).code, 2);
    assert_eq!(e.run(&["terms", "add"], Some(&"x".repeat(5000))).code, 2);
}

#[test]
fn named_terms() {
    let e = Env::new();
    let clean = |text: &str| e.run(&["-q", "--no-vault"], Some(text)).stdout;
    let add = |args: &[&str], v: &str| e.run(&[&["terms", "add"], args].concat(), Some(v));
    assert_eq!(add(&["--label", "PROJECT_X"], "Larkspur\n").code, 0);
    assert_eq!(add(&[], "Bluebell\n").code, 0);
    let text = "larkspur and Bluebell\n";
    assert_eq!(clean(text), "<PROJECT_X_1> and <TERM_1>\n");
    // An existing term keeps its name.
    let o = add(&["--label", "OTHER"], "LARKSPUR\n");
    assert!(o.stderr.contains("0 terms added"), "{}", o.stderr);
    assert!(o.stderr.contains("keep their name or text"), "{}", o.stderr);
    assert_eq!(clean(text), "<PROJECT_X_1> and <TERM_1>\n");
    // Adding another value keeps the named entry; remove finds it.
    assert_eq!(e.run(&["terms", "remove"], Some("larkspur\n")).code, 0);
    assert_eq!(clean(text), "larkspur and <TERM_1>\n");
    assert_eq!(add(&["--label", "project x"], "a b\n").code, 2);

    let bad = e.write(
        "bad.toml",
        "version = 1\n[terms]\nvalues = [{ value = \"x y\", label = \"no\" }]\n",
    );
    let o = e.run(&["--config", bad.to_str().unwrap()], Some("x"));
    assert_eq!(o.code, 3);
    assert!(o.stderr.contains("bad.toml:3:"), "{}", o.stderr);
}

#[test]
fn extra_terms_apply_to_one_run() {
    let e = Env::new();
    let run = |args: &[&str], stdin: &str| e.run(&[&["--extra-terms"], args].concat(), Some(stdin));
    let text = "[1] Larkspur\nmoves to Bluebell\n";
    let list = r#"[{"value":"larkspur","label":"PROJECT_X"},"Bluebell"]"#;
    let o = run(&["-q"], &format!("{list}\n{text}"));
    assert_eq!(
        o.snap(),
        "exit: 0\n--- stdout\n[1] <PROJECT_X_1>\nmoves to <TERM_1>\n--- stderr\n"
    );
    // Offsets count from the start of the text; restoring needs no term.
    let j = run(&["--json"], &format!("{list}\n{text}"));
    let v: serde_json::Value = serde_json::from_str(&j.stdout).unwrap();
    assert_eq!(v["findings"][0]["start"], 4);
    assert_eq!(e.run(&["-q", "unredact"], Some(&o.stdout)).stdout, text);
    // Nothing is kept for the next run or written to the config.
    assert_eq!(e.run(&["-q"], Some(text)).stdout, text);
    assert!(!e.tmp.path().join("cfg/config.toml").exists());
    // A name for this run wins over a saved one.
    e.run(&["terms", "add", "--label", "SAVED"], Some("Larkspur\n"));
    assert!(
        run(&["-q"], &format!("{list}\n{text}"))
            .stdout
            .contains("<PROJECT_X_")
    );
    assert!(
        run(&["-q"], &format!("[]\n{text}"))
            .stdout
            .contains("<SAVED_1>")
    );

    // Bad lists never reach stdout and are never quoted.
    for bad in [
        "Zanzibar",
        "\"Zanzibar\"\nx",
        "[\"Zanzibar\", 7]\nx",
        "[\"Zanzibar\"]",
        "[\"Zanzibar\", \" \"]\nx",
        "[{\"value\":\"q\",\"label\":\"Zanzibar\"}]\nx",
        "",
    ] {
        let o = run(&[], bad);
        assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{bad}");
        assert!(!o.stderr.contains("Zanzibar"), "{}", o.stderr);
    }
    let f = e.write("a.txt", "x");
    assert_eq!(run(&[f.to_str().unwrap()], "[]\n").code, 2);
    assert_eq!(run(&["--stream", "always"], "[]\n").code, 2);
}

/// Detectors that are not regex rules can be turned off by the id that
/// findings show.
#[test]
fn detectors_can_be_disabled() {
    let e = Env::new();
    let text = format!(
        "password={}\nCookie: session={}\n",
        fake("{{gen:alnum24}}", 4),
        fake("{{gen:alnum24}}", 5)
    );
    let ids = || -> Vec<String> {
        let o = e.run(&["--json", "--no-vault"], Some(&text));
        let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        let f = v["findings"].as_array().unwrap();
        f.iter()
            .map(|f| f["rule_id"].as_str().unwrap().to_owned())
            .collect()
    };
    for id in ["kv.secret-assignment", "kv.cookie"] {
        assert!(ids().iter().any(|i| i == id), "{id}: {:?}", ids());
        let o = e.run(&["rules", "disable", "--user", "--", id], None);
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert!(!ids().iter().any(|i| i == id), "{id}");
        assert_eq!(e.run(&["rules", "enable", id], None).code, 0);
        assert!(ids().iter().any(|i| i == id), "{id}");
    }
    for d in nymize_core::detect::DETECTORS {
        assert_eq!(e.run(&["rules", "disable", d.id], None).code, 0, "{}", d.id);
    }
}

#[test]
fn terms_with_fixed_text() {
    let e = Env::new();
    let run = |args: &[&str], stdin: &str| e.run(args, Some(stdin));
    let text = "larkspur and Larkspur-2\n";
    let o = run(
        &["terms", "add", "--replace", "the garden project"],
        "Larkspur\n",
    );
    assert_eq!(o.code, 0, "{}", o.stderr);
    let clean = "the garden project and the garden project-2\n";
    assert_eq!(run(&["-q"], text).stdout, clean);
    assert_eq!(run(&["-q", "--stream", "always"], text).stdout, clean);
    let v: serde_json::Value = serde_json::from_str(&run(&["--json"], text).stdout).unwrap();
    assert_eq!(v["findings"][0]["replacement"], "the garden project");
    assert_eq!(v["findings"][0]["fixed_text"], true);
    // Nothing went to the vault: there is no vault file.
    let vaults = std::fs::read_dir(e.tmp.path().join("data/vaults"));
    let stored = vaults.map_or(0, |d| {
        d.filter(|f| {
            let p = f.as_ref().unwrap().path();
            p.extension().is_some_and(|x| x == "vault")
        })
        .count()
    });
    assert_eq!(stored, 0);
    // A name for one run wins, then the text is back.
    let named = format!("[{{\"value\":\"larkspur\",\"label\":\"X\"}}]\n{text}");
    assert!(
        run(&["-q", "--extra-terms"], &named)
            .stdout
            .starts_with("<X_1> and")
    );
    assert_eq!(run(&["terms", "remove"], "LARKSPUR\n").code, 0);
    assert_eq!(run(&["-q"], text).stdout, text);

    for bad in ["my LARKSPUR", "<EMAIL_1>", " ", "a\nb"] {
        let o = run(&["terms", "add", "--replace", bad], "Larkspur\n");
        assert_eq!(o.code, 2, "{bad}");
        assert!(!o.stderr.contains("Larkspur"), "{}", o.stderr);
    }
    assert_eq!(
        run(&["terms", "add", "--label", "A", "--replace", "b"], "c\n").code,
        2
    );

    // In a project file it needs trust; until then: a placeholder.
    e.write(
        ".nymize.toml",
        "version = 1\n[terms]\nvalues = [{ value = \"Larkspur\", replace = \"it\" }]\n",
    );
    assert!(run(&["-q"], "Larkspur").stdout.starts_with("<TERM_1>"));
    let o = e.run(&["trust", "--show"], None);
    assert!(format!("{}{}", o.stdout, o.stderr).contains("fixed text"));
    assert_eq!(e.run(&["trust", "-y"], None).code, 0);
    assert_eq!(run(&["-q"], "Larkspur").stdout, "it");
}
