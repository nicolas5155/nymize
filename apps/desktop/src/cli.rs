//! Runs the bundled `nymize` CLI and reads its JSON output.
//!
//! All detection, configuration, trust and vault handling stays in the CLI;
//! the app only passes text in and shows what comes back. The CLI never
//! prints raw findings (only masked previews), so its messages can be shown
//! as they are.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

/// The `nymize` binary and the environment to run it with.
#[derive(Debug, Clone)]
pub struct Cli {
    bin: PathBuf,
    env: Vec<(String, OsString)>,
}

/// Per-call options: where to run (selects `.nymize.toml` and the vault)
/// and an optional level override.
#[derive(Debug, Clone, Default)]
pub struct Opts {
    pub cwd: PathBuf,
    pub level: Option<String>,
}

/// One finding as the window shows it. `start`/`end` are UTF-16 offsets
/// into the text that was redacted (what JavaScript strings use).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FindingView {
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub action: String,
    pub preview: String,
    pub replacement: Option<String>,
    pub line: Option<u64>,
    pub start: usize,
    pub end: usize,
    /// Findings with the same rule and the same value share a group, so the
    /// window can list them once and ignore them together.
    pub group: usize,
    /// Left as it is in this run (the user chose "Ignore this time").
    pub skipped: bool,
    /// `replacement` is the user's own text (it cannot be restored).
    pub custom: bool,
}

/// A value to leave as it is in one run: the rule that found it and the
/// exact text.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Skip {
    pub rule_id: String,
    pub value: String,
}

/// Text to hide that no rule found, with an optional name for its
/// placeholder as the user typed it, or a `text` to use exactly as typed.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Term {
    pub value: String,
    pub name: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
}

impl Term {
    /// The placeholder label for the name; `None` without one.
    fn label(&self) -> Result<Option<String>, String> {
        match self.name.as_deref().map(str::trim) {
            None | Some("") => Ok(None),
            Some(n) => label_from(n).map(Some),
        }
    }
}

/// "project x" → `PROJECT_X`.
fn label_from(name: &str) -> Result<String, String> {
    if name.chars().any(|c| c.is_alphanumeric() && !c.is_ascii()) {
        return Err("the name can only have the letters A to Z and digits".into());
    }
    let words: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    let label = words.join("_");
    if !label.starts_with(|c: char| c.is_ascii_uppercase()) {
        return Err("the name must start with a letter".into());
    }
    if label.len() > 32 {
        return Err("the name can have at most 32 characters".into());
    }
    Ok(label)
}

/// The user's own text to put in place of a value in one run, instead of
/// its placeholder: the rule that found it and the exact value.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Custom {
    pub rule_id: String,
    pub value: String,
    pub text: String,
}

impl Custom {
    fn check(&self) -> Result<(), String> {
        if self.text.trim().is_empty() {
            return Err("type the text to use instead".into());
        }
        if self
            .text
            .to_lowercase()
            .contains(&self.value.to_lowercase())
        {
            return Err("the new text contains the value it should hide".into());
        }
        if has_placeholder(&self.text) {
            return Err(
                "the new text looks like a placeholder: Restore would put another value there"
                    .into(),
            );
        }
        Ok(())
    }

    fn applies_to(&self, rule_id: &str, value: &str) -> bool {
        self.rule_id == rule_id
            && (self.value == value
                // Terms are found in any case.
                || rule_id == "term" && self.value.eq_ignore_ascii_case(value))
    }
}

/// Whether `text` contains something like `<EMAIL_1>`.
fn has_placeholder(text: &str) -> bool {
    text.split('<').skip(1).any(|rest| {
        let Some((inner, _)) = rest.split_once('>') else {
            return false;
        };
        let Some((label, n)) = inner.rsplit_once('_') else {
            return false;
        };
        label.starts_with(|c: char| c.is_ascii_uppercase())
            && label
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            && !n.is_empty()
            && n.chars().all(|c| c.is_ascii_digit())
    })
}

/// What a `nymize safe|terms|rules` change did.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ListChange {
    pub file: String,
    pub changed: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Redaction {
    pub output: String,
    pub findings: Vec<FindingView>,
    pub replaced: u64,
    pub vault: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Restoration {
    pub output: String,
    pub restored: u64,
    pub unknown: Vec<String>,
}

// The parts of the CLI's JSON the app uses.
#[derive(Deserialize)]
struct RedactDoc {
    version: u32,
    output: String,
    findings: Vec<RedactFinding>,
    vault: Option<String>,
}

#[derive(Deserialize)]
struct RedactFinding {
    rule_id: String,
    category: String,
    severity: String,
    action: String,
    preview: String,
    replacement: Option<String>,
    /// The text of a saved term.
    #[serde(default)]
    fixed_text: bool,
    line: Option<u64>,
    start: usize,
    end: usize,
}

#[derive(Deserialize)]
struct UnredactDoc {
    version: u32,
    output: String,
    restored: u64,
    unknown: Vec<String>,
}

impl Cli {
    /// The `nymize` inside the app bundle (`Contents/MacOS/nymize`, next to
    /// the app's own executable). Never looked up on `PATH`.
    pub fn bundled() -> Result<Cli, String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find the app: {e}"))?;
        let bin = exe.with_file_name("nymize");
        if bin.is_file() {
            Ok(Cli::at(bin))
        } else {
            Err(format!(
                "the nymize command is missing from the app ({})",
                bin.display()
            ))
        }
    }

    pub fn at(bin: impl Into<PathBuf>) -> Cli {
        Cli {
            bin: bin.into(),
            env: Vec::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.bin
    }

    /// Adds an environment variable for every call (the self-test uses its
    /// own config and data directories).
    pub fn with_env(mut self, key: &str, value: impl Into<OsString>) -> Cli {
        self.env.push((key.to_owned(), value.into()));
        self
    }

    /// Redacts `text` as the CLI would for an AI tool (`--client agent`).
    /// Findings matching `skip` are left as they are in the output; `once`
    /// is hidden in this run only; `custom` texts take the place of
    /// placeholders (and of values that would only get a warning).
    pub fn redact(
        &self,
        text: &str,
        opts: &Opts,
        skip: &[Skip],
        once: &[Term],
        custom: &[Custom],
    ) -> Result<Redaction, String> {
        custom.iter().try_for_each(Custom::check)?;
        let mut args = vec!["--json", "--client", "agent"];
        let mut stdin = Vec::new();
        if !once.is_empty() {
            // On stdin, so the values are not visible in process listings.
            args.push("--extra-terms");
            let list = once
                .iter()
                .map(|t| {
                    Ok(match t.label()? {
                        Some(l) => serde_json::json!({"value": t.value, "label": l}),
                        None => serde_json::json!(t.value),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            stdin = serde_json::to_vec(&list).map_err(|e| e.to_string())?;
            stdin.push(b'\n');
        }
        stdin.extend_from_slice(text.as_bytes());
        let out = self.run(&args, opts, &stdin)?;
        let doc: RedactDoc = parse(&out)?;
        if doc.version != 1 {
            return Err(format!("unsupported nymize output version {}", doc.version));
        }
        let value = |f: &RedactFinding| text.get(f.start..f.end).unwrap_or_default();
        let skipped: Vec<bool> = doc
            .findings
            .iter()
            .map(|f| {
                skip.iter()
                    .any(|s| s.rule_id == f.rule_id && s.value == value(f))
            })
            .collect();
        let own: Vec<Option<&str>> = doc
            .findings
            .iter()
            .map(|f| {
                custom
                    .iter()
                    .find(|c| c.applies_to(&f.rule_id, value(f)))
                    .map(|c| c.text.as_str())
            })
            .collect();
        let output = if skipped.contains(&true) || own.iter().any(Option::is_some) {
            rebuild(text, &doc.findings, &skipped, &own)?
        } else {
            doc.output
        };
        let mut groups: Vec<(&str, &str)> = Vec::new();
        let group: Vec<usize> = doc
            .findings
            .iter()
            .map(|f| {
                let key = (f.rule_id.as_str(), value(f));
                groups.iter().position(|g| *g == key).unwrap_or_else(|| {
                    groups.push(key);
                    groups.len() - 1
                })
            })
            .collect();
        drop(groups);
        let offsets: Vec<usize> = doc.findings.iter().flat_map(|f| [f.start, f.end]).collect();
        let utf16 = utf16_offsets(text, &offsets);
        let findings: Vec<FindingView> = doc
            .findings
            .into_iter()
            .zip(utf16.chunks(2))
            .zip(group.into_iter().zip(skipped).zip(own))
            .map(|((f, o), ((group, skipped), own))| FindingView {
                rule_id: f.rule_id,
                category: f.category,
                severity: f.severity,
                action: f.action,
                preview: f.preview,
                replacement: own.map(str::to_owned).or(f.replacement),
                line: f.line,
                start: o[0],
                end: o[1],
                group,
                skipped,
                custom: own.is_some() || f.fixed_text,
            })
            .collect();
        let replaced = findings
            .iter()
            .filter(|f| f.replacement.is_some() && !f.skipped)
            .count() as u64;
        Ok(Redaction {
            output,
            findings,
            replaced,
            vault: doc.vault,
        })
    }

    /// `nymize safe add|remove`: values that are never reported. The CLI
    /// stores only their SHA-256 hashes, in the user config.
    pub fn safe(&self, values: &[String], add: bool, opts: &Opts) -> Result<ListChange, String> {
        let verb = if add { "add" } else { "remove" };
        self.list(&["safe", verb], values, opts)
    }

    /// `nymize terms add|remove`: a literal value that is always hidden, in
    /// the user config.
    pub fn term(&self, term: &Term, add: bool, opts: &Opts) -> Result<ListChange, String> {
        let values = std::slice::from_ref(&term.value);
        if let (true, Some(text)) = (add, &term.text) {
            let replace = format!("--replace={text}");
            return self.list(&["terms", "add", &replace], values, opts);
        }
        match term.label()? {
            Some(l) if add => self.list(&["terms", "add", "--label", &l], values, opts),
            _ if add => self.list(&["terms", "add"], values, opts),
            _ => self.list(&["terms", "remove"], values, opts),
        }
    }

    /// `nymize rules disable|enable ID`, in the user config.
    pub fn toggle_rule(&self, id: &str, enable: bool, opts: &Opts) -> Result<ListChange, String> {
        let verb = if enable { "enable" } else { "disable" };
        let out = self.run(&["--json", "rules", verb, "--user", "--", id], opts, b"")?;
        parse_change(&out)
    }

    fn list(&self, command: &[&str], values: &[String], opts: &Opts) -> Result<ListChange, String> {
        if values.is_empty() {
            return Err("nothing selected".into());
        }
        if values.iter().any(|v| v.contains('\0')) {
            return Err("values cannot contain NUL characters".into());
        }
        let args = [&["--json"], command, &["--user", "-0"]].concat();
        let stdin = values.join("\0");
        let out = self.run(&args, opts, stdin.as_bytes())?;
        parse_change(&out)
    }

    /// Puts the values behind known placeholders back.
    pub fn restore(&self, text: &str, opts: &Opts) -> Result<Restoration, String> {
        let out = self.run(&["--json", "unredact"], opts, text.as_bytes())?;
        let doc: UnredactDoc = parse(&out)?;
        if doc.version != 1 {
            return Err(format!("unsupported nymize output version {}", doc.version));
        }
        Ok(Restoration {
            output: doc.output,
            restored: doc.restored,
            unknown: doc.unknown,
        })
    }

    /// Redacts a file into another file (for files too large to show).
    pub fn redact_file(&self, input: &Path, output: &Path, opts: &Opts) -> Result<(), String> {
        let (i, o) = (input.as_os_str(), output.as_os_str());
        let args: [&std::ffi::OsStr; 6] = [
            "-q".as_ref(),
            "--client".as_ref(),
            "agent".as_ref(),
            "-o".as_ref(),
            o,
            i,
        ];
        self.run(&args, opts, b"").map(drop)
    }

    /// `nymize --version`.
    pub fn version(&self) -> Result<String, String> {
        let out = self.run(&["--version"], &Opts::default(), b"")?;
        Ok(String::from_utf8_lossy(&out).trim().to_owned())
    }

    fn run<S: AsRef<std::ffi::OsStr>>(
        &self,
        args: &[S],
        opts: &Opts,
        stdin: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut cmd = Command::new(&self.bin);
        if let Some(level) = &opts.level {
            cmd.args(["--level", level]);
        }
        cmd.args(args)
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !opts.cwd.as_os_str().is_empty() {
            cmd.current_dir(&opts.cwd);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run nymize ({}): {e}", self.bin.display()))?;
        // Write from another thread: a large output fills the pipe while we
        // are still writing the input.
        let mut sin = child.stdin.take().expect("piped stdin");
        let input = stdin.to_vec();
        let writer = std::thread::spawn(move || {
            // The CLI may exit early (usage errors); its stderr says why.
            let _ = sin.write_all(&input);
        });
        let out = child
            .wait_with_output()
            .map_err(|e| format!("nymize did not finish: {e}"))?;
        let _ = writer.join();
        if out.status.success() {
            return Ok(out.stdout);
        }
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        Err(if msg.is_empty() {
            format!("nymize failed ({})", out.status)
        } else {
            msg
        })
    }
}

#[derive(Deserialize)]
struct ChangeDoc {
    version: u32,
    #[serde(flatten)]
    change: ListChange,
}

fn parse_change(out: &[u8]) -> Result<ListChange, String> {
    let doc: ChangeDoc = parse(out)?;
    if doc.version != 1 {
        return Err(format!("unsupported nymize output version {}", doc.version));
    }
    Ok(doc.change)
}

/// The cleaned text with the `skipped` findings left as they are: every
/// other finding gets the user's `own` text or its replacement (the CLI's
/// own output is exactly this with nothing skipped and no own text). Spans are byte offsets into `text`
/// and do not overlap.
fn rebuild(
    text: &str,
    findings: &[RedactFinding],
    skipped: &[bool],
    own: &[Option<&str>],
) -> Result<String, String> {
    let mut order: Vec<usize> = (0..findings.len()).collect();
    order.sort_by_key(|&i| findings[i].start);
    let mut out = String::with_capacity(text.len());
    let mut pos = 0;
    for i in order {
        let f = &findings[i];
        let Some(r) = own[i].or(f.replacement.as_deref()).filter(|_| !skipped[i]) else {
            continue;
        };
        let (Some(before), true) = (text.get(pos..f.start), f.end <= text.len()) else {
            return Err("unexpected output from nymize: finding spans do not fit the text".into());
        };
        out.push_str(before);
        out.push_str(r);
        pos = f.end;
    }
    out.push_str(text.get(pos..).unwrap_or_default());
    Ok(out)
}

fn parse<'a, T: Deserialize<'a>>(out: &'a [u8]) -> Result<T, String> {
    serde_json::from_slice(out).map_err(|e| format!("unexpected output from nymize: {e}"))
}

/// Converts byte offsets into `text` to UTF-16 offsets, in one pass. An
/// offset inside a character counts the characters that end at or before
/// it.
pub fn utf16_offsets(text: &str, offsets: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..offsets.len()).collect();
    order.sort_by_key(|&i| offsets[i]);
    let mut out = vec![0; offsets.len()];
    let mut chars = text.char_indices().peekable();
    let mut units = 0;
    for i in order {
        let target = offsets[i];
        while let Some(&(pos, c)) = chars.peek() {
            if pos + c.len_utf8() > target {
                break;
            }
            units += c.len_utf16();
            chars.next();
        }
        out[i] = units;
    }
    out
}

/// "3 values replaced (2 secret, 1 email)", "1 kept" for warnings; counts
/// and categories only.
pub fn describe(findings: &[FindingView]) -> String {
    use std::collections::BTreeMap;
    let mut by_cat: BTreeMap<&str, usize> = BTreeMap::new();
    let mut kept = 0;
    for f in findings {
        if f.replacement.is_some() {
            *by_cat.entry(&f.category).or_default() += 1;
        } else {
            kept += 1;
        }
    }
    let replaced: usize = by_cat.values().sum();
    let mut s = match replaced {
        0 => "Nothing to replace".to_owned(),
        1 => "1 value replaced".to_owned(),
        n => format!("{n} values replaced"),
    };
    if replaced > 0 {
        let cats: Vec<String> = by_cat
            .iter()
            .map(|(c, n)| format!("{n} {}", c.replace('-', " ")))
            .collect();
        s.push_str(&format!(" ({})", cats.join(", ")));
    }
    if kept > 0 {
        s.push_str(&format!(", {kept} kept as a warning"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_offsets_handle_multibyte_text() {
        // "é" is 2 bytes / 1 unit, "😀" is 4 bytes / 2 units.
        let text = "é😀ab";
        assert_eq!(utf16_offsets(text, &[0, 2, 6, 7, 8]), vec![0, 1, 3, 4, 5]);
        // Unsorted input, and an offset inside a character.
        assert_eq!(utf16_offsets(text, &[7, 3, 0]), vec![4, 1, 0]);
        assert_eq!(utf16_offsets("", &[0]), vec![0]);
    }

    fn view(category: &str, replaced: bool) -> FindingView {
        FindingView {
            rule_id: "r".into(),
            category: category.into(),
            severity: "high".into(),
            action: if replaced { "redact" } else { "warn" }.into(),
            preview: "ab…yz".into(),
            replacement: replaced.then(|| "<X_1>".into()),
            line: Some(1),
            start: 0,
            end: 1,
            group: 0,
            skipped: false,
            custom: false,
        }
    }

    #[test]
    fn describe_counts_by_category() {
        assert_eq!(describe(&[]), "Nothing to replace");
        assert_eq!(
            describe(&[view("email", true)]),
            "1 value replaced (1 email)"
        );
        assert_eq!(
            describe(&[
                view("secret", true),
                view("email", true),
                view("secret", true),
                view("ip", false),
            ]),
            "3 values replaced (1 email, 2 secret), 1 kept as a warning"
        );
        assert_eq!(
            describe(&[view("private-key", true)]),
            "1 value replaced (1 private key)"
        );
    }

    /// A stand-in for `nymize`: prints canned JSON, or fails like the CLI.
    #[cfg(unix)]
    fn fake(dir: &Path, body: &str) -> Cli {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("nymize");
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        Cli::at(bin)
    }

    #[cfg(unix)]
    #[test]
    fn redact_parses_the_cli_json() {
        let d = tempfile::tempdir().unwrap();
        // Records its arguments and stdin, then answers like `nymize --json`.
        let args = d.path().join("args");
        let stdin = d.path().join("stdin");
        let cli = fake(
            d.path(),
            &format!(
                r#"printf '%s\n' "$@" > {args}; cat > {stdin}
cat <<'JSON'
{{"version":1,"output":"é <SECRET_1>\n","findings":[{{"rule_id":"kv.secret","source":{{"kind":"builtin","pack":"detectors"}},"category":"secret","severity":"medium","confidence":"high","action":"redact","layer":"key-value","start":3,"end":9,"line":1,"col":3,"preview":"••••(6)","replacement":"<SECRET_1>"}}],"summary":{{"findings":1,"replaced":1,"by_action":{{"redact":1}}}},"vault":"global"}}
JSON"#,
                args = args.display(),
                stdin = stdin.display()
            ),
        );
        let opts = Opts {
            cwd: d.path().into(),
            level: Some("strict".into()),
        };
        let r = cli.redact("é abc123\n", &opts, &[], &[], &[]).unwrap();
        assert_eq!(r.output, "é <SECRET_1>\n");
        assert_eq!(r.replaced, 1);
        assert_eq!(r.vault.as_deref(), Some("global"));
        assert_eq!((r.findings[0].start, r.findings[0].end), (2, 8));
        assert_eq!(r.findings[0].preview, "••••(6)");
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "--level\nstrict\n--json\n--client\nagent\n"
        );
        assert_eq!(std::fs::read_to_string(&stdin).unwrap(), "é abc123\n");
    }

    /// Two findings of one value and one of another, like `nymize --json`.
    #[cfg(unix)]
    fn three_findings(d: &Path) -> Cli {
        let f = |start: usize, end: usize, r: &str| {
            format!(
                r#"{{"rule_id":"pii.email","category":"email","severity":"medium","action":"redact","start":{start},"end":{end},"line":1,"preview":"a…b","replacement":"{r}"}}"#
            )
        };
        let findings = [f(0, 3, "<E_1>"), f(4, 7, "<E_2>"), f(8, 11, "<E_1>")].join(",");
        fake(
            d,
            &format!(
                "cat > /dev/null\ncat <<'JSON'\n{{\"version\":1,\"output\":\"<E_1> <E_2> <E_1>\",\"findings\":[{findings}],\"summary\":{{\"replaced\":3}},\"vault\":\"global\"}}\nJSON"
            ),
        )
    }

    #[cfg(unix)]
    #[test]
    fn same_values_share_a_group_and_can_be_skipped() {
        let d = tempfile::tempdir().unwrap();
        let cli = three_findings(d.path());
        let text = "aaa bbb aaa";
        let r = cli.redact(text, &Opts::default(), &[], &[], &[]).unwrap();
        let groups: Vec<usize> = r.findings.iter().map(|f| f.group).collect();
        assert_eq!(groups, [0, 1, 0]);
        assert_eq!(r.output, "<E_1> <E_2> <E_1>");

        let skip = [Skip {
            rule_id: "pii.email".into(),
            value: "aaa".into(),
        }];
        let r = cli.redact(text, &Opts::default(), &skip, &[], &[]).unwrap();
        assert_eq!(r.output, "aaa <E_2> aaa");
        assert_eq!(r.replaced, 1);
        let skipped: Vec<bool> = r.findings.iter().map(|f| f.skipped).collect();
        assert_eq!(skipped, [true, false, true]);
        // Another rule's id does not match.
        let other = [Skip {
            rule_id: "pii.phone".into(),
            value: "aaa".into(),
        }];
        assert_eq!(
            cli.redact(text, &Opts::default(), &other, &[], &[])
                .unwrap()
                .replaced,
            3
        );
    }

    #[cfg(unix)]
    #[test]
    fn own_text_takes_the_place_of_placeholders() {
        let d = tempfile::tempdir().unwrap();
        let cli = three_findings(d.path());
        let own = |rule: &str, value: &str, text: &str| Custom {
            rule_id: rule.into(),
            value: value.into(),
            text: text.into(),
        };
        let run =
            |c: &[Custom], skip: &[Skip]| cli.redact("aaa bbb aaa", &Opts::default(), skip, &[], c);
        let r = run(&[own("pii.email", "aaa", "the client")], &[]).unwrap();
        assert_eq!(r.output, "the client <E_2> the client");
        assert_eq!(r.replaced, 3);
        assert_eq!(r.findings[0].replacement.as_deref(), Some("the client"));
        let custom: Vec<bool> = r.findings.iter().map(|f| f.custom).collect();
        assert_eq!(custom, [true, false, true]);
        // Another rule or case does not match; ignoring wins.
        for c in [own("pii.phone", "aaa", "x"), own("pii.email", "AAA", "x")] {
            assert_eq!(run(&[c], &[]).unwrap().output, "<E_1> <E_2> <E_1>");
        }
        let skip = [Skip {
            rule_id: "pii.email".into(),
            value: "aaa".into(),
        }];
        let r = run(&[own("pii.email", "aaa", "x")], &skip).unwrap();
        assert_eq!(r.output, "aaa <E_2> aaa");
        assert!(own("term", "Larkspur", "x").applies_to("term", "LARKSPUR"));
        for bad in [" ", "my AAA", "see <EMAIL_12>", "<A_B_1>"] {
            assert!(run(&[own("pii.email", "aaa", bad)], &[]).is_err(), "{bad}");
        }
        for ok in ["<client>", "a < b_1 > c", "<EMAIL>", "<email_1>"] {
            assert!(run(&[own("pii.email", "aaa", ok)], &[]).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rebuild_matches_the_cli_and_checks_spans() {
        let f = |start, end, r: Option<&str>| RedactFinding {
            rule_id: "r".into(),
            category: "c".into(),
            severity: "high".into(),
            action: "redact".into(),
            preview: "p".into(),
            replacement: r.map(Into::into),
            fixed_text: false,
            line: None,
            start,
            end,
        };
        // Unsorted, with a kept (warn) finding in between.
        let fs = [f(7, 10, Some("<B>")), f(0, 2, Some("<A>")), f(4, 6, None)];
        assert_eq!(
            rebuild("é1 xy zzz!", &fs, &[false; 3], &[None; 3]).unwrap(),
            "<A>1 xy <B>!"
        );
        assert_eq!(
            rebuild("é1 xy zzz!", &fs, &[true, false, false], &[None; 3]).unwrap(),
            "<A>1 xy zzz!"
        );
        assert!(rebuild("short", &[f(2, 40, Some("<X>"))], &[false], &[None]).is_err());
    }

    #[test]
    fn names_become_labels() {
        for (name, label) in [
            ("project x", "PROJECT_X"),
            ("  Acme -- Corp. ", "ACME_CORP"),
            ("X1", "X1"),
        ] {
            assert_eq!(label_from(name).unwrap(), label);
        }
        for bad in ["1st", "--", "Müller", &"x".repeat(33)] {
            assert!(label_from(bad).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn one_off_terms_go_before_the_text() {
        let d = tempfile::tempdir().unwrap();
        let (args, stdin) = (d.path().join("args"), d.path().join("stdin"));
        let cli = fake(
            d.path(),
            &format!(
                r#"printf '%s\n' "$@" > {}; cat > {}; echo '{{"version":1,"output":"","findings":[],"summary":{{"replaced":0}},"vault":null}}'"#,
                args.display(),
                stdin.display()
            ),
        );
        let once = [
            Term {
                value: "Lark \"spur\"".into(),
                name: Some("project x".into()),
                text: None,
            },
            Term {
                value: "b".into(),
                name: None,
                text: None,
            },
        ];
        cli.redact("text\n", &Opts::default(), &[], &once, &[])
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "--json\n--client\nagent\n--extra-terms\n"
        );
        let sent = std::fs::read_to_string(&stdin).unwrap();
        let (list, text) = sent.split_once('\n').unwrap();
        assert_eq!(text, "text\n");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(list).unwrap(),
            serde_json::json!([{"value": "Lark \"spur\"", "label": "PROJECT_X"}, "b"])
        );
    }

    #[cfg(unix)]
    #[test]
    fn list_changes_send_values_on_stdin() {
        let d = tempfile::tempdir().unwrap();
        let args = d.path().join("args");
        let stdin = d.path().join("stdin");
        let cli = fake(
            d.path(),
            &format!(
                r#"printf '%s\n' "$@" > {args}; cat > {stdin}; echo '{{"version":1,"file":"~/.config/nymize/config.toml","changed":2,"total":5}}'"#,
                args = args.display(),
                stdin = stdin.display()
            ),
        );
        let values = ["a b".to_owned(), "c\nd".to_owned()];
        let c = cli.safe(&values, true, &Opts::default()).unwrap();
        assert_eq!((c.changed, c.total), (2, 5));
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "--json\nsafe\nadd\n--user\n-0\n"
        );
        assert_eq!(std::fs::read(&stdin).unwrap(), b"a b\0c\nd");
        let term = |name: Option<&str>| Term {
            value: "a b".into(),
            name: name.map(Into::into),
            text: None,
        };
        let exact = Term {
            text: Some("-the client".into()),
            ..term(None)
        };
        for (t, add, want) in [
            (term(Some("x")), false, "remove"),
            (term(None), true, "add"),
            (term(Some(" ")), true, "add"),
            (term(Some("project x")), true, "add\n--label\nPROJECT_X"),
            (exact.clone(), true, "add\n--replace=-the client"),
            (exact, false, "remove"),
        ] {
            cli.term(&t, add, &Opts::default()).unwrap();
            assert_eq!(
                std::fs::read_to_string(&args).unwrap(),
                format!("--json\nterms\n{want}\n--user\n-0\n")
            );
            assert_eq!(std::fs::read(&stdin).unwrap(), b"a b");
        }
        cli.toggle_rule("pii.phone", false, &Opts::default())
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "--json\nrules\ndisable\n--user\n--\npii.phone\n"
        );
        assert!(cli.safe(&[], true, &Opts::default()).is_err());
        assert!(cli.safe(&["a\0b".into()], true, &Opts::default()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn restore_parses_the_cli_json() {
        let d = tempfile::tempdir().unwrap();
        let cli = fake(
            d.path(),
            r#"cat > /dev/null; echo '{"version":1,"output":"x","restored":2,"unknown":["<NOPE_1>"],"vault":"global"}'"#,
        );
        let r = cli.restore("<A_1> <NOPE_1>", &Opts::default()).unwrap();
        assert_eq!((r.output.as_str(), r.restored), ("x", 2));
        assert_eq!(r.unknown, vec!["<NOPE_1>".to_owned()]);
    }

    #[cfg(unix)]
    #[test]
    fn errors_carry_the_cli_message() {
        let d = tempfile::tempdir().unwrap();
        let cli = fake(d.path(), "echo 'nymize: vault key: locked' >&2; exit 5");
        let e = cli
            .redact("x", &Opts::default(), &[], &[], &[])
            .unwrap_err();
        assert_eq!(e, "nymize: vault key: locked");
        let cli = fake(d.path(), "exit 4");
        assert!(
            cli.restore("x", &Opts::default())
                .unwrap_err()
                .contains("failed")
        );
        let cli = fake(d.path(), "echo not json");
        assert!(
            cli.redact("x", &Opts::default(), &[], &[], &[])
                .unwrap_err()
                .contains("unexpected output")
        );
        let cli = fake(
            d.path(),
            r#"echo '{"version":2,"output":"","restored":0,"unknown":[]}'"#,
        );
        assert!(
            cli.restore("x", &Opts::default())
                .unwrap_err()
                .contains("version 2")
        );
        assert!(Cli::at("/nonexistent/nymize").version().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn large_input_and_output_do_not_deadlock() {
        let d = tempfile::tempdir().unwrap();
        // Echoes stdin back inside the JSON shape: input and output both
        // far larger than a pipe buffer.
        let cli = fake(
            d.path(),
            r#"printf '{"version":1,"output":"'; tr -d '\n'; printf '","restored":0,"unknown":[]}'"#,
        );
        let big = "a".repeat(4 << 20);
        let r = cli.restore(&big, &Opts::default()).unwrap();
        assert_eq!(r.output.len(), big.len());
    }
}
