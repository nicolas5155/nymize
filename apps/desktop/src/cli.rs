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
    summary: Summary,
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
    line: Option<u64>,
    start: usize,
    end: usize,
}

#[derive(Deserialize)]
struct Summary {
    replaced: u64,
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
    pub fn redact(&self, text: &str, opts: &Opts) -> Result<Redaction, String> {
        let out = self.run(&["--json", "--client", "agent"], opts, text.as_bytes())?;
        let doc: RedactDoc = parse(&out)?;
        if doc.version != 1 {
            return Err(format!("unsupported nymize output version {}", doc.version));
        }
        let offsets: Vec<usize> = doc.findings.iter().flat_map(|f| [f.start, f.end]).collect();
        let utf16 = utf16_offsets(text, &offsets);
        let findings = doc
            .findings
            .into_iter()
            .zip(utf16.chunks(2))
            .map(|(f, o)| FindingView {
                rule_id: f.rule_id,
                category: f.category,
                severity: f.severity,
                action: f.action,
                preview: f.preview,
                replacement: f.replacement,
                line: f.line,
                start: o[0],
                end: o[1],
            })
            .collect();
        Ok(Redaction {
            output: doc.output,
            findings,
            replaced: doc.summary.replaced,
            vault: doc.vault,
        })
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
        let r = cli.redact("é abc123\n", &opts).unwrap();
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
        let e = cli.redact("x", &Opts::default()).unwrap_err();
        assert_eq!(e, "nymize: vault key: locked");
        let cli = fake(d.path(), "exit 4");
        assert!(
            cli.restore("x", &Opts::default())
                .unwrap_err()
                .contains("failed")
        );
        let cli = fake(d.path(), "echo not json");
        assert!(
            cli.redact("x", &Opts::default())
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
