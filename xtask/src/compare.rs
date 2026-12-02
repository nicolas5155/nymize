//! `cargo xtask gen-corpus [--seeds N] [--out DIR]` writes the expanded corpus
//! (text files + `expected.json`) so external tools can scan it.
//!
//! `cargo xtask compare-gitleaks [--seeds N]` runs a gitleaks binary
//! (`$GITLEAKS` or `gitleaks` on PATH) on that corpus and prints its recall
//! and precision next to ours. Informational only; never gates CI.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use redact_core::{Engine, compile_rules};
use serde::{Deserialize, Serialize};

use crate::corpus::{self, Case};
use crate::eval::evaluate;

#[derive(Debug, Serialize, Deserialize)]
struct ExpectedFile {
    file: String,
    negative: bool,
    expected: Vec<ExpectedSpan>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ExpectedSpan {
    rule: String,
    start: usize,
    end: usize,
    line: usize,
}

fn file_name(case: &Case) -> String {
    case.name.replace(['/', '#'], "__")
}

pub fn write_corpus(cases: &[Case], out: &Path) -> std::io::Result<()> {
    if out.exists() {
        std::fs::remove_dir_all(out)?;
    }
    std::fs::create_dir_all(out.join("files"))?;
    let mut index = Vec::new();
    for c in cases {
        let name = file_name(c);
        std::fs::write(out.join("files").join(&name), &c.text)?;
        index.push(ExpectedFile {
            file: name,
            negative: c.negative,
            expected: c
                .expected
                .iter()
                .map(|e| ExpectedSpan {
                    rule: e.rule.clone(),
                    start: e.span.start,
                    end: e.span.end,
                    line: c.text[..e.span.start].matches('\n').count() + 1,
                })
                .collect(),
        });
    }
    let json = serde_json::to_string_pretty(&index).expect("index serializes");
    std::fs::write(out.join("expected.json"), json + "\n")
}

fn seeds_and_out(args: &[String]) -> (u64, PathBuf) {
    let value = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
    };
    let seeds = value("--seeds").and_then(|s| s.parse().ok()).unwrap_or(5);
    let out = value("--out")
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::root().join("testdata/generated"));
    (seeds, out)
}

pub fn gen_corpus(args: &[String]) -> ExitCode {
    let (seeds, out) = seeds_and_out(args);
    let cases = match corpus::load(&crate::root().join("testdata"), 0..seeds) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("corpus: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = write_corpus(&cases, &out) {
        eprintln!("{}: {e}", out.display());
        return ExitCode::FAILURE;
    }
    println!("wrote {} cases to {}", cases.len(), out.display());
    ExitCode::SUCCESS
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GlFinding {
    file: String,
    secret: String,
    #[serde(rename = "Match")]
    matched: String,
}

#[derive(Debug, Default)]
struct Score {
    expected: usize,
    found: usize,
    true_findings: usize,
    false_positives: usize,
    misses_by_rule: BTreeMap<String, usize>,
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 1.0 } else { a as f64 / b as f64 }
}

pub fn compare_gitleaks(args: &[String]) -> ExitCode {
    let (seeds, out) = seeds_and_out(args);
    let cases = match corpus::load(&crate::root().join("testdata"), 0..seeds) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("corpus: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = write_corpus(&cases, &out) {
        eprintln!("{}: {e}", out.display());
        return ExitCode::FAILURE;
    }
    let bin = std::env::var("GITLEAKS").unwrap_or_else(|_| "gitleaks".into());
    let report = out.join("gitleaks-report.json");
    let status = Command::new(&bin)
        .arg("dir")
        .arg(out.join("files"))
        .args([
            "--no-banner",
            "--exit-code",
            "0",
            "--report-format",
            "json",
            "--report-path",
        ])
        .arg(&report)
        .status();
    match status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            eprintln!("{bin} exited with {s}");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("cannot run {bin:?} ({e}); set $GITLEAKS or put gitleaks on PATH");
            return ExitCode::FAILURE;
        }
    }
    let findings: Vec<GlFinding> = match std::fs::read_to_string(&report)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("{}: {e}", report.display());
            return ExitCode::FAILURE;
        }
    };

    // Score gitleaks: an expected value counts as found if a finding in the
    // same file has a Secret (or, failing that, Match) that contains it.
    let mut gl = Score::default();
    let mut by_file: BTreeMap<String, Vec<&GlFinding>> = BTreeMap::new();
    for f in &findings {
        let name = Path::new(&f.file)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        by_file.entry(name).or_default().push(f);
    }
    for c in &cases {
        let fs = by_file.get(&file_name(c)).cloned().unwrap_or_default();
        let values: Vec<&str> = c.expected.iter().map(|e| &c.text[e.span.clone()]).collect();
        for (e, v) in c.expected.iter().zip(&values) {
            gl.expected += 1;
            if fs
                .iter()
                .any(|f| f.secret.contains(v) || f.matched.contains(v))
            {
                gl.found += 1;
            } else {
                *gl.misses_by_rule.entry(e.rule.clone()).or_default() += 1;
            }
        }
        for f in &fs {
            let related = values
                .iter()
                .any(|v| f.secret.contains(v) || v.contains(f.secret.as_str()));
            if related {
                gl.true_findings += 1;
            } else {
                gl.false_positives += 1;
            }
        }
    }

    let rules = match redact_rules::load(None).and_then(|f| compile_rules(&f)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let ours = evaluate(&Engine::new(rules, [0; 32]), &cases);

    let mut md = String::from("## redact vs gitleaks (same corpus)\n\n");
    md.push_str("| tool | expected | found | recall | precision | false positives |\n|---|---:|---:|---:|---:|---:|\n");
    md.push_str(&format!(
        "| redact | {} | {} | {:.3} | {:.3} | {} |\n",
        ours.expected, ours.found, ours.recall, ours.precision, ours.false_positives
    ));
    md.push_str(&format!(
        "| gitleaks | {} | {} | {:.3} | {:.3} | {} |\n",
        gl.expected,
        gl.found,
        ratio(gl.found, gl.expected),
        ratio(gl.true_findings, gl.true_findings + gl.false_positives),
        gl.false_positives
    ));
    if !gl.misses_by_rule.is_empty() {
        md.push_str("\ngitleaks misses by expected rule (PII is out of scope for gitleaks):\n\n");
        for (r, n) in &gl.misses_by_rule {
            md.push_str(&format!("- `{r}`: {n}\n"));
        }
    }
    println!("{md}");
    if let Ok(summary) = std::env::var("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(summary) {
            let _ = writeln!(f, "{md}");
        }
    }
    ExitCode::SUCCESS
}
