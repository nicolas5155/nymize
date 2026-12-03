//! `cargo xtask eval`: precision / recall of the built-in rules on the corpus.
//!
//! Flags:
//! - `--check`: fail on regressions vs `testdata/baseline.json`, on absolute
//!   thresholds, or if a built-in rule has no corpus case
//! - `--update-baseline`: write the current numbers as the new baseline
//! - `--json PATH`: write full metrics as JSON
//! - `--seeds N`: number of generator seeds per template (default 5)

use std::collections::BTreeMap;
use std::process::ExitCode;

use redact_core::{Engine, ScanContext, compile_rules, mask};
use serde::{Deserialize, Serialize};

use crate::corpus::{self, Case};

const BASELINE: &str = "testdata/baseline.json";
/// Allowed drop vs. the baseline before `--check` fails (1 percentage point).
const TOLERANCE: f64 = 0.01;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub recall: f64,
    pub precision: f64,
    /// Absolute floors; raised as layers are added (plan target 0.98 / 0.95).
    pub min_recall: f64,
    pub min_precision: f64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct RuleStats {
    pub expected: usize,
    pub found: usize,
    pub false_positives: usize,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Metrics {
    pub cases: usize,
    pub expected: usize,
    pub found: usize,
    pub true_findings: usize,
    pub false_positives: usize,
    /// False positives in `negatives/` (tricky non-secrets) only.
    pub negative_false_positives: usize,
    pub recall: f64,
    pub precision: f64,
    pub per_rule: BTreeMap<String, RuleStats>,
    pub per_category: BTreeMap<String, RuleStats>,
    /// "case:line rule" for each missed span.
    pub misses: Vec<String>,
    /// "case:line rule preview" for each false positive.
    pub false_positive_list: Vec<String>,
    pub uncovered_rules: Vec<String>,
}

fn line_of(text: &str, off: usize) -> usize {
    text[..off].matches('\n').count() + 1
}

pub fn evaluate(engine: &Engine, cases: &[Case]) -> Metrics {
    let mut m = Metrics {
        cases: cases.len(),
        ..Default::default()
    };
    let category_of: BTreeMap<String, String> = engine
        .rules()
        .iter()
        .map(|r| (r.id.to_string(), r.category.to_string()))
        .collect();
    let ctx = ScanContext::default();
    for case in cases {
        let findings = engine.scan(case.text.as_bytes(), &ctx);
        for exp in &case.expected {
            m.expected += 1;
            let st = m.per_rule.entry(exp.rule.clone()).or_default();
            st.expected += 1;
            let covered = findings
                .iter()
                .any(|f| f.span.start <= exp.span.start && f.span.end >= exp.span.end);
            if covered {
                m.found += 1;
                st.found += 1;
            } else {
                m.misses.push(format!(
                    "{}:{} {}",
                    case.name,
                    line_of(&case.text, exp.span.start),
                    exp.rule
                ));
            }
        }
        for f in &findings {
            let overlaps = case
                .expected
                .iter()
                .any(|e| f.span.start < e.span.end && e.span.start < f.span.end);
            if overlaps {
                m.true_findings += 1;
            } else {
                m.false_positives += 1;
                if case.negative {
                    m.negative_false_positives += 1;
                }
                m.per_rule
                    .entry(f.rule_id.to_string())
                    .or_default()
                    .false_positives += 1;
                m.false_positive_list.push(format!(
                    "{}:{} {} {}",
                    case.name,
                    line_of(&case.text, f.span.start),
                    f.rule_id,
                    mask(&case.text.as_bytes()[f.span.clone()])
                ));
            }
        }
    }
    for (rule, st) in &m.per_rule {
        let cat = category_of
            .get(rule)
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let c = m.per_category.entry(cat).or_default();
        c.expected += st.expected;
        c.found += st.found;
        c.false_positives += st.false_positives;
    }
    m.uncovered_rules = engine
        .rules()
        .iter()
        .map(|r| r.id.to_string())
        // Generated gitleaks rules are not required to have corpus cases.
        .filter(|id| !id.starts_with("gitleaks."))
        .filter(|id| m.per_rule.get(id).is_none_or(|s| s.expected == 0))
        .collect();
    m.recall = ratio(m.found, m.expected);
    m.precision = ratio(m.true_findings, m.true_findings + m.false_positives);
    m
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 1.0 } else { a as f64 / b as f64 }
}

/// Engine over the default built-in packs, including their safe lists.
/// Engine with every built-in pack, opt-in packs included, so all rules
/// are measured (and need corpus coverage).
pub fn build_engine() -> Result<Engine, redact_core::ConfigError> {
    let all: Vec<String> = redact_rules::PACKS
        .iter()
        .map(|p| p.name.to_owned())
        .collect();
    let files = redact_rules::load(Some(&all))?;
    let rules = compile_rules(&files)?;
    let opts = redact_core::EngineOptions::from_files(&files)?;
    Ok(Engine::with_options(rules, [0; 32], opts))
}

pub fn markdown(m: &Metrics) -> String {
    let mut s = String::new();
    s.push_str("## Detection quality\n\n");
    s.push_str(&format!(
        "Cases: {} · expected spans: {} · recall **{:.3}** · precision **{:.3}** \
         ({} true findings, {} false positives, {} of them in negatives/)\n\n",
        m.cases,
        m.expected,
        m.recall,
        m.precision,
        m.true_findings,
        m.false_positives,
        m.negative_false_positives
    ));
    s.push_str(
        "| category | expected | found | recall | false positives |\n|---|---:|---:|---:|---:|\n",
    );
    for (c, st) in &m.per_category {
        s.push_str(&format!(
            "| {c} | {} | {} | {:.3} | {} |\n",
            st.expected,
            st.found,
            ratio(st.found, st.expected),
            st.false_positives
        ));
    }
    s.push_str("\n| rule | expected | found | false positives |\n|---|---:|---:|---:|\n");
    for (r, st) in &m.per_rule {
        s.push_str(&format!(
            "| {r} | {} | {} | {} |\n",
            st.expected, st.found, st.false_positives
        ));
    }
    for (title, list) in [
        ("Missed", &m.misses),
        ("False positives", &m.false_positive_list),
        ("Rules without corpus cases", &m.uncovered_rules),
    ] {
        if !list.is_empty() {
            s.push_str(&format!("\n### {title} ({})\n\n", list.len()));
            for item in list.iter().take(40) {
                s.push_str(&format!("- `{item}`\n"));
            }
        }
    }
    s
}

pub fn run(args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().any(|a| a == name);
    let value = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
    };
    let seeds: u64 = value("--seeds").and_then(|s| s.parse().ok()).unwrap_or(5);

    let root = crate::root();
    let started = std::time::Instant::now();
    let engine = match build_engine() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let n_rules = engine.rules().len();
    let build_ms = started.elapsed().as_secs_f64() * 1000.0;
    let cases = match corpus::load(&root.join("testdata"), 0..seeds) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("corpus: {e}");
            return ExitCode::FAILURE;
        }
    };
    let started = std::time::Instant::now();
    let m = evaluate(&engine, &cases);
    let scan_ms = started.elapsed().as_secs_f64() * 1000.0;
    println!("{}", markdown(&m));
    let bytes: usize = cases.iter().map(|c| c.text.len()).sum();
    println!(
        "Engine: {n_rules} rules built in {build_ms:.0} ms; scanned {bytes} bytes in {scan_ms:.0} ms"
    );
    if let Some(path) = value("--json") {
        let json = serde_json::to_string_pretty(&m).expect("metrics serialize");
        std::fs::write(path, json + "\n").expect("write metrics json");
    }
    // GitHub Actions job summary.
    if let Ok(summary) = std::env::var("GITHUB_STEP_SUMMARY") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(summary) {
            let _ = writeln!(f, "{}", markdown(&m));
        }
    }

    let baseline_path = root.join(BASELINE);
    let baseline: Baseline = std::fs::read_to_string(&baseline_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    if flag("--update-baseline") {
        let b = Baseline {
            recall: round3(m.recall),
            precision: round3(m.precision),
            ..baseline
        };
        let json = serde_json::to_string_pretty(&b).expect("baseline serializes");
        std::fs::write(&baseline_path, json + "\n").expect("write baseline");
        println!("updated {BASELINE}");
    }

    if flag("--check") {
        let mut problems = Vec::new();
        if m.recall + TOLERANCE < baseline.recall {
            problems.push(format!(
                "recall {:.3} < baseline {:.3}",
                m.recall, baseline.recall
            ));
        }
        if m.precision + TOLERANCE < baseline.precision {
            problems.push(format!(
                "precision {:.3} < baseline {:.3}",
                m.precision, baseline.precision
            ));
        }
        if m.recall < baseline.min_recall {
            problems.push(format!(
                "recall {:.3} < floor {:.3}",
                m.recall, baseline.min_recall
            ));
        }
        if m.precision < baseline.min_precision {
            problems.push(format!(
                "precision {:.3} < floor {:.3}",
                m.precision, baseline.min_precision
            ));
        }
        if !m.uncovered_rules.is_empty() {
            problems.push(format!(
                "built-in rules without corpus cases: {}",
                m.uncovered_rules.join(", ")
            ));
        }
        if !problems.is_empty() {
            for p in &problems {
                eprintln!("eval check failed: {p}");
            }
            return ExitCode::FAILURE;
        }
        println!("eval check passed");
    }
    ExitCode::SUCCESS
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).floor() / 1000.0
}
