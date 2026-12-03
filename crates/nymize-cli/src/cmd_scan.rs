//! `nymize scan [FILE…]`: findings only.

use std::io::Read;
use std::process::ExitCode;

use nymize_core::{Finding, MemoryStore, StreamRedactor};
use serde::Serialize;

use crate::args::ScanArgs;
use crate::error::{CliError, Result, code};
use crate::io::{Input, Output, WHOLE_DOC_MAX};
use crate::report::{JsonFinding, LineIndex, Tally, finding_line, location};
use crate::session::{Session, note};

struct Scanned {
    name: String,
    /// Present for whole documents (gives line:col).
    text: Option<Vec<u8>>,
    findings: Vec<Finding>,
}

fn scan_one(s: &Session, input: &Input) -> Result<Scanned> {
    let ctx = s.context(input.path());
    let name = match input.path() {
        Some(p) => s.display_path(p),
        None => s.global.path_hint.clone().unwrap_or_else(|| input.name()),
    };
    let whole = matches!(input.size()?, Some(n) if n <= WHOLE_DOC_MAX);
    if whole {
        let text = input.read_all()?;
        let findings = s.engine.scan(&text, &ctx);
        return Ok(Scanned {
            name,
            text: Some(text),
            findings,
        });
    }
    // Large file or stdin: stream with a throwaway store (scan never writes
    // to the vault).
    let mut store = MemoryStore::new();
    let mut r = StreamRedactor::new(&s.engine, ctx, &mut store);
    let mut reader = input.reader()?;
    let mut buf = vec![0u8; 64 << 10];
    let mut sink = Vec::new();
    let mut findings = Vec::new();
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CliError::io_on(input.name(), e)),
        };
        findings.extend(r.push(&buf[..n], &mut sink));
        sink.clear();
    }
    findings.extend(r.finish(&mut sink).0);
    Ok(Scanned {
        name,
        text: None,
        findings,
    })
}

pub fn run(s: &Session, a: &ScanArgs) -> Result<ExitCode> {
    let inputs: Vec<Input> = if a.files.is_empty() {
        vec![Input::Stdin]
    } else {
        a.files
            .iter()
            .map(|p| Input::from_arg(Some(p.as_path()), false))
            .collect()
    };
    if inputs.iter().filter(|i| matches!(i, Input::Stdin)).count() > 1 {
        return Err(CliError::usage("stdin (\"-\") can be scanned only once"));
    }
    let scanned: Vec<Scanned> = inputs
        .iter()
        .map(|i| scan_one(s, i))
        .collect::<Result<_>>()?;

    let mut tally = Tally::default();
    for sc in &scanned {
        sc.findings.iter().for_each(|f| tally.add(f));
    }
    let mut out = Output::open(None)?;
    if s.global.json {
        #[derive(Serialize)]
        struct Doc<'a> {
            version: u32,
            findings: Vec<JsonFinding<'a>>,
            summary: &'a Tally,
        }
        let mut findings = Vec::new();
        for sc in &scanned {
            let index = sc.text.as_deref().map(LineIndex::new);
            for f in &sc.findings {
                findings.push(JsonFinding::new(f, index.as_ref(), Some(&sc.name)));
            }
        }
        let mut json = serde_json::to_vec_pretty(&Doc {
            version: 1,
            findings,
            summary: &tally,
        })
        .map_err(CliError::io)?;
        json.push(b'\n');
        out.write(&json)?;
    } else {
        for sc in &scanned {
            let index = sc.text.as_deref().map(LineIndex::new);
            for f in &sc.findings {
                let line = finding_line(&format!("{}:", sc.name), &location(index.as_ref(), f), f);
                out.write(format!("{line}\n").as_bytes())?;
            }
        }
        if !s.global.quiet {
            if tally.findings == 0 {
                note(&format!("no findings in {} input(s)", scanned.len()));
            } else {
                note(&format!(
                    "{} finding(s) in {} input(s): {}",
                    tally.findings,
                    scanned.len(),
                    tally.breakdown()
                ));
            }
        }
    }
    out.flush()?;
    Ok(if tally.findings > 0 && tally.max_action() >= a.fail_on {
        ExitCode::from(code::FINDINGS)
    } else {
        ExitCode::SUCCESS
    })
}
