//! `nymize [FILE]`: cleaned text to stdout, masked summary to stderr.

use std::io::{BufRead as _, Read as _};
use std::process::ExitCode;

use nymize_core::{Action, Finding, StreamRedactor, TermDef};
use serde::Serialize;

use crate::args::{RedactArgs, StreamMode};
use crate::error::{CliError, Result, code};
use crate::io::{Input, Output, WHOLE_DOC_MAX, pump};
use crate::report::{JsonFinding, LineIndex, Tally, finding_line, location};
use crate::session::{Session, VaultChoice, note};
use crate::store::Store;

/// Findings listed in the stderr summary of a stream (the rest are counted).
const STREAM_NOTES: usize = 50;

/// Longest `--extra-terms` line.
const EXTRA_TERMS_MAX: u64 = 1 << 20;

/// The first line of stdin (`--extra-terms`). Errors never quote it.
pub fn read_extra_terms() -> Result<Vec<TermDef>> {
    let mut line = Vec::new();
    std::io::stdin()
        .lock()
        .take(EXTRA_TERMS_MAX)
        .read_until(b'\n', &mut line)
        .map_err(|e| CliError::io_on("stdin", e))?;
    let bad = |m: &str| CliError::usage(format!("--extra-terms: {m}"));
    // Without its end, the rest of the list would be taken for the text.
    if line.last() != Some(&b'\n') {
        return Err(bad(
            "the first line of stdin must be a JSON list (at most 1 MiB)",
        ));
    }
    let terms: Vec<TermDef> = serde_json::from_slice(&line)
        .map_err(|_| bad("the first line of stdin is not a JSON list of terms"))?;
    if terms.iter().any(|t| t.value().trim().is_empty()) {
        return Err(bad("a term is empty"));
    }
    // Labels may hold anything, so its message is not passed on.
    if terms.iter().any(|t| t.check().is_err()) {
        return Err(bad(
            "a term has a bad label (A-Z, 0-9 and _, max 32) or replace text \
             (one line, without the value or a placeholder)",
        ));
    }
    Ok(terms)
}

pub fn run(s: &Session, a: &RedactArgs) -> Result<ExitCode> {
    let input = Input::from_arg(a.file.as_deref(), a.clipboard);
    let needs_whole = a.diff || s.global.json || a.clipboard || a.extra_terms;
    let stream = match a.stream {
        StreamMode::Never => false,
        StreamMode::Always if needs_whole => {
            return Err(CliError::usage(
                "--stream always cannot be combined with --diff, --json, --clipboard or --extra-terms",
            ));
        }
        StreamMode::Always => true,
        StreamMode::Auto if needs_whole => false,
        StreamMode::Auto => match input.size()? {
            Some(n) => n > WHOLE_DOC_MAX,
            None => true,
        },
    };
    let store = Store::new(&s.dirs, &s.vault);
    // Fail on a broken vault before writing anything.
    store.open_now()?;
    let tally = if stream {
        // Unlock between pieces so other nymize processes are not blocked.
        store.flush()?;
        run_stream(s, a, &input, &store)?
    } else {
        run_whole(s, a, &input, &store)?
    };
    store.finish()?;
    Ok(match a.fail_on {
        Some(level) if tally.findings > 0 && tally.max_action() >= level => {
            ExitCode::from(code::FINDINGS)
        }
        _ => ExitCode::SUCCESS,
    })
}

fn run_whole(s: &Session, a: &RedactArgs, input: &Input, store: &Store) -> Result<Tally> {
    let text = input.read_all()?;
    let ctx = s.context(input.path());
    let mut st = store.clone();
    let r = s.engine.redact(&text, &ctx, &mut st);
    // Persist placeholders before anyone can see output that uses them.
    store.flush()?;
    let index = LineIndex::new(&text);
    let mut tally = Tally::default();
    r.findings.iter().for_each(|f| tally.add(f));

    if s.global.json {
        #[derive(Serialize)]
        struct Doc<'a> {
            version: u32,
            output: String,
            findings: Vec<JsonFinding<'a>>,
            summary: &'a Tally,
            vault: Option<&'a str>,
        }
        let findings = r
            .findings
            .iter()
            .zip(&r.replacements)
            .map(|(f, rep)| JsonFinding {
                replacement: rep.as_deref(),
                fixed_text: rep.is_some() && s.engine.fixed_text(f, &text).is_some(),
                ..JsonFinding::new(f, Some(&index), None)
            })
            .collect();
        let doc = Doc {
            version: 1,
            output: String::from_utf8_lossy(&r.output).into_owned(),
            findings,
            summary: &tally,
            vault: match &s.vault {
                VaultChoice::On { name, .. } => Some(name),
                VaultChoice::Off => None,
            },
        };
        let mut out = Output::open(a.output.as_deref())?;
        let mut json = serde_json::to_vec_pretty(&doc).map_err(CliError::io)?;
        json.push(b'\n');
        out.write(&json)?;
        out.flush()?;
        return Ok(tally);
    }

    if a.diff {
        let mut out = Output::open(a.output.as_deref())?;
        for (f, rep) in r.findings.iter().zip(&r.replacements) {
            let loc = location(Some(&index), f);
            let line = match rep {
                Some(p) => format!("{loc}: {} {} → {p}\n", f.rule_id, f.preview.as_str()),
                None => format!(
                    "{loc}: {} {} (kept: {})\n",
                    f.rule_id,
                    f.preview.as_str(),
                    f.action
                ),
            };
            out.write(line.as_bytes())?;
        }
        out.flush()?;
        return Ok(tally);
    }

    if a.clipboard {
        nymize_platform::clipboard::write(&r.output)?;
    } else {
        let mut out = Output::open(a.output.as_deref())?;
        out.write(&r.output)?;
        out.flush()?;
    }
    summary(
        s,
        &tally,
        r.findings.iter().map(|f| (location(Some(&index), f), f)),
    );
    Ok(tally)
}

fn run_stream(s: &Session, a: &RedactArgs, input: &Input, store: &Store) -> Result<Tally> {
    let mut out = Output::open(a.output.as_deref())?;
    let ctx = s.context(input.path());
    let mut st = store.clone();
    let mut tally = Tally::default();
    let mut listed: Vec<(String, Finding)> = Vec::new();
    StreamRedactor::new(&s.engine, ctx, &mut st).parallel(s.global.threads(), |r| {
        pump(input, r, |found, cleaned| {
            // Placeholders are saved before the text that uses them is written.
            store.flush()?;
            for f in found {
                tally.add(&f);
                if listed.len() < STREAM_NOTES && (s.global.verbose || f.action == Action::Warn) {
                    listed.push((location(None, &f), f));
                }
            }
            if !cleaned.is_empty() {
                out.write(cleaned)?;
                out.flush()?;
                cleaned.clear();
            }
            Ok(())
        })
    })?;
    summary(s, &tally, listed.iter().map(|(l, f)| (l.clone(), f)));
    if listed.len() == STREAM_NOTES && !s.global.quiet {
        note(&format!("  (only the first {STREAM_NOTES} are listed)"));
    }
    Ok(tally)
}

/// stderr summary: counts, then the findings left in the output (warn), or
/// all of them with `-v`.
fn summary<'a>(s: &Session, tally: &Tally, findings: impl Iterator<Item = (String, &'a Finding)>) {
    if s.global.quiet {
        return;
    }
    if tally.findings == 0 {
        if s.global.verbose {
            note("no findings");
        }
        return;
    }
    note(&format!(
        "{} finding(s): {}; {} replaced",
        tally.findings,
        tally.breakdown(),
        tally.replaced
    ));
    for (loc, f) in findings {
        if s.global.verbose || f.action == Action::Warn {
            let kept = if f.action.replaces() { "" } else { " (kept)" };
            note(&format!("{}{kept}", finding_line("  ", &loc, f)));
        }
    }
}
