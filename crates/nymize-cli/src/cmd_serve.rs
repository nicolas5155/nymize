//! `nymize serve --stdio`: a detector for other programs. One JSON request
//! per line on stdin, one JSON reply per line on stdout, until stdin closes.
//!
//! Replies hold positions and kinds only. Error messages are fixed text:
//! what the JSON parser says can quote the input.

use std::io::BufRead;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;
use std::sync::LazyLock;

use nymize_core::{Engine, Finding, ScanContext};
use regex::Regex;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::error::{CliError, Result};
use crate::io::Output;
use crate::session::{Session, note};

/// Placeholders already in the text: nymize's own `<EMAIL_1>` and the
/// `<EMAIL_7f3a1c>` form other tools use. The suffix is kept short so that a
/// card number or a long hex key in angle brackets is still reported.
static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[A-Z][A-Z0-9_]*_[0-9a-f]{1,12}>").expect("placeholder regex"));

#[derive(Deserialize)]
struct Request {
    id: Id,
    texts: Vec<String>,
}

/// Reads the id of a request whose other fields are wrong.
#[derive(Deserialize)]
struct IdOnly {
    id: Id,
}

/// Integers only: the id is echoed, so it must not be able to carry text.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
enum Id {
    Unsigned(u64),
    Signed(i64),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Reply<'a> {
    Found {
        id: Id,
        findings: Vec<Vec<Hit>>,
    },
    Error {
        /// `null` when the request has no usable id.
        id: Option<Id>,
        error: &'a str,
    },
}

#[derive(Debug, PartialEq, Serialize)]
struct Hit {
    start: usize,
    end: usize,
    kind: String,
}

pub fn run(s: &Session) -> Result<ExitCode> {
    // A panic message can quote the text being scanned.
    std::panic::set_hook(Box::new(|_| {
        note("internal error while scanning a request")
    }));
    let ctx = s.context(None);
    let mut input = std::io::stdin().lock();
    let mut out = Output::open(None)?;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = input
            .read_until(b'\n', &mut line)
            .map_err(|e| CliError::io_on("stdin", e))?;
        if n == 0 {
            return Ok(ExitCode::SUCCESS);
        }
        let mut reply = serde_json::to_vec(&answer(&s.engine, &ctx, &line))
            .map_err(|_| CliError::io("cannot encode a reply"))?;
        reply.push(b'\n');
        out.write(&reply)?;
        out.flush()?;
    }
}

fn answer(engine: &Engine, ctx: &ScanContext, line: &[u8]) -> Reply<'static> {
    let req = match parse(line) {
        Ok(r) => r,
        Err((id, error)) => return Reply::Error { id, error },
    };
    let scan = || req.texts.iter().map(|t| hits(engine, ctx, t)).collect();
    match catch_unwind(AssertUnwindSafe(scan)) {
        Ok(findings) => Reply::Found {
            id: req.id,
            findings,
        },
        Err(_) => Reply::Error {
            id: Some(req.id),
            error: "internal error",
        },
    }
}

fn parse(line: &[u8]) -> Result<Request, (Option<Id>, &'static str)> {
    // serde would also accept an array of the fields in order.
    let object = line.trim_ascii_start().starts_with(b"{");
    if object && let Ok(r) = serde_json::from_slice(line) {
        return Ok(r);
    }
    if !object || serde_json::from_slice::<IgnoredAny>(line).is_err() {
        return Err((None, "not a JSON object"));
    }
    match serde_json::from_slice::<IdOnly>(line) {
        Ok(r) => Err((Some(r.id), "\"texts\" must be an array of valid strings")),
        Err(_) => Err((None, "\"id\" must be an integer")),
    }
}

/// What the current config would replace in `text`, in order.
fn hits(engine: &Engine, ctx: &ScanContext, text: &str) -> Vec<Hit> {
    let findings = engine.scan(text.as_bytes(), ctx);
    let mut placeholders = PLACEHOLDER.find_iter(text).map(|m| m.range()).peekable();
    let mut out = Vec::new();
    let mut last = 0;
    for f in findings.iter().filter(|f| f.action.replaces()) {
        let span = char_span(text, f, last);
        last = span.end;
        while placeholders.next_if(|p| p.end <= span.start).is_some() {}
        // The parts of the finding outside placeholders.
        let mut pos = span.start;
        let mut cut = false;
        while let Some(p) = placeholders.peek().filter(|p| p.start < span.end).cloned() {
            cut = true;
            push(&mut out, text, pos..p.start, f, cut);
            pos = p.end;
            if p.end > span.end {
                break; // the next finding may start inside it too
            }
            placeholders.next();
        }
        push(&mut out, text, pos..span.end, f, cut);
    }
    out
}

/// Adds a hit. What is left around a placeholder counts only if it has a
/// letter or digit.
fn push(out: &mut Vec<Hit>, text: &str, r: Range<usize>, f: &Finding, cut: bool) {
    if r.start < r.end && (!cut || text[r.clone()].contains(char::is_alphanumeric)) {
        out.push(Hit {
            start: r.start,
            end: r.end,
            kind: f.label.clone(),
        });
    }
}

/// The span of `f`, widened to whole characters (rules match bytes) and
/// starting no earlier than `min`.
fn char_span(text: &str, f: &Finding, min: usize) -> Range<usize> {
    let (mut start, mut end) = (f.span.start, f.span.end);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    while !text.is_char_boundary(end) {
        end += 1;
    }
    start.max(min)..end.max(min)
}
