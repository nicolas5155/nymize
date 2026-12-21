//! `nymize explain`: the evidence behind each finding, and why other
//! candidates were dropped.

use std::fmt::Write as _;
use std::process::ExitCode;

use nymize_core::{Explanation, Reason};
use serde::Serialize;

use crate::args::ExplainArgs;
use crate::error::{CliError, Result};
use crate::io::{Input, Output};
use crate::report::{LineIndex, layer_name, level_source};
use crate::session::Session;

fn reason(r: &Reason) -> String {
    match r {
        Reason::SafeListed { which } => match which {
            nymize_core::safe::SafeReason::Global => "on the safe list".into(),
            nymize_core::safe::SafeReason::Rule => "on the rule's safe list".into(),
        },
        Reason::NotAValue => "looks like a placeholder, reference or dummy value".into(),
        Reason::LowEntropy { entropy, min } => {
            format!("entropy {entropy:.2} is below the rule's minimum {min}")
        }
        Reason::ValidatorFailed(v) => format!("failed the {v:?} check").to_lowercase(),
        Reason::PartOfIdentifier => "part of a longer ID (UUID, hex or dotted name)".into(),
        Reason::PathExcluded => "the rule's paths exclude this file".into(),
        Reason::Superseded { by } => format!("superseded by {by}"),
        Reason::MergedInto { rule } => format!("overlaps a stronger finding ({rule})"),
    }
}

pub fn render_text(x: &Explanation, text: &[u8]) -> String {
    let ix = LineIndex::new(text);
    let loc = |at: usize| {
        let (l, c) = ix.locate(at);
        format!("{l}:{c}")
    };
    let mut o = String::new();
    let _ = writeln!(o, "level: {} ({})", x.level, level_source(&x.level_source));
    if x.findings.is_empty() {
        let _ = writeln!(o, "\nno findings");
    }
    for (i, e) in x.findings.iter().enumerate() {
        let f = &e.finding;
        let _ = writeln!(
            o,
            "\n#{} {}  {}  {}",
            i + 1,
            loc(f.span.start),
            f.rule_id,
            f.preview.as_str()
        );
        let rule = match &e.defined_at {
            Some(at) => format!("{} (defined at {at})", f.rule_id),
            None => format!("{} (built-in detector)", f.rule_id),
        };
        let _ = writeln!(o, "   rule:       {rule}");
        let _ = writeln!(o, "   category:   {}", f.category);
        let mut layer = layer_name(f.layer);
        if let Some(k) = &e.keyword {
            let _ = write!(layer, ", keyword {k:?}");
        }
        let _ = writeln!(o, "   layer:      {layer}");
        let mut ent = format!("{:.2} bits/byte", e.entropy);
        if let Some(m) = e.min_entropy {
            let _ = write!(ent, " (rule minimum {m})");
        }
        let _ = writeln!(o, "   entropy:    {ent}");
        if let Some(v) = e.validator {
            let _ = writeln!(
                o,
                "   validator:  {} passed",
                format!("{v:?}").to_lowercase()
            );
        }
        let _ = writeln!(
            o,
            "   decision:   severity {} × confidence {} at level {} → {}",
            f.severity, f.confidence, x.level, f.action
        );
    }
    if !x.suppressed.is_empty() {
        let _ = writeln!(o, "\nnot reported:");
        for sp in &x.suppressed {
            let _ = writeln!(
                o,
                "   {}  {}  {}: {}",
                loc(sp.span.start),
                sp.rule_id,
                sp.preview.as_str(),
                reason(&sp.reason)
            );
        }
    }
    o
}

pub fn run(s: &Session, a: &ExplainArgs) -> Result<ExitCode> {
    let (text, input) = match (&a.text, &a.file) {
        (Some(t), _) => (t.clone().into_bytes(), Input::Stdin),
        (None, f) => {
            let input = Input::from_arg(f.as_deref(), false);
            (input.read_all()?, input)
        }
    };
    let ctx = s.context(input.path());
    let x = s.engine.explain(&text, &ctx);
    let mut out = Output::open(None)?;
    if s.global.json {
        #[derive(Serialize)]
        struct Doc<'a> {
            version: u32,
            #[serde(flatten)]
            explanation: &'a Explanation,
        }
        let mut json = serde_json::to_vec_pretty(&Doc {
            version: 1,
            explanation: &x,
        })
        .map_err(CliError::io)?;
        json.push(b'\n');
        out.write(&json)?;
    } else {
        out.write(render_text(&x, &text).as_bytes())?;
    }
    out.flush()?;
    Ok(ExitCode::SUCCESS)
}
