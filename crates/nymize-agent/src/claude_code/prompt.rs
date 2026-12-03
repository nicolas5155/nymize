//! UserPromptSubmit and UserPromptExpansion.

use std::fmt::Write as _;

use nymize_core::{Action, Finding, safe_hash};
use serde_json::{Value, json};

use super::text::{self, line_of, plural};
use super::{
    ALLOW, ALLOW_ALWAYS, BadPayload, FILE_SCAN_MAX, FileProbe, Host, PENDING_TTL_SECS, Saved,
    sha256_hex,
};

/// Longest cleaned text shown in a block message (the full text is in the
/// saved file and on the clipboard).
const SHOWN_MAX: usize = 2_000;
/// `@file` mentions looked at per prompt.
const MENTIONS_MAX: usize = 20;

fn field<'a>(payload: &'a Value, name: &str) -> Result<&'a str, BadPayload> {
    payload
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| BadPayload(format!("missing string field `{name}`")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Resubmit {
    Once,
    Always,
}

/// A file mentioned with `@` and what was found in it.
struct Mentioned {
    path: String,
    text: Vec<u8>,
    findings: Vec<Finding>,
}

pub(super) fn submit(payload: &Value, host: &mut dyn Host) -> Result<Option<Value>, BadPayload> {
    let prompt = field(payload, "prompt")?;
    let (body, resubmit) = if let Some(rest) = prompt.strip_prefix(ALLOW_ALWAYS) {
        (rest, Some(Resubmit::Always))
    } else if let Some(rest) = prompt.strip_prefix(ALLOW) {
        (rest, Some(Resubmit::Once))
    } else {
        (prompt, None)
    };
    let sha = sha256_hex(body.as_bytes());
    let ctx = host.context(None);
    let found = host.scan(body.as_bytes(), &ctx);
    let files = scan_mentions(body, host);
    let max = found
        .iter()
        .chain(files.iter().flat_map(|m| &m.findings))
        .map(|f| f.action)
        .max()
        .unwrap_or(Action::Allow);

    let mut stale = false;
    if let Some(how) = resubmit {
        let now = host.now();
        match host.take_blocked(&sha) {
            Some((at, action)) if now.saturating_sub(at) <= PENDING_TTL_SECS => {
                if action == Action::Block || max == Action::Block {
                    host.put_blocked(&sha, Action::Block, at);
                    return Ok(Some(block_prompt(
                        "nymize: this prompt cannot be sent as written: it contains values that are \
                         never sent as-is (critical findings). Send the cleaned prompt instead."
                            .to_owned(),
                    )));
                }
                return Ok(Some(send_as_is(body, &found, &files, how, host)));
            }
            Some(_) | None => stale = true,
        }
    }

    if !max.replaces() {
        return Ok(warned(&found, &files, body.as_bytes(), "this prompt"));
    }

    // Blocked: keep a record for `nymize:allow`, and a cleaned copy.
    host.put_blocked(&sha, max, host.now());
    let prompt_hits: Vec<&Finding> = found.iter().filter(|f| f.action.replaces()).collect();
    let mut reason = String::new();
    let total = prompt_hits.len()
        + files
            .iter()
            .flat_map(|m| &m.findings)
            .filter(|f| f.action.replaces())
            .count();
    let _ = writeln!(
        reason,
        "nymize blocked this prompt: it contains {}.",
        plural(total, "sensitive value", "sensitive values")
    );
    if !prompt_hits.is_empty() {
        reason.push_str(&text::findings(prompt_hits.iter().map(|f| {
            (
                format!("line {}: ", line_of(body.as_bytes(), f.span.start)),
                *f,
            )
        })));
    }
    let hit_files: Vec<&Mentioned> = files
        .iter()
        .filter(|m| m.findings.iter().any(|f| f.action.replaces()))
        .collect();
    if !hit_files.is_empty() {
        reason.push_str("Files mentioned with @ are attached without redaction:\n");
        reason.push_str(&text::findings(hit_files.iter().flat_map(|m| {
            m.findings.iter().filter(|f| f.action.replaces()).map(|f| {
                (
                    format!("{}:{}: ", m.path, line_of(&m.text, f.span.start)),
                    f,
                )
            })
        })));
    }
    if !prompt_hits.is_empty() {
        let r = host.redact(body.as_bytes(), &ctx);
        let saved = host.save_cleaned(&r.output);
        let cleaned = String::from_utf8_lossy(&r.output);
        let _ = writeln!(reason, "\nCleaned prompt{}:", saved_where(&saved));
        let _ = writeln!(reason, "{}", text::truncate(cleaned.trim_end(), SHOWN_MAX));
    }
    if !hit_files.is_empty() {
        let _ = writeln!(
            reason,
            "\nTo share {} safely, ask without the @ so Claude opens it with the Read tool, \
             whose output nymize cleans.",
            if hit_files.len() == 1 {
                "that file"
            } else {
                "those files"
            }
        );
    }
    if max == Action::Block {
        reason.push_str(
            "\nThe original cannot be sent as written: it contains values that are never sent \
             as-is (critical findings).",
        );
    } else {
        if !prompt_hits.is_empty() {
            reason.push_str("\nTo send the cleaned prompt, paste it. ");
        } else {
            reason.push('\n');
        }
        reason.push_str(
            "To send the original anyway, press ↑ and put \"nymize:allow \" in front of it \
             (or \"nymize:allow-always \" to also stop flagging these values).",
        );
    }
    if stale {
        reason.push_str(
            "\n(nymize:allow only works for the unchanged prompt within 10 minutes of the block.)",
        );
    }
    Ok(Some(block_prompt(reason)))
}

fn block_prompt(reason: String) -> Value {
    json!({
        "decision": "block",
        "reason": reason.trim_end(),
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": true,
        }
    })
}

fn saved_where(s: &Saved) -> String {
    match (s.clipboard, &s.file) {
        (true, Some(f)) => format!(" (copied to the clipboard; also in {f})"),
        (true, None) => " (copied to the clipboard)".to_owned(),
        (false, Some(f)) => format!(" (saved in {f})"),
        (false, None) => String::new(),
    }
}

/// The user resubmitted a blocked prompt with `nymize:allow `.
fn send_as_is(
    body: &str,
    found: &[Finding],
    files: &[Mentioned],
    how: Resubmit,
    host: &mut dyn Host,
) -> Value {
    let mut msg = String::from("nymize: prompt sent as written, at your request.");
    if how == Resubmit::Always {
        let mut hashes: Vec<String> = found
            .iter()
            .filter(|f| f.action.replaces())
            .map(|f| safe_hash(&body.as_bytes()[f.span.clone()]))
            .chain(files.iter().flat_map(|m| {
                m.findings
                    .iter()
                    .filter(|f| f.action.replaces())
                    .map(|f| safe_hash(&m.text[f.span.clone()]))
            }))
            .collect();
        hashes.sort();
        hashes.dedup();
        match host.remember_safe(&hashes) {
            Ok(file) => {
                let (n, it) = match hashes.len() {
                    1 => ("1 value was".to_owned(), "it"),
                    n => (format!("{n} values were"), "they"),
                };
                let _ = write!(
                    msg,
                    " {n} added to the safe list in {file}; {it} will not be flagged again."
                );
            }
            Err(e) => {
                let _ = write!(msg, " Could not update the safe list: {e}");
            }
        }
    }
    json!({
        "systemMessage": msg,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "additionalContext": "The user confirmed sending this prompt as written. The leading \
                `nymize:allow` marker is a confirmation for nymize, not part of the request.",
        }
    })
}

/// Allowed, with a note if some values are only flagged (warn).
fn warned(found: &[Finding], files: &[Mentioned], body: &[u8], what: &str) -> Option<Value> {
    let warn: Vec<(String, &Finding)> = found
        .iter()
        .filter(|f| f.action == Action::Warn)
        .map(|f| (format!("line {}: ", line_of(body, f.span.start)), f))
        .chain(files.iter().flat_map(|m| {
            m.findings
                .iter()
                .filter(|f| f.action == Action::Warn)
                .map(|f| {
                    (
                        format!("{}:{}: ", m.path, line_of(&m.text, f.span.start)),
                        f,
                    )
                })
        }))
        .collect();
    if warn.is_empty() {
        return None;
    }
    Some(json!({
        "systemMessage": format!(
            "nymize: {what} was sent with {} that may be sensitive (flagged only at this level):\n{}",
            plural(warn.len(), "value", "values"),
            text::findings(warn).trim_end()
        )
    }))
}

/// `@path` tokens in a prompt: after start or whitespace, `@"with spaces"`
/// or up to the next whitespace; a `#L10-20` suffix and trailing
/// punctuation are dropped.
pub(crate) fn mentions(prompt: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = prompt.as_bytes();
    let mut i = 0;
    while i < b.len() && out.len() < MENTIONS_MAX {
        let at_start = i == 0 || b[i - 1].is_ascii_whitespace() || b[i - 1] == b'(';
        if b[i] != b'@' || !at_start {
            i += 1;
            continue;
        }
        let rest = &prompt[i + 1..];
        let (raw, used) = if let Some(q) = rest.strip_prefix('"') {
            match q.find('"') {
                Some(end) => (&q[..end], end + 2),
                None => (q, q.len() + 1),
            }
        } else {
            let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
            (&rest[..end], end)
        };
        i += 1 + used;
        let path = raw.split('#').next().unwrap_or("");
        let path = path.trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}', '\'', '"']);
        if !path.is_empty() && !out.iter().any(|p| p == path) {
            out.push(path.to_owned());
        }
    }
    out
}

fn scan_mentions(prompt: &str, host: &mut dyn Host) -> Vec<Mentioned> {
    mentions(prompt)
        .into_iter()
        .filter_map(|path| match host.read_file(&path, FILE_SCAN_MAX) {
            FileProbe::Text(text) => {
                let ctx = host.context(Some(&path));
                let findings = host.scan(&text, &ctx);
                (!findings.is_empty()).then_some(Mentioned {
                    path,
                    text,
                    findings,
                })
            }
            _ => None,
        })
        .collect()
}

/// UserPromptExpansion: slash-command arguments. Can only block.
pub(super) fn expansion(payload: &Value, host: &mut dyn Host) -> Result<Option<Value>, BadPayload> {
    let args = match payload.get("command_args").and_then(Value::as_str) {
        Some(a) => a,
        None => field(payload, "prompt")?,
    };
    let name = payload
        .get("command_name")
        .and_then(Value::as_str)
        .unwrap_or("command");
    let ctx = host.context(None);
    let found = host.scan(args.as_bytes(), &ctx);
    let max = found
        .iter()
        .map(|f| f.action)
        .max()
        .unwrap_or(Action::Allow);
    if !max.replaces() {
        return Ok(warned(&found, &[], args.as_bytes(), &format!("/{name}")));
    }
    let hits: Vec<&Finding> = found.iter().filter(|f| f.action.replaces()).collect();
    let r = host.redact(args.as_bytes(), &ctx);
    let saved = host.save_cleaned(&r.output);
    let mut reason = format!(
        "nymize blocked /{name}: its arguments contain {}.\n",
        plural(hits.len(), "sensitive value", "sensitive values")
    );
    reason.push_str(&text::findings(hits.iter().map(|f| (String::new(), *f))));
    let _ = writeln!(reason, "\nCleaned arguments{}:", saved_where(&saved));
    let _ = writeln!(
        reason,
        "{}",
        text::truncate(String::from_utf8_lossy(&r.output).trim_end(), SHOWN_MAX)
    );
    let _ = write!(reason, "\nRun /{name} again with the cleaned arguments.");
    Ok(Some(json!({
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptExpansion",
            "suppressOriginalPrompt": true,
        }
    })))
}
