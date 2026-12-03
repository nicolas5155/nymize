//! PreToolUse, PostToolUse and PostToolBatch.

use redact_core::{Action, Finding, Level, ScanContext};
use serde_json::{Map, Value, json};

use super::bash::risky_command;
use super::text::{self, line_of, plural};
use super::{BadPayload, FILE_SCAN_MAX, FileProbe, Host};

fn tool_name(payload: &Value) -> Result<&str, BadPayload> {
    payload
        .get("tool_name")
        .and_then(Value::as_str)
        .ok_or_else(|| BadPayload("missing string field `tool_name`".into()))
}

fn input_str<'a>(payload: &'a Value, name: &str) -> Option<&'a str> {
    payload.get("tool_input")?.get(name)?.as_str()
}

fn decision(kind: &str, reason: &str, user_message: Option<String>) -> Value {
    let mut v = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": kind,
            "permissionDecisionReason": reason,
        }
    });
    if let Some(m) = user_message {
        v["systemMessage"] = Value::String(m);
    }
    v
}

/// PreToolUse. Never answers `allow`: that would skip the user's own
/// permission rules.
pub(super) fn pre(payload: &Value, host: &mut dyn Host) -> Result<Option<Value>, BadPayload> {
    match tool_name(payload)? {
        "Read" => {
            let Some(path) = input_str(payload, "file_path") else {
                return Ok(None);
            };
            let FileProbe::Text(text) = host.read_file(path, FILE_SCAN_MAX) else {
                return Ok(None);
            };
            let ctx = host.context(Some(path));
            let found = host.scan(&text, &ctx);
            Ok(pre_read(path, &text, &found))
        }
        "Bash" => {
            let Some(cmd) = input_str(payload, "command") else {
                return Ok(None);
            };
            let Some(why) = risky_command(cmd) else {
                return Ok(None);
            };
            let level = host.level(&host.context(None));
            Ok(match level {
                Level::Strict => Some(decision(
                    "deny",
                    &format!(
                        "redact: this command {why}, which is blocked at the strict level. \
                         Ask the user for the specific information you need instead."
                    ),
                    None,
                )),
                Level::Balanced => Some(decision(
                    "ask",
                    &format!(
                        "redact: this command {why}. If you allow it, sensitive values in its \
                         output are replaced before Claude sees them."
                    ),
                    None,
                )),
                Level::Relaxed => None,
            })
        }
        _ => Ok(None),
    }
}

fn pre_read(path: &str, text: &[u8], found: &[Finding]) -> Option<Value> {
    let max = found
        .iter()
        .map(|f| f.action)
        .max()
        .unwrap_or(Action::Allow);
    let at = |f: &Finding| format!("line {}: ", line_of(text, f.span.start));
    match max {
        Action::Block => {
            let hits: Vec<&Finding> = found.iter().filter(|f| f.action == Action::Block).collect();
            // Claude sees this reason: rule ids and lines, no previews.
            let mut for_claude = format!(
                "redact: {path} contains {} that must not be sent to the model:\n",
                plural(hits.len(), "value", "values")
            );
            for f in hits.iter().take(10) {
                for_claude.push_str(&format!("  - {}{} ({})\n", at(f), f.rule_id, f.severity));
            }
            for_claude.push_str(
                "Reading this file is blocked. Do not try to read it another way (shell \
                 commands, other tools); ask the user for the specific non-secret information \
                 you need.",
            );
            let for_user = format!(
                "redact: blocked Claude from reading {path}:\n{}",
                text::findings(hits.iter().map(|f| (at(f), *f))).trim_end()
            );
            Some(decision("deny", &for_claude, Some(for_user)))
        }
        Action::Ask => {
            let hits: Vec<&Finding> = found.iter().filter(|f| f.action.replaces()).collect();
            let reason = format!(
                "redact: {path} contains {}:\n{}If you allow it, Claude sees placeholders \
                 instead of these values.",
                plural(hits.len(), "sensitive value", "sensitive values"),
                text::findings(hits.iter().map(|f| (at(f), *f)))
            );
            Some(decision("ask", &reason, None))
        }
        // Redact: the output is cleaned after the read; warn: reported then.
        _ => None,
    }
}

/// Collected while rewriting a tool response.
#[derive(Default)]
struct Acc {
    replaced: Vec<Finding>,
    warned: Vec<Finding>,
}

/// Replaces values in every string of a tool response, keeping its shape.
fn walk(v: &mut Value, key: Option<&str>, host: &mut dyn Host, ctx: &ScanContext, acc: &mut Acc) {
    match v {
        Value::String(s) => {
            // Structural values ("type": "text") are never sensitive.
            if key == Some("type") || s.is_empty() {
                return;
            }
            let r = host.redact(s.as_bytes(), ctx);
            if r.replaced() > 0 {
                *s = String::from_utf8_lossy(&r.output).into_owned();
            }
            for f in r.findings {
                if f.action.replaces() {
                    acc.replaced.push(f);
                } else if f.action == Action::Warn {
                    acc.warned.push(f);
                }
            }
        }
        Value::Array(a) => {
            for x in a {
                walk(x, None, host, ctx, acc);
            }
        }
        Value::Object(m) => {
            if is_image(m) {
                return;
            }
            let image_stdout = m.get("isImage") == Some(&Value::Bool(true));
            for (k, x) in m.iter_mut() {
                if k == "base64" || (image_stdout && k == "stdout") {
                    continue;
                }
                walk(x, Some(k), host, ctx, acc);
            }
        }
        _ => {}
    }
}

fn is_image(m: &Map<String, Value>) -> bool {
    matches!(m.get("type").and_then(Value::as_str), Some("image"))
}

/// Path that drives path rules for a tool's output.
fn output_path(payload: &Value, tool: &str) -> Option<String> {
    (tool == "Read")
        .then(|| input_str(payload, "file_path").map(str::to_owned))
        .flatten()
}

/// PostToolUse: redact the output.
pub(super) fn post(payload: &Value, host: &mut dyn Host) -> Result<Option<Value>, BadPayload> {
    let tool = tool_name(payload)?;
    let Some(resp) = payload.get("tool_response") else {
        return Ok(None);
    };
    let path = output_path(payload, tool);
    let ctx = host.context(path.as_deref());
    let mut out = resp.clone();
    let mut acc = Acc::default();
    walk(&mut out, None, host, &ctx, &mut acc);
    if acc.replaced.is_empty() && acc.warned.is_empty() {
        return Ok(None);
    }
    let mut msg = Vec::new();
    if !acc.replaced.is_empty() {
        msg.push(format!(
            "redact: replaced {} in {tool} output ({}).",
            plural(acc.replaced.len(), "value", "values"),
            text::labels(&acc.replaced)
        ));
    }
    if !acc.warned.is_empty() {
        msg.push(format!(
            "redact: kept {} in {tool} output that may be sensitive ({}; flagged only at this level).",
            plural(acc.warned.len(), "value", "values"),
            text::labels(&acc.warned)
        ));
    }
    let mut v = json!({ "systemMessage": msg.join("\n") });
    if !acc.replaced.is_empty() {
        v["hookSpecificOutput"] = json!({
            "hookEventName": "PostToolUse",
            "updatedToolOutput": out,
        });
    }
    Ok(Some(v))
}

/// A tool response with every string replaced by `notice` (for failures).
pub(super) fn withhold(resp: &Value, notice: &str) -> Value {
    fn go(v: &mut Value, key: Option<&str>, notice: &str) {
        match v {
            Value::String(s) if key != Some("type") && !s.is_empty() => *s = notice.to_owned(),
            Value::Array(a) => a.iter_mut().for_each(|x| go(x, None, notice)),
            Value::Object(m) => m.iter_mut().for_each(|(k, x)| go(x, Some(k), notice)),
            _ => {}
        }
    }
    let mut v = resp.clone();
    go(&mut v, None, notice);
    v
}

/// The text of a tool response as the model gets it: strings as they are,
/// content blocks joined, other shapes as their strings.
fn flatten(v: &Value, key: Option<&str>, out: &mut String) {
    match v {
        Value::String(s) if key != Some("type") => {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(s);
        }
        Value::Array(a) => a.iter().for_each(|x| flatten(x, None, out)),
        Value::Object(m) if !is_image(m) => {
            m.iter()
                .filter(|(k, _)| *k != "base64")
                .for_each(|(k, x)| flatten(x, Some(k), out));
        }
        _ => {}
    }
}

/// Drops the `12\t` (or `12→`) line-number prefixes Claude Code adds to
/// Read output, so the text scans like the file.
fn strip_line_numbers(s: &str) -> String {
    s.split_inclusive('\n')
        .map(|line| {
            let t = line.trim_start_matches(' ');
            let digits = t.len() - t.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            if digits == 0 {
                return line;
            }
            let rest = &t[digits..];
            rest.strip_prefix('\t')
                .or_else(|| rest.strip_prefix('→'))
                .unwrap_or(line)
        })
        .collect()
}

/// PostToolBatch: last check before the model call.
pub(super) fn batch(payload: &Value, host: &mut dyn Host) -> Result<Option<Value>, BadPayload> {
    let calls = payload
        .get("tool_calls")
        .and_then(Value::as_array)
        .ok_or_else(|| BadPayload("missing array field `tool_calls`".into()))?;
    let mut leaks: Vec<(String, Finding)> = Vec::new();
    for call in calls {
        let tool = call
            .get("tool_name")
            .and_then(Value::as_str)
            .unwrap_or("tool");
        let Some(resp) = call.get("tool_response") else {
            continue;
        };
        let mut text = String::new();
        flatten(resp, None, &mut text);
        if tool == "Read" {
            text = strip_line_numbers(&text);
        }
        let path = output_path(call, tool);
        let ctx = host.context(path.as_deref());
        for f in host.scan(text.as_bytes(), &ctx) {
            if f.action.replaces() {
                leaks.push((format!("{tool}: "), f));
            }
        }
    }
    if leaks.is_empty() {
        return Ok(None);
    }
    let reason = format!(
        "redact stopped this turn: tool output still contains {} that should have been \
         replaced:\n{}\
         Claude has not seen it yet, but it is in this session's transcript and would be sent \
         with your next message. Use /rewind to go back to before these tool calls (or /clear), \
         then continue. If this happens again, update redact and Claude Code and report it.",
        plural(leaks.len(), "sensitive value", "sensitive values"),
        text::findings(leaks.iter().map(|(p, f)| (p.clone(), f)))
    );
    Ok(Some(json!({
        "decision": "block",
        "reason": reason,
    })))
}

#[cfg(test)]
pub(super) mod testing {
    pub(crate) fn strip(s: &str) -> String {
        super::strip_line_numbers(s)
    }
    pub(crate) fn flat(v: &serde_json::Value) -> String {
        let mut s = String::new();
        super::flatten(v, None, &mut s);
        s
    }
}
