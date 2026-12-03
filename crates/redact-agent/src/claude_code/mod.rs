//! Claude Code hooks: payload in, hook response out.
//!
//! Verified behavior of each event is in `docs/claude-code.md`. In short:
//!
//! - **SessionStart** tells Claude what placeholders are and warns the user
//!   about setup problems.
//! - **UserPromptSubmit** cannot rewrite a prompt, only block it. A prompt
//!   with values that would be replaced is blocked; the cleaned copy goes to
//!   the clipboard and a file, and the original can be sent anyway by
//!   resubmitting it with `redact:allow ` in front (not for `block` findings).
//!   Files mentioned with `@path` are scanned too, because they reach the
//!   model without any tool hook.
//! - **UserPromptExpansion** blocks slash-command arguments the same way.
//! - **PreToolUse** scans a file before `Read` (deny or ask) and asks before
//!   shell commands that tend to print secrets. It never answers `allow`,
//!   which would skip the user's permission settings.
//! - **PostToolUse** replaces values in every tool output, keeping its shape
//!   (a wrong shape would be ignored silently).
//! - **PostToolBatch** re-checks the outputs as the model will see them and
//!   stops the turn if a value got through.

mod bash;
mod prompt;
mod text;
mod tools;

use std::fmt;
use std::str::FromStr;

use redact_core::{Action, Engine, Finding, Level, Redacted, ScanContext};
use serde_json::{Value, json};

pub use bash::risky_command;

/// Largest file scanned before a `Read` or for an `@file` mention. Larger
/// files are not scanned up front; their output is still redacted.
pub const FILE_SCAN_MAX: u64 = 4 << 20;

/// How long a blocked prompt can be resubmitted with `redact:allow `.
pub const PENDING_TTL_SECS: u64 = 600;

/// Prefix that sends a blocked prompt as it was.
pub const ALLOW: &str = "redact:allow ";
/// Same, and stop asking about these values.
pub const ALLOW_ALWAYS: &str = "redact:allow-always ";

/// Context given to Claude at session start.
pub const PLACEHOLDER_CONTEXT: &str = "This session uses redact: sensitive values in prompts and tool output are \
replaced with placeholders such as <EMAIL_1>, <PASSWORD_2> or <AWS_KEY_1> before you see them. \
Treat each placeholder as an opaque value: copy it exactly as written when you need to refer \
to it, and never guess, invent or reconstruct the original value. The same value always gets \
the same placeholder within this project.";

/// Hook events handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    SessionStart,
    UserPromptSubmit,
    UserPromptExpansion,
    PreToolUse,
    PostToolUse,
    PostToolBatch,
}

impl Event {
    pub const ALL: &'static [Event] = &[
        Event::SessionStart,
        Event::UserPromptSubmit,
        Event::UserPromptExpansion,
        Event::PreToolUse,
        Event::PostToolUse,
        Event::PostToolBatch,
    ];

    /// Name as in `hook_event_name`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Event::SessionStart => "SessionStart",
            Event::UserPromptSubmit => "UserPromptSubmit",
            Event::UserPromptExpansion => "UserPromptExpansion",
            Event::PreToolUse => "PreToolUse",
            Event::PostToolUse => "PostToolUse",
            Event::PostToolBatch => "PostToolBatch",
        }
    }

    /// Whether exit code 2 blocks what the event is about.
    pub const fn exit_2_blocks(self) -> bool {
        !matches!(self, Event::SessionStart | Event::PostToolUse)
    }
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Event {
    type Err = String;
    /// Accepts `PreToolUse`, `pre-tool-use` and `pretooluse`.
    fn from_str(s: &str) -> Result<Self, String> {
        let key: String = s
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .collect::<String>()
            .to_ascii_lowercase();
        Event::ALL
            .iter()
            .copied()
            .find(|e| e.as_str().to_ascii_lowercase() == key)
            .ok_or_else(|| {
                format!(
                    "unknown Claude Code hook event {s:?}; expected one of: {}",
                    Event::ALL
                        .iter()
                        .map(|e| e.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
    }
}

/// A file looked at before it reaches Claude.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileProbe {
    Text(Vec<u8>),
    /// Larger than the limit given; not scanned.
    TooLarge,
    /// Looks binary (NUL bytes); not scanned.
    Binary,
    /// Missing, a directory, or unreadable; the tool reports that itself.
    Unavailable,
}

/// Where the cleaned copy of a blocked prompt went.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Saved {
    /// File holding the cleaned prompt, as shown to the user.
    pub file: Option<String>,
    pub clipboard: bool,
}

/// What the adapter needs from its environment.
pub trait Host {
    fn engine(&self) -> &Engine;
    /// Scan context for text from `path` (as given by Claude Code: absolute,
    /// or relative to the session's directory), or for text with no file.
    fn context(&self, path: Option<&str>) -> ScanContext;
    /// Scans and replaces with placeholders from the vault.
    fn redact(&mut self, text: &[u8], ctx: &ScanContext) -> Redacted;
    /// Reads a file for scanning, up to `max` bytes.
    fn read_file(&self, path: &str, max: u64) -> FileProbe;
    /// Seconds since the Unix epoch.
    fn now(&self) -> u64;
    /// Records a blocked prompt (sha256 hex of its text).
    fn put_blocked(&mut self, sha256: &str, max_action: Action, at: u64);
    /// Removes and returns a blocked prompt record: (time, strongest action).
    fn take_blocked(&mut self, sha256: &str) -> Option<(u64, Action)>;
    /// Stores the cleaned copy of a blocked prompt for the user.
    fn save_cleaned(&mut self, text: &[u8]) -> Saved;
    /// Adds safe-list hashes (`sha256:…`) to the user's config; returns the
    /// file changed, as shown to the user.
    fn remember_safe(&mut self, hashes: &[String]) -> Result<String, String>;
    /// Problems worth telling the user at session start (untrusted project
    /// settings, no keychain, …).
    fn session_notes(&mut self) -> Vec<String>;

    fn scan(&self, text: &[u8], ctx: &ScanContext) -> Vec<Finding> {
        self.engine().scan(text, ctx)
    }
    fn level(&self, ctx: &ScanContext) -> Level {
        self.engine().level(ctx).0
    }
}

/// A payload that does not have the fields the event needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadPayload(pub String);

impl fmt::Display for BadPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unexpected hook payload: {}", self.0)
    }
}

impl std::error::Error for BadPayload {}

/// Handles one hook call. `None` means "no opinion": print nothing, exit 0.
pub fn handle(
    event: Event,
    payload: &Value,
    host: &mut dyn Host,
) -> Result<Option<Value>, BadPayload> {
    if let Some(name) = payload.get("hook_event_name").and_then(Value::as_str)
        && name != event.as_str()
    {
        return Err(BadPayload(format!(
            "hook_event_name is {name:?}, but the hook was installed for {event}"
        )));
    }
    match event {
        Event::SessionStart => Ok(Some(session_start(host))),
        Event::UserPromptSubmit => prompt::submit(payload, host),
        Event::UserPromptExpansion => prompt::expansion(payload, host),
        Event::PreToolUse => tools::pre(payload, host),
        Event::PostToolUse => tools::post(payload, host),
        Event::PostToolBatch => tools::batch(payload, host),
    }
}

fn session_start(host: &mut dyn Host) -> Value {
    let notes = host.session_notes();
    let mut out = json!({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": PLACEHOLDER_CONTEXT,
        }
    });
    if !notes.is_empty() {
        out["systemMessage"] = Value::String(text::notes(&notes));
    }
    out
}

/// Response when redact itself failed (bad config, unreadable payload, …):
/// fail closed where the event allows it. Returns the JSON to print (if any)
/// and the exit code; with exit code 2, `message` goes to stderr.
pub fn failure(event: Event, payload: Option<&Value>, message: &str) -> (Option<Value>, u8) {
    let msg = format!("redact: {message}");
    match event {
        Event::SessionStart => (
            Some(json!({
                "systemMessage": format!(
                    "{msg}\nUntil this is fixed, redact blocks prompts and withholds tool output."
                ),
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": PLACEHOLDER_CONTEXT,
                }
            })),
            0,
        ),
        // Exit 2 would only show the message to Claude next to the raw
        // output, so replace the output instead.
        Event::PostToolUse => {
            let withheld = payload
                .and_then(|p| p.get("tool_response"))
                .map(|r| tools::withhold(r, &format!("[output withheld: {msg}]")));
            match withheld {
                Some(r) => (
                    Some(json!({
                        "systemMessage": format!("{msg}\nTool output was withheld from Claude."),
                        "hookSpecificOutput": {
                            "hookEventName": "PostToolUse",
                            "updatedToolOutput": r,
                        }
                    })),
                    0,
                ),
                None => (None, 2),
            }
        }
        // Exit 2 also blocks, but Claude Code then keeps the raw prompt in
        // the transcript ("Original prompt: …"); a JSON block can suppress it.
        Event::UserPromptSubmit => (
            Some(json!({
                "decision": "block",
                "reason": format!("{msg}\n{FAILURE_HINT}"),
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptSubmit",
                    "suppressOriginalPrompt": true,
                }
            })),
            0,
        ),
        Event::UserPromptExpansion => (
            Some(json!({
                "decision": "block",
                "reason": format!("{msg}\n{FAILURE_HINT}"),
                "hookSpecificOutput": {
                    "hookEventName": "UserPromptExpansion",
                    "suppressOriginalPrompt": true,
                }
            })),
            0,
        ),
        _ => (None, 2),
    }
}

/// What to do about a hook failure (shown with the message).
pub const FAILURE_HINT: &str = "redact could not check this. Fix the problem, or disable the redact plugin to continue without it.";

/// sha256 hex of `text` (blocked-prompt records).
pub(crate) fn sha256_hex(text: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests;
