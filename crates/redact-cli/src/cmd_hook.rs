//! `redact hook claude-code <EVENT>`: the Claude Code plugin's entry point.
//!
//! Reads the hook payload on stdin and prints the hook response. Errors
//! fail closed: exit code 2 (which blocks the prompt or tool call) or, for
//! tool output, a response that withholds it. See `redact_agent::claude_code`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use redact_agent::claude_code::{self as cc, Event, FileProbe, Host, PENDING_TTL_SECS, Saved};
use redact_core::{Action, Client, Engine, Origin, ParsedFile, Redacted, ScanContext};
use redact_platform::KeySource;
use redact_platform::fsutil::{create_private_dir, write_atomic, write_private_atomic};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::args::{Global, HookClaudeArgs, HookCommand};
use crate::cfgfile::NEW_FILE;
use crate::session::{Base, Session};
use crate::store::Store;

/// Largest payload read (tool output can be big).
const PAYLOAD_MAX: u64 = 256 << 20;
/// Blocked prompts remembered for `redact:allow`.
const PENDING_MAX: usize = 20;

pub fn run(global: Global, cmd: &HookCommand) -> ExitCode {
    match cmd {
        HookCommand::ClaudeCode(a) => claude_code(global, a),
    }
}

fn claude_code(global: Global, a: &HookClaudeArgs) -> ExitCode {
    let event = a.event;
    let mut raw = Vec::new();
    if let Err(e) = std::io::stdin().take(PAYLOAD_MAX).read_to_end(&mut raw) {
        return fail(event, None, &format!("cannot read the hook payload: {e}"));
    }
    let payload: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => return fail(event, None, &format!("hook payload is not JSON: {e}")),
    };
    match respond(global, event, &payload) {
        Ok(Some(v)) => emit(&v),
        Ok(None) => ExitCode::SUCCESS,
        Err(msg) => fail(event, Some(&payload), &msg),
    }
}

fn emit(v: &Value) -> ExitCode {
    let mut s = v.to_string();
    s.push('\n');
    let mut out = std::io::stdout().lock();
    match out.write_all(s.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        // Nobody to answer; a non-zero exit at least fails closed.
        Err(_) => ExitCode::from(2),
    }
}

fn fail(event: Event, payload: Option<&Value>, msg: &str) -> ExitCode {
    let (v, code) = cc::failure(event, payload, msg);
    if code == 2 {
        let _ = writeln!(
            std::io::stderr().lock(),
            "redact: {msg}\n(redact {event} hook; fix the problem, or disable the redact plugin \
             to continue without it)"
        );
    }
    match v {
        Some(v) if code == 0 => emit(&v),
        _ => ExitCode::from(code),
    }
}

fn respond(mut global: Global, event: Event, payload: &Value) -> Result<Option<Value>, String> {
    // Notes for the user come back through the hook response, not stderr.
    global.quiet = true;
    global.verbose = false;
    let cwd = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .map_or_else(std::env::current_dir, Ok)
        .map_err(|e| format!("current directory: {e}"))?;
    let mut base = Base::open_in(global, cwd).map_err(|e| e.message)?;

    let mut notes = Vec::new();
    let key = base.vault_key();
    match &key {
        Ok((_, KeySource::File(p))) if event == Event::SessionStart => notes.push(format!(
            "the vault key is kept in {} because no OS keychain is available",
            tilde(p)
        )),
        Err(e) => {
            notes.push(format!(
                "vault key unavailable ({e}); placeholders cannot be unredacted later"
            ));
            base.global.no_vault = true;
        }
        _ => {}
    }
    if let Some(pc) = &base.loaded.project_config
        && !pc.ignored().is_empty()
        && event == Event::SessionStart
    {
        notes.push(format!(
            "{} has {} protection; ignored until you run `redact trust`",
            base.display_path(&pc.path),
            match pc.ignored().len() {
                1 => "1 setting that weakens".to_owned(),
                n => format!("{n} settings that weaken"),
            }
        ));
    }
    let s = Session::with_key(base, key).map_err(|e| e.message)?;
    let mut host = CliHost {
        store: Store::new(&s.dirs, &s.vault),
        s: &s,
        notes,
    };
    let mut out = cc::handle(event, payload, &mut host).map_err(|e| e.to_string())?;
    if let Err(e) = host.store.finish() {
        // Values were still replaced (with UNSAVED_ placeholders).
        let msg = format!("redact: vault error ({e}); new placeholders cannot be unredacted");
        let v = out.get_or_insert_with(|| Value::Object(Default::default()));
        let joined = match v.get("systemMessage").and_then(Value::as_str) {
            Some(m) => format!("{m}\n{msg}"),
            None => msg,
        };
        v["systemMessage"] = Value::String(joined);
    }
    if event != Event::SessionStart && !host.notes.is_empty() {
        // Key problems: say so, once per call that changed something.
        if let Some(v) = &mut out {
            let extra = host
                .notes
                .iter()
                .map(|n| format!("redact: {n}"))
                .collect::<Vec<_>>()
                .join("\n");
            let joined = match v.get("systemMessage").and_then(Value::as_str) {
                Some(m) => format!("{m}\n{extra}"),
                None => extra,
            };
            v["systemMessage"] = Value::String(joined);
        }
    }
    Ok(out)
}

/// `~/…` for paths under the home directory.
fn tilde(p: &Path) -> String {
    match redact_platform::dirs::home().and_then(|h| p.strip_prefix(h).ok().map(Path::to_owned)) {
        Some(rel) => format!("~/{}", rel.display()),
        None => p.display().to_string(),
    }
}

struct CliHost<'a> {
    s: &'a Session,
    store: Store,
    notes: Vec<String>,
}

impl CliHost<'_> {
    /// A path from Claude Code: absolute, `~/…`, or relative to the session.
    fn resolve(&self, path: &str) -> PathBuf {
        let p = if path.starts_with("~/") {
            redact_platform::dirs::expand_tilde(path)
        } else {
            PathBuf::from(path)
        };
        if p.is_absolute() {
            p
        } else {
            self.s.cwd.join(p)
        }
    }

    fn state_dir(&self) -> PathBuf {
        self.s.dirs.data.join("claude-code")
    }

    fn pending_path(&self) -> PathBuf {
        self.state_dir().join("pending.json")
    }

    fn load_pending(&self) -> Pending {
        std::fs::read(self.pending_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save_pending(&self, p: &Pending) {
        let dir = self.state_dir();
        if let Ok(json) = serde_json::to_vec(p) {
            // Best effort: without it, `redact:allow` just does not match.
            let _ = create_private_dir(&dir)
                .and_then(|()| write_private_atomic(&self.pending_path(), &json));
        }
    }
}

/// Blocked prompts (hashes only), for `redact:allow`.
#[derive(Default, Serialize, Deserialize)]
struct Pending {
    blocked: Vec<Blocked>,
}

#[derive(Serialize, Deserialize)]
struct Blocked {
    sha256: String,
    at: u64,
    action: Action,
}

impl Host for CliHost<'_> {
    fn engine(&self) -> &Engine {
        &self.s.engine
    }

    fn context(&self, path: Option<&str>) -> ScanContext {
        let abs = path.map(|p| self.resolve(p));
        ScanContext {
            client: Client::Agent("claude-code"),
            ..self.s.context(abs.as_deref())
        }
    }

    fn redact(&mut self, text: &[u8], ctx: &ScanContext) -> Redacted {
        let mut st = self.store.clone();
        self.s.engine.redact(text, ctx, &mut st)
    }

    fn read_file(&self, path: &str, max: u64) -> FileProbe {
        let p = self.resolve(path);
        let Ok(meta) = std::fs::metadata(&p) else {
            return FileProbe::Unavailable;
        };
        if !meta.is_file() {
            return FileProbe::Unavailable;
        }
        if meta.len() > max {
            return FileProbe::TooLarge;
        }
        match std::fs::read(&p) {
            Ok(b) if b[..b.len().min(8192)].contains(&0) => FileProbe::Binary,
            Ok(b) => FileProbe::Text(b),
            Err(_) => FileProbe::Unavailable,
        }
    }

    fn now(&self) -> u64 {
        redact_platform::vault::now()
    }

    fn put_blocked(&mut self, sha256: &str, max_action: Action, at: u64) {
        let now = self.now();
        let mut p = self.load_pending();
        p.blocked
            .retain(|b| b.sha256 != sha256 && now.saturating_sub(b.at) <= PENDING_TTL_SECS);
        p.blocked.push(Blocked {
            sha256: sha256.to_owned(),
            at,
            action: max_action,
        });
        let excess = p.blocked.len().saturating_sub(PENDING_MAX);
        p.blocked.drain(..excess);
        self.save_pending(&p);
    }

    fn take_blocked(&mut self, sha256: &str) -> Option<(u64, Action)> {
        let mut p = self.load_pending();
        let i = p.blocked.iter().position(|b| b.sha256 == sha256)?;
        let b = p.blocked.remove(i);
        self.save_pending(&p);
        Some((b.at, b.action))
    }

    fn save_cleaned(&mut self, text: &[u8]) -> Saved {
        let dir = std::env::var_os("CLAUDE_PLUGIN_DATA")
            .filter(|d| !d.is_empty())
            .map_or_else(|| self.state_dir(), PathBuf::from);
        let path = dir.join("cleaned-prompt.txt");
        let file = create_private_dir(&dir)
            .and_then(|()| write_private_atomic(&path, text))
            .ok()
            .map(|()| tilde(&path));
        let clipboard = std::env::var_os("REDACT_NO_CLIPBOARD").is_none()
            && redact_platform::clipboard::write(text).is_ok();
        Saved { file, clipboard }
    }

    fn remember_safe(&mut self, hashes: &[String]) -> Result<String, String> {
        let path = self.s.dirs.user_config();
        let shown = tilde(&path);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => NEW_FILE.to_owned(),
            Err(e) => return Err(format!("{shown}: {e}")),
        };
        let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| format!("{shown}: {e}"))?;
        let safe = doc
            .entry("safe")
            .or_insert_with(|| toml_edit::Item::Table(toml_edit::Table::new()))
            .as_table_like_mut()
            .ok_or_else(|| format!("{shown}: `safe` is not a table"))?;
        let list = safe
            .entry("hashes")
            .or_insert(toml_edit::value(toml_edit::Array::new()))
            .as_array_mut()
            .ok_or_else(|| format!("{shown}: `safe.hashes` is not an array"))?;
        for h in hashes {
            if !list.iter().any(|v| v.as_str() == Some(h)) {
                list.push(h.as_str());
            }
        }
        let new = doc.to_string();
        ParsedFile::parse(Origin::User(shown.clone()), &new).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        write_atomic(&path, new.as_bytes()).map_err(|e| format!("{shown}: {e}"))?;
        Ok(shown)
    }

    fn session_notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}
