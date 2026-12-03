//! System clipboard through the usual command-line tools (`wl-copy` /
//! `wl-paste`, `xclip`, `xsel`, `pbcopy` / `pbpaste`). No clipboard
//! library: these tools are present wherever a clipboard is, and they keep
//! serving the selection after `redact` exits.

use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, thiserror::Error)]
pub enum ClipboardError {
    #[error("no clipboard tool found (install wl-clipboard on Wayland, xclip or xsel on X11)")]
    NoTool,
    #[error("{tool}: {message}")]
    Tool { tool: &'static str, message: String },
}

struct Tool {
    name: &'static str,
    read: &'static [&'static str],
    write: &'static [&'static str],
    env: Option<&'static str>,
}

const TOOLS: &[Tool] = &[
    Tool {
        name: "wl-clipboard",
        read: &["wl-paste", "--no-newline"],
        write: &["wl-copy"],
        env: Some("WAYLAND_DISPLAY"),
    },
    Tool {
        name: "xclip",
        read: &["xclip", "-selection", "clipboard", "-o"],
        write: &["xclip", "-selection", "clipboard", "-i"],
        env: Some("DISPLAY"),
    },
    Tool {
        name: "xsel",
        read: &["xsel", "--clipboard", "--output"],
        write: &["xsel", "--clipboard", "--input"],
        env: Some("DISPLAY"),
    },
    Tool {
        name: "pbcopy",
        read: &["pbpaste"],
        write: &["pbcopy"],
        env: None,
    },
];

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

fn tool() -> Result<&'static Tool, ClipboardError> {
    TOOLS
        .iter()
        .find(|t| {
            t.env.is_none_or(|e| std::env::var_os(e).is_some())
                && on_path(t.read[0])
                && on_path(t.write[0])
        })
        .ok_or(ClipboardError::NoTool)
}

/// Current clipboard contents.
pub fn read() -> Result<Vec<u8>, ClipboardError> {
    let t = tool()?;
    let out = Command::new(t.read[0])
        .args(&t.read[1..])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ClipboardError::Tool {
            tool: t.name,
            message: e.to_string(),
        })?;
    if !out.status.success() {
        // wl-paste exits 1 on an empty clipboard.
        if out.stdout.is_empty() && t.name == "wl-clipboard" {
            return Ok(Vec::new());
        }
        return Err(ClipboardError::Tool {
            tool: t.name,
            message: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    Ok(out.stdout)
}

/// Replaces the clipboard contents.
pub fn write(data: &[u8]) -> Result<(), ClipboardError> {
    let t = tool()?;
    let err = |message: String| ClipboardError::Tool {
        tool: t.name,
        message,
    };
    // stdout/stderr are not piped: these tools fork a process that keeps
    // serving the clipboard, and it would hold a pipe open.
    let mut child = Command::new(t.write[0])
        .args(&t.write[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| err(e.to_string()))?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(data)
        .map_err(|e| err(e.to_string()))?;
    let status = child.wait().map_err(|e| err(e.to_string()))?;
    if status.success() {
        Ok(())
    } else {
        Err(err(format!("exited with {status}")))
    }
}
