//! Shared helpers for the CLI integration tests.

#![allow(dead_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub struct Env {
    pub tmp: tempfile::TempDir,
    pub proj: PathBuf,
}

impl Env {
    pub fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        std::fs::create_dir_all(proj.join(".git")).unwrap();
        Env { tmp, proj }
    }

    pub fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.proj.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }

    /// The command with the test environment (temp config, data and home
    /// directories; no keychain).
    pub fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nymize"));
        cmd.args(args)
            .current_dir(&self.proj)
            .env("NYMIZE_CONFIG_DIR", self.tmp.path().join("cfg"))
            .env("NYMIZE_DATA_DIR", self.tmp.path().join("data"))
            .env("NYMIZE_NO_KEYCHAIN", "1")
            .env("HOME", self.tmp.path().join("home"))
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_DATA_HOME")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            // Never touch the real clipboard or Claude Code plugin data.
            .env("NYMIZE_NO_CLIPBOARD", "1")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("CLAUDE_PLUGIN_DATA");
        cmd
    }

    /// Replaces the temp directory in output.
    pub fn norm(&self, s: &str) -> String {
        let tmp = self.tmp.path().to_string_lossy().into_owned();
        // On macOS the temp dir is behind a symlink (/var → /private/var)
        // and nymize prints canonical paths; replace both spellings.
        let canonical = std::fs::canonicalize(self.tmp.path())
            .map_or_else(|_| tmp.clone(), |p| p.to_string_lossy().into_owned());
        s.replace(&canonical, "[TMP]").replace(&tmp, "[TMP]")
    }

    pub fn run(&self, args: &[&str], stdin: Option<&str>) -> Out {
        let mut cmd = self.command(args);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let mut sin = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            // The command may exit before reading (usage errors).
            if let Err(e) = sin.write_all(s.as_bytes()) {
                assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
            }
        }
        drop(sin);
        let o = child.wait_with_output().unwrap();
        // Temp paths differ per run; normalize them for snapshots.
        Out {
            code: o.status.code().unwrap_or(-1),
            stdout: self.norm(&String::from_utf8_lossy(&o.stdout)),
            stderr: self.norm(&String::from_utf8_lossy(&o.stderr)),
        }
    }
}

#[derive(Debug)]
pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    /// Snapshot form: exit code, stdout, stderr.
    pub fn snap(&self) -> String {
        format!(
            "exit: {}\n--- stdout\n{}--- stderr\n{}",
            self.code, self.stdout, self.stderr
        )
    }
}
