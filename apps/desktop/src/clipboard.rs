//! The macOS clipboard through `pbpaste` / `pbcopy`, text only.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct Clipboard {
    paste: PathBuf,
    copy: PathBuf,
}

impl Default for Clipboard {
    fn default() -> Self {
        Clipboard {
            paste: "/usr/bin/pbpaste".into(),
            copy: "/usr/bin/pbcopy".into(),
        }
    }
}

/// pbpaste/pbcopy pick the text encoding from the locale. Apps started
/// from Finder have none, which would turn non-ASCII text into `?`.
const LOCALE: (&str, &str) = ("LANG", "en_US.UTF-8");

impl Clipboard {
    #[cfg(test)]
    pub fn with(paste: impl Into<PathBuf>, copy: impl Into<PathBuf>) -> Clipboard {
        Clipboard {
            paste: paste.into(),
            copy: copy.into(),
        }
    }

    /// The clipboard's text; `None` when it holds no text (empty, an
    /// image, files).
    pub fn read(&self) -> Result<Option<String>, String> {
        let out = Command::new(&self.paste)
            .env(LOCALE.0, LOCALE.1)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("cannot read the clipboard: {e}"))?;
        if !out.status.success() {
            return Err(format!("cannot read the clipboard ({})", out.status));
        }
        if out.stdout.is_empty() {
            return Ok(None);
        }
        String::from_utf8(out.stdout)
            .map(Some)
            .map_err(|_| "the clipboard text is not UTF-8".to_owned())
    }

    pub fn write(&self, text: &str) -> Result<(), String> {
        let mut child = Command::new(&self.copy)
            .env(LOCALE.0, LOCALE.1)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot write the clipboard: {e}"))?;
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(text.as_bytes())
            .map_err(|e| format!("cannot write the clipboard: {e}"))?;
        let status = child
            .wait()
            .map_err(|e| format!("cannot write the clipboard: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("cannot write the clipboard ({status})"))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn round_trip_with_the_utf8_locale() {
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("store");
        // Fake tools that only work with the UTF-8 locale set.
        let guard = r#"[ "$LANG" = en_US.UTF-8 ] || exit 9"#;
        let paste = script(
            d.path(),
            "paste",
            &format!("{guard}; cat {}", store.display()),
        );
        let copy = script(
            d.path(),
            "copy",
            &format!("{guard}; cat > {}", store.display()),
        );
        let cb = Clipboard::with(paste, copy);
        std::fs::write(&store, "").unwrap();
        assert_eq!(cb.read().unwrap(), None);
        cb.write("héllo <EMAIL_1>").unwrap();
        assert_eq!(cb.read().unwrap().as_deref(), Some("héllo <EMAIL_1>"));
        std::fs::write(&store, [0xff, 0xfe]).unwrap();
        assert!(cb.read().is_err());
        let broken = Clipboard::with(d.path().join("missing"), d.path().join("missing"));
        assert!(broken.read().is_err() && broken.write("x").is_err());
    }
}
