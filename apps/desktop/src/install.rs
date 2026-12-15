//! "Install command line tool": a symlink `~/.local/bin/nymize` to the
//! `nymize` inside the app, so the terminal and the Claude Code plugin
//! (which looks in `~/.local/bin`) use the same binary.

use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum Installed {
    Created(PathBuf),
    AlreadyThere(PathBuf),
}

pub fn install_cli(bundled: &Path, home: &Path) -> Result<Installed, String> {
    // A downloaded app run straight from the disk image or Downloads is
    // moved to a random read-only path (App Translocation) that changes.
    if bundled
        .components()
        .any(|c| c.as_os_str() == "AppTranslocation")
    {
        return Err(
            "Move Nymize to the Applications folder and open it from there, then try again.".into(),
        );
    }
    let dir = home.join(".local/bin");
    let link = dir.join("nymize");
    match std::fs::symlink_metadata(&link) {
        Ok(m) if m.file_type().is_symlink() => {
            if std::fs::read_link(&link).is_ok_and(|t| t == bundled) {
                return Ok(Installed::AlreadyThere(link));
            }
            // A link to an older copy of the app: point it here.
            std::fs::remove_file(&link).map_err(|e| format!("{}: {e}", link.display()))?;
        }
        Ok(_) => {
            return Err(format!(
                "{} already exists (installed with install.sh or by hand). Remove it to use \
                 the one in the app, or keep using it.",
                link.display()
            ));
        }
        Err(_) => {}
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    symlink(bundled, &link).map_err(|e| format!("{}: {e}", link.display()))?;
    Ok(Installed::Created(link))
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(not(unix))]
fn symlink(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::Error::other("not supported on this system"))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn creates_updates_and_never_overwrites_a_real_binary() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("home");
        let app = d.path().join("Nymize.app/Contents/MacOS/nymize");
        let link = home.join(".local/bin/nymize");

        assert_eq!(
            install_cli(&app, &home),
            Ok(Installed::Created(link.clone()))
        );
        assert_eq!(std::fs::read_link(&link).unwrap(), app);
        assert_eq!(
            install_cli(&app, &home),
            Ok(Installed::AlreadyThere(link.clone()))
        );

        // An older copy of the app elsewhere: re-pointed.
        let moved = d
            .path()
            .join("Applications/Nymize.app/Contents/MacOS/nymize");
        assert_eq!(
            install_cli(&moved, &home),
            Ok(Installed::Created(link.clone()))
        );
        assert_eq!(std::fs::read_link(&link).unwrap(), moved);

        // A binary from install.sh is left alone.
        std::fs::remove_file(&link).unwrap();
        std::fs::write(&link, "binary").unwrap();
        assert!(
            install_cli(&app, &home)
                .unwrap_err()
                .contains("already exists")
        );
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "binary");

        let translocated = Path::new(
            "/private/var/folders/x/AppTranslocation/ABC/d/Nymize.app/Contents/MacOS/nymize",
        );
        assert!(
            install_cli(translocated, &home)
                .unwrap_err()
                .contains("Applications")
        );
    }
}
