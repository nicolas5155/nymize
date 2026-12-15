//! The vault key: OS keychain (Secret Service via `secret-tool` on Linux,
//! the login keychain via `security` on macOS) with a 0600 key-file
//! fallback.
//!
//! Order: key already in the keychain → existing key file → create in the
//! keychain → create a key file (and report [`KeySource::File`] so the CLI
//! can warn once). A key that exists is never replaced: if it cannot be
//! read, opening fails instead of silently starting a new vault.
//!
//! A keychain that is always present ([`Keychain::always_available`], the
//! macOS one) also takes over an existing key file: the same key is stored
//! in the keychain, read back, and only then is the file removed. On Linux
//! the Secret Service is often missing (SSH, no session bus), and a session
//! without it must still find the key file, so the file stays.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nymize_vault::Key;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::dirs::Dirs;
use crate::fsutil::write_private_atomic;

const SERVICE: &str = "nymize";
const ACCOUNT: &str = "vault-key-v1";

/// Where the key came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    Keychain,
    File(PathBuf),
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{}: key file must be readable only by you (chmod 600)", .0.display())]
    Permissions(PathBuf),
    #[error("{}: not a valid key file", .0.display())]
    Invalid(PathBuf),
    #[error("keychain: {0}")]
    Keychain(String),
}

/// A secret store holding one secret (the hex vault key).
pub trait Keychain {
    /// Whether the keychain can be used at all.
    fn available(&self) -> bool;
    /// The stored secret, `None` if there is none.
    fn get(&self) -> Result<Option<Zeroizing<String>>, String>;
    fn set(&self, secret: &str) -> Result<(), String>;
    /// Whether [`Keychain::available`] holds in every session of this user,
    /// so a key moved out of the key file can always be found again.
    fn always_available(&self) -> bool {
        false
    }
}

/// Secret Service through the `secret-tool` command (libsecret).
#[derive(Debug, Default, Clone, Copy)]
pub struct SecretTool;

fn on_path(bin: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(bin).is_file()))
}

impl Keychain for SecretTool {
    fn available(&self) -> bool {
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() && on_path("secret-tool")
    }

    fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
        let out = Command::new("secret-tool")
            .args(["lookup", "service", SERVICE, "account", ACCOUNT])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| e.to_string())?;
        let secret = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_owned());
        match out.status.code() {
            Some(0) if !secret.is_empty() => Ok(Some(secret)),
            // secret-tool exits 1 with no output when nothing is stored.
            Some(0 | 1) if out.stderr.is_empty() => Ok(None),
            _ => Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        }
    }

    fn set(&self, secret: &str) -> Result<(), String> {
        let mut child = Command::new("secret-tool")
            .args([
                "store",
                "--label=nymize vault key",
                "service",
                SERVICE,
                "account",
                ACCOUNT,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(secret.as_bytes())
            .map_err(|e| e.to_string())?;
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }
}

/// The macOS login keychain through `/usr/bin/security`.
///
/// The key is a generic password (service `nymize`, account
/// `vault-key-v1`). It is written through `security -i`, which reads the
/// command from stdin, so the key never appears in a process listing.
#[derive(Debug, Clone)]
pub struct MacKeychain {
    bin: PathBuf,
    service: String,
    account: String,
}

impl Default for MacKeychain {
    fn default() -> Self {
        MacKeychain {
            bin: PathBuf::from("/usr/bin/security"),
            service: SERVICE.into(),
            account: ACCOUNT.into(),
        }
    }
}

/// `security` exits with this when no matching item exists
/// (errSecItemNotFound).
const MAC_NOT_FOUND: i32 = 44;

impl MacKeychain {
    /// For tests: another `security` binary or item name.
    pub fn with(bin: impl Into<PathBuf>, service: &str, account: &str) -> MacKeychain {
        MacKeychain {
            bin: bin.into(),
            service: service.into(),
            account: account.into(),
        }
    }
}

/// Names are passed inside `security -i` command lines; keep them to
/// characters that need no quoting.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

impl Keychain for MacKeychain {
    fn available(&self) -> bool {
        self.bin.is_file()
    }

    fn always_available(&self) -> bool {
        true
    }

    fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
        let out = Command::new(&self.bin)
            .args(["find-generic-password", "-s", &self.service])
            .args(["-a", &self.account, "-w"])
            .stdin(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| e.to_string())?;
        let secret = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_owned());
        match out.status.code() {
            Some(0) if !secret.is_empty() => Ok(Some(secret)),
            Some(MAC_NOT_FOUND) => Ok(None),
            // A locked keychain without a GUI (SSH) ends up here: fail
            // rather than start a new vault key.
            _ => Err(String::from_utf8_lossy(&out.stderr).trim().to_owned()),
        }
    }

    fn set(&self, secret: &str) -> Result<(), String> {
        if !plain(&self.service) || !plain(&self.account) || !plain(secret) {
            return Err("keychain item name or key has unexpected characters".into());
        }
        let mut child = Command::new(&self.bin)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let line = Zeroizing::new(format!(
            "add-generic-password -s {} -a {} -l \"nymize vault key\" -w {}\n",
            self.service, self.account, secret
        ));
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(line.as_bytes())
            .map_err(|e| e.to_string())?;
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        // `security -i` exits 0 even when the command fails; the caller
        // reads the key back to check it was stored.
        if out.status.success() && out.stderr.is_empty() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
        }
    }
}

/// No keychain (tests, `--no-keychain`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoKeychain;

impl Keychain for NoKeychain {
    fn available(&self) -> bool {
        false
    }
    fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
        Ok(None)
    }
    fn set(&self, _: &str) -> Result<(), String> {
        Err("no keychain".into())
    }
}

fn to_hex(b: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn from_hex(s: &str) -> Option<Key> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(Key::from_bytes(*out))
}

/// 32 random bytes from the OS.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS random number generator");
    b
}

fn key_file(dirs: &Dirs) -> PathBuf {
    dirs.data.join("vault.key")
}

fn read_key_file(path: &Path) -> Result<Option<Key>, KeyError> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => Zeroizing::new(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(KeyError::Io {
                path: path.into(),
                source,
            });
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|source| KeyError::Io {
                path: path.into(),
                source,
            })?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(KeyError::Permissions(path.into()));
        }
    }
    from_hex(&text)
        .map(Some)
        .ok_or_else(|| KeyError::Invalid(path.into()))
}

/// Loads or creates the vault key.
pub fn vault_key(dirs: &Dirs, keychain: &dyn Keychain) -> Result<(Key, KeySource), KeyError> {
    let use_keychain = keychain.available();
    if use_keychain && let Some(s) = keychain.get().map_err(KeyError::Keychain)? {
        let key =
            from_hex(&s).ok_or_else(|| KeyError::Keychain("stored key is not valid".into()))?;
        return Ok((key, KeySource::Keychain));
    }
    let path = key_file(dirs);
    if let Some(key) = read_key_file(&path)? {
        if use_keychain && keychain.always_available() && store(keychain, &key) {
            // The keychain has the same key now, so the file can go. If it
            // cannot be removed, the keychain still wins from now on.
            let _ = std::fs::remove_file(&path);
            return Ok((key, KeySource::Keychain));
        }
        return Ok((key, KeySource::File(path)));
    }
    let key = Key::from_bytes(random_bytes());
    if use_keychain {
        if store(keychain, &key) {
            return Ok((key, KeySource::Keychain));
        }
        // Another nymize (hooks run in parallel) may have stored its key
        // first; the macOS keychain refuses to overwrite it. Use that one.
        if let Some(theirs) = keychain.get().ok().flatten().and_then(|s| from_hex(&s)) {
            return Ok((theirs, KeySource::Keychain));
        }
    }
    let hex = to_hex(key.as_bytes());
    let body = Zeroizing::new(format!("{}\n", *hex));
    write_private_atomic(&path, body.as_bytes()).map_err(|source| KeyError::Io {
        path: path.clone(),
        source,
    })?;
    Ok((key, KeySource::File(path)))
}

/// Stores the key in the keychain and reads it back, so a keychain that
/// silently drops writes is caught now.
fn store(keychain: &dyn Keychain, key: &Key) -> bool {
    let hex = to_hex(key.as_bytes());
    keychain.set(&hex).is_ok() && keychain.get().ok().flatten().is_some_and(|s| *s == *hex)
}

/// Key for finding hashes ([`nymize_core::Engine`]), derived from the vault
/// key so it is stable per machine but unrelated to the vault encryption.
pub fn hash_key(key: &Key) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"redact/value-hash/v1\0");
    h.update(key.as_bytes());
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockKeychain {
        secret: RefCell<Option<String>>,
        broken_writes: bool,
        always: bool,
    }

    impl Keychain for MockKeychain {
        fn available(&self) -> bool {
            true
        }
        fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
            Ok(self.secret.borrow().clone().map(Zeroizing::new))
        }
        fn set(&self, s: &str) -> Result<(), String> {
            if !self.broken_writes {
                *self.secret.borrow_mut() = Some(s.to_owned());
            }
            Ok(())
        }
        fn always_available(&self) -> bool {
            self.always
        }
    }

    #[test]
    fn keychain_is_preferred_and_stable() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        let kc = MockKeychain::default();
        let (k1, s1) = vault_key(&dirs, &kc).unwrap();
        let (k2, _) = vault_key(&dirs, &kc).unwrap();
        assert_eq!(s1, KeySource::Keychain);
        assert_eq!(k1.as_bytes(), k2.as_bytes());
        assert!(!key_file(&dirs).exists());
    }

    #[test]
    fn falls_back_to_a_private_key_file() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        let broken = MockKeychain {
            broken_writes: true,
            ..Default::default()
        };
        let (k1, s1) = vault_key(&dirs, &broken).unwrap();
        assert_eq!(s1, KeySource::File(key_file(&dirs)));
        let (k2, s2) = vault_key(&dirs, &NoKeychain).unwrap();
        assert_eq!(s2, s1);
        assert_eq!(k1.as_bytes(), k2.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = key_file(&dirs);
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(
                vault_key(&dirs, &NoKeychain),
                Err(KeyError::Permissions(_))
            ));
        }
    }

    #[test]
    fn key_file_moves_only_into_an_always_available_keychain() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d.path());
        let (k0, _) = vault_key(&dirs, &NoKeychain).unwrap();
        let path = key_file(&dirs);

        // Secret Service (may be missing in another session): file stays.
        let linux = MockKeychain::default();
        let (k1, s1) = vault_key(&dirs, &linux).unwrap();
        assert_eq!(s1, KeySource::File(path.clone()));
        assert!(path.exists() && linux.secret.borrow().is_none());

        // A keychain that drops writes: file stays.
        let broken = MockKeychain {
            always: true,
            broken_writes: true,
            ..Default::default()
        };
        assert_eq!(
            vault_key(&dirs, &broken).unwrap().1,
            KeySource::File(path.clone())
        );
        assert!(path.exists());

        // macOS-like keychain: same key moves in, file removed.
        let mac = MockKeychain {
            always: true,
            ..Default::default()
        };
        let (k2, s2) = vault_key(&dirs, &mac).unwrap();
        assert_eq!(s2, KeySource::Keychain);
        assert!(!path.exists());
        let (k3, s3) = vault_key(&dirs, &mac).unwrap();
        assert_eq!(s3, KeySource::Keychain);
        for k in [&k1, &k2, &k3] {
            assert_eq!(k.as_bytes(), k0.as_bytes());
        }
    }

    /// A stand-in for macOS `security`: generic passwords in one file per
    /// service/account, the same exit codes, `-i` commands from stdin.
    #[cfg(unix)]
    fn fake_security(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("security");
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let script = format!(
            r#"#!/bin/sh
store={store}
item() {{ s=; a=; w=; while [ $# -gt 0 ]; do case $1 in
    -s) s=$2; shift ;; -a) a=$2; shift ;; -l) shift ;; -w) w=${{2-}}; [ $# -gt 1 ] && shift ;; esac; shift; done; }}
case $1 in
find-generic-password)
    item "$@"
    [ -f "$store/$s.$a" ] || {{ echo "security: The specified item could not be found in the keychain." >&2; exit 44; }}
    cat "$store/$s.$a" ;;
-i)
    while read -r line; do
        eval "set -- $line"
        [ "$1" = add-generic-password ] || {{ echo "unknown command" >&2; continue; }}
        shift; item "$@"
        if [ -f "$store/$s.$a" ]; then echo "security: The specified item already exists in the keychain." >&2
        else printf '%s
' "$w" > "$store/$s.$a"; fi
    done ;;
*) echo "usage" >&2; exit 2 ;;
esac
"#,
            store = store.display()
        );
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    /// Reports "no key" on the first lookup, as if another process stored
    /// its key between that lookup and our write.
    #[cfg(unix)]
    struct RacingKeychain(MacKeychain);

    #[cfg(unix)]
    impl Keychain for RacingKeychain {
        fn available(&self) -> bool {
            true
        }
        fn always_available(&self) -> bool {
            true
        }
        fn get(&self) -> Result<Option<Zeroizing<String>>, String> {
            thread_local!(static FIRST: std::cell::Cell<bool> = const { std::cell::Cell::new(true) });
            if FIRST.with(|f| f.replace(false)) {
                return Ok(None);
            }
            self.0.get()
        }
        fn set(&self, s: &str) -> Result<(), String> {
            self.0.set(s)
        }
    }

    #[cfg(unix)]
    #[test]
    fn mac_keychain_protocol() {
        let d = tempfile::tempdir().unwrap();
        let kc = MacKeychain::with(fake_security(d.path()), "nymize-test", "vault-key-v1");
        assert!(kc.available() && kc.always_available());
        assert_eq!(kc.get().unwrap(), None);
        let hex = "ab".repeat(32);
        kc.set(&hex).unwrap();
        assert_eq!(
            kc.get().unwrap().as_deref().map(String::as_str),
            Some(hex.as_str())
        );
        // An existing item is never overwritten.
        assert!(kc.set(&"cd".repeat(32)).is_err());
        assert_eq!(
            kc.get().unwrap().as_deref().map(String::as_str),
            Some(hex.as_str())
        );
        // Values that would need quoting are refused before running anything.
        assert!(kc.set("a b").is_err());
        assert!(
            MacKeychain::with(kc.bin.clone(), "x y", "a")
                .set(&hex)
                .is_err()
        );
        // A key stored by another process first wins over a new one.
        let d2 = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(d2.path());
        let racer = RacingKeychain(kc.clone());
        let (k, src) = vault_key(&dirs, &racer).unwrap();
        assert_eq!(src, KeySource::Keychain);
        assert_eq!(to_hex(k.as_bytes()).as_str(), hex.as_str());
        assert!(!key_file(&dirs).exists());
        // Other failures are errors, not "no key".
        std::fs::write(d.path().join("store/nymize-test.vault-key-v1"), "").unwrap();
        let broken = MacKeychain::with("/nonexistent/security", "s", "a");
        assert!(!broken.available());
        assert!(broken.get().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn mac_keychain_takes_over_the_key_file() {
        let d = tempfile::tempdir().unwrap();
        let dirs = Dirs::under(&d.path().join("data"));
        let (k0, _) = vault_key(&dirs, &NoKeychain).unwrap();
        let kc = MacKeychain::with(fake_security(d.path()), "nymize-test", "vault-key-v1");
        let (k1, s1) = vault_key(&dirs, &kc).unwrap();
        assert_eq!(s1, KeySource::Keychain);
        assert_eq!(k1.as_bytes(), k0.as_bytes());
        assert!(!key_file(&dirs).exists());
    }

    /// The real login keychain; run on macOS with `--ignored` (the release
    /// workflow does). Uses its own item and deletes it afterwards.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "writes to the login keychain"]
    fn real_mac_keychain() {
        let service = format!("nymize-test-{}", to_hex(&random_bytes::<6>()).as_str());
        let kc = MacKeychain::with("/usr/bin/security", &service, "vault-key-v1");
        let cleanup = || {
            let _ = Command::new("/usr/bin/security")
                .args(["delete-generic-password", "-s", &service])
                .output();
        };
        let result = std::panic::catch_unwind(|| {
            assert!(kc.available());
            assert_eq!(kc.get().unwrap(), None);
            let d = tempfile::tempdir().unwrap();
            let dirs = Dirs::under(d.path());
            let (k1, s1) = vault_key(&dirs, &kc).unwrap();
            assert_eq!(s1, KeySource::Keychain);
            let (k2, _) = vault_key(&dirs, &kc).unwrap();
            assert_eq!(k1.as_bytes(), k2.as_bytes());
            assert!(!key_file(&dirs).exists());
        });
        cleanup();
        result.unwrap();
    }

    #[test]
    fn hash_key_differs_from_vault_key() {
        let k = Key::from_bytes([3; 32]);
        assert_ne!(&hash_key(&k), k.as_bytes());
        assert_eq!(hash_key(&k), hash_key(&Key::from_bytes([3; 32])));
    }
}
