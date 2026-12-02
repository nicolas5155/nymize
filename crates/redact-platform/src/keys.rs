//! The vault key: OS keychain (Secret Service via `secret-tool`) with a
//! 0600 key-file fallback.
//!
//! Order: key already in the keychain → existing key file → create in the
//! keychain → create a key file (and report [`KeySource::File`] so the CLI
//! can warn once). A key that exists is never replaced: if it cannot be
//! read, opening fails instead of silently starting a new vault.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use redact_vault::Key;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::dirs::Dirs;
use crate::fsutil::write_private_atomic;

const SERVICE: &str = "redact";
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
                "--label=redact vault key",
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
        return Ok((key, KeySource::File(path)));
    }
    let key = Key::from_bytes(random_bytes());
    let hex = to_hex(key.as_bytes());
    if use_keychain && keychain.set(&hex).is_ok() {
        // Read back so a keychain that silently drops writes is caught now.
        if keychain.get().ok().flatten().is_some_and(|s| *s == *hex) {
            return Ok((key, KeySource::Keychain));
        }
    }
    let body = Zeroizing::new(format!("{}\n", *hex));
    write_private_atomic(&path, body.as_bytes()).map_err(|source| KeyError::Io {
        path: path.clone(),
        source,
    })?;
    Ok((key, KeySource::File(path)))
}

/// Key for finding hashes ([`redact_core::Engine`]), derived from the vault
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
    fn hash_key_differs_from_vault_key() {
        let k = Key::from_bytes([3; 32]);
        assert_ne!(&hash_key(&k), k.as_bytes());
        assert_eq!(hash_key(&k), hash_key(&Key::from_bytes([3; 32])));
    }
}
