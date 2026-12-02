//! Encrypted placeholder vault for redact (WASM-compatible).
//!
//! A vault maps placeholders to the values they replaced, so `unredact` can
//! restore them later. On disk (or in IndexedDB, for the web app) it is one
//! sealed blob:
//!
//! ```text
//! "RDVAULT" 0x01 | nonce (24) | XChaCha20-Poly1305(key, nonce, aad = header, body)
//! ```
//!
//! The body is a compact binary list of entries
//! `{placeholder, value, created, last_used}`. This crate does no I/O and no
//! randomness: callers supply the key, the nonce and the clock, so it builds
//! for `wasm32-unknown-unknown`.

#![forbid(unsafe_code)]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use redact_core::{MemoryStore, PlaceholderStore};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 7] = b"RDVAULT";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 8 + 24;
/// Default time-to-live of unused entries (7 days).
pub const DEFAULT_TTL_SECS: u64 = 7 * 24 * 3600;

/// 32-byte vault key; zeroed on drop.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    pub fn from_bytes(bytes: [u8; 32]) -> Key {
        Key(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(••••)")
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("not a redact vault (bad header)")]
    BadHeader,
    #[error("unsupported vault version {0}")]
    Version(u8),
    #[error("vault cannot be decrypted (wrong key or corrupted file)")]
    Decrypt,
    #[error("vault contents are corrupted")]
    Corrupt,
}

#[derive(Clone)]
struct Times {
    created: u64,
    last_used: u64,
}

/// An open vault: a [`PlaceholderStore`] with timestamps and expiry.
pub struct Vault {
    store: MemoryStore,
    times: std::collections::HashMap<String, Times>,
    now: u64,
    dirty: bool,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault")
            .field("entries", &self.store.len())
            .finish_non_exhaustive()
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(b);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], VaultError> {
        if self.0.len() < n {
            return Err(VaultError::Corrupt);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u32(&mut self) -> Result<u32, VaultError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn u64(&mut self) -> Result<u64, VaultError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    fn bytes(&mut self) -> Result<&'a [u8], VaultError> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

impl Vault {
    /// A new, empty vault.
    pub fn empty(now: u64) -> Vault {
        Vault {
            store: MemoryStore::new(),
            times: Default::default(),
            now,
            dirty: false,
        }
    }

    /// Opens a sealed blob and drops entries unused for longer than `ttl`
    /// seconds (`0` = never expire).
    pub fn open(blob: &[u8], key: &Key, now: u64, ttl: u64) -> Result<Vault, VaultError> {
        if blob.len() < HEADER_LEN || &blob[..7] != MAGIC {
            return Err(VaultError::BadHeader);
        }
        if blob[7] != VERSION {
            return Err(VaultError::Version(blob[7]));
        }
        let (header, ct) = blob.split_at(HEADER_LEN);
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let body = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&header[8..]),
                    Payload {
                        msg: ct,
                        aad: header,
                    },
                )
                .map_err(|_| VaultError::Decrypt)?,
        );
        let mut v = Vault::empty(now);
        let mut r = Reader(&body);
        let n = r.u32()?;
        for _ in 0..n {
            let ph = std::str::from_utf8(r.bytes()?).map_err(|_| VaultError::Corrupt)?;
            let value = r.bytes()?.to_vec();
            let created = r.u64()?;
            let last_used = r.u64()?;
            if ttl > 0 && now.saturating_sub(last_used) > ttl {
                v.dirty = true;
                continue;
            }
            if !v.store.insert(ph, value) {
                return Err(VaultError::Corrupt);
            }
            v.times.insert(ph.to_owned(), Times { created, last_used });
        }
        if !r.0.is_empty() {
            return Err(VaultError::Corrupt);
        }
        Ok(v)
    }

    /// Seals the vault with `key` and a fresh random `nonce` (never reuse one).
    pub fn seal(&self, key: &Key, nonce: [u8; 24]) -> Vec<u8> {
        let mut body = Zeroizing::new(Vec::new());
        let mut entries: Vec<(&str, &[u8])> = self.store.entries().collect();
        entries.sort_unstable_by_key(|(p, _)| *p);
        body.extend_from_slice(
            &u32::try_from(entries.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for (ph, value) in entries {
            let t = self.times.get(ph).cloned().unwrap_or(Times {
                created: self.now,
                last_used: self.now,
            });
            put_bytes(&mut body, ph.as_bytes());
            put_bytes(&mut body, value);
            body.extend_from_slice(&t.created.to_le_bytes());
            body.extend_from_slice(&t.last_used.to_le_bytes());
        }
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.push(VERSION);
        header.extend_from_slice(&nonce);
        let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &body,
                    aad: &header,
                },
            )
            .expect("encryption of an in-memory buffer cannot fail");
        header.extend_from_slice(&ct);
        header
    }

    pub fn len(&self) -> usize {
        self.store.len()
    }

    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// Whether anything changed since open (new entries, use times, expiry).
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Oldest `created` time, if any (for `vault status`).
    pub fn oldest(&self) -> Option<u64> {
        self.times.values().map(|t| t.created).min()
    }

    /// Removes every entry.
    pub fn clear(&mut self) {
        self.store = MemoryStore::new();
        self.times.clear();
        self.dirty = true;
    }

    fn touch(&mut self, ph: &str) {
        let now = self.now;
        let t = self.times.entry(ph.to_owned()).or_insert(Times {
            created: now,
            last_used: now,
        });
        if t.last_used != now {
            t.last_used = now;
        }
        self.dirty = true;
    }
}

impl PlaceholderStore for Vault {
    fn get_or_assign(&mut self, label: &str, value: &[u8]) -> String {
        let ph = self.store.get_or_assign(label, value);
        self.touch(&ph);
        ph
    }

    fn resolve(&self, placeholder: &str) -> Option<Vec<u8>> {
        self.store.resolve(placeholder)
    }
}

/// Zeroes a buffer that held key or vault material.
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    fn key(b: u8) -> Key {
        Key::from_bytes([b; 32])
    }

    #[test]
    fn seal_open_round_trip() {
        let mut v = Vault::empty(1000);
        let a = v.get_or_assign("TOKEN", b"value-one");
        let b = v.get_or_assign("EMAIL", b"jane");
        let blob = v.seal(&key(1), [9; 24]);
        assert!(
            !blob.windows(9).any(|w| w == b"value-one"),
            "plaintext leaked"
        );
        let w = Vault::open(&blob, &key(1), 2000, DAY).unwrap();
        assert_eq!(w.resolve(&a).unwrap(), b"value-one");
        assert_eq!(w.resolve(&b).unwrap(), b"jane");
        let mut w = w;
        assert_eq!(w.get_or_assign("TOKEN", b"value-one"), a, "stable");
        assert_eq!(w.get_or_assign("TOKEN", b"value-two"), "<TOKEN_2>");
    }

    #[test]
    fn wrong_key_tamper_and_header_errors() {
        let mut v = Vault::empty(0);
        v.get_or_assign("X", b"y");
        let mut blob = v.seal(&key(1), [0; 24]);
        assert_eq!(
            Vault::open(&blob, &key(2), 0, 0).unwrap_err(),
            VaultError::Decrypt
        );
        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert_eq!(
            Vault::open(&blob, &key(1), 0, 0).unwrap_err(),
            VaultError::Decrypt
        );
        assert_eq!(
            Vault::open(b"nope", &key(1), 0, 0).unwrap_err(),
            VaultError::BadHeader
        );
        let mut hdr = v.seal(&key(1), [0; 24]);
        hdr[7] = 9;
        assert_eq!(
            Vault::open(&hdr, &key(1), 0, 0).unwrap_err(),
            VaultError::Version(9)
        );
        // Header is authenticated: changing the nonce breaks decryption.
        let mut n = v.seal(&key(1), [0; 24]);
        n[8] ^= 1;
        assert_eq!(
            Vault::open(&n, &key(1), 0, 0).unwrap_err(),
            VaultError::Decrypt
        );
    }

    #[test]
    fn expiry_drops_unused_entries() {
        let mut v = Vault::empty(0);
        let old = v.get_or_assign("T", b"old");
        let blob = v.seal(&key(1), [1; 24]);
        let mut v = Vault::open(&blob, &key(1), 3 * DAY, 7 * DAY).unwrap();
        let fresh = v.get_or_assign("T", b"fresh");
        let blob = v.seal(&key(1), [2; 24]);
        let v = Vault::open(&blob, &key(1), 8 * DAY, 7 * DAY).unwrap();
        assert!(v.resolve(&old).is_none(), "unused for 8 days");
        assert_eq!(v.resolve(&fresh).unwrap(), b"fresh");
        assert!(v.is_dirty());
        let v = Vault::open(&blob, &key(1), 100 * DAY, 0).unwrap();
        assert_eq!(v.len(), 2, "ttl 0 never expires");
    }

    #[test]
    fn debug_hides_material() {
        assert_eq!(format!("{:?}", key(7)), "Key(••••)");
        let mut v = Vault::empty(0);
        v.get_or_assign("T", b"s3cr3t");
        assert!(!format!("{v:?}").contains("s3cr3t"));
    }
}
