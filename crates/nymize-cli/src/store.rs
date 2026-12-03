//! Placeholder stores for `nymize`.
//!
//! The vault is locked only while a piece of input is being redacted: a long
//! stream (`tail -f | nymize`) must not block the Claude Code hooks, which
//! use the same vault. [`Store::flush`] saves and unlocks between pieces.

use std::cell::RefCell;
use std::rc::Rc;

use nymize_core::{MemoryStore, PlaceholderStore};
use nymize_platform::{Dirs, VaultHandle, VaultIoError};
use nymize_vault::Key;

use crate::session::VaultChoice;

struct VaultState {
    dirs: Dirs,
    name: String,
    key: Key,
    ttl: u64,
    open: Option<VaultHandle>,
    /// Used if the vault cannot be opened mid-run, so values are still
    /// replaced (just not reversibly); the error is reported at the end.
    /// Its labels get an `UNSAVED_` prefix so they never collide with
    /// placeholders the vault knows.
    fallback: MemoryStore,
    error: Option<VaultIoError>,
}

enum Inner {
    Memory(MemoryStore),
    Vault(Box<VaultState>),
}

/// Shared handle: one clone goes to the redactor, the CLI keeps another to
/// flush.
#[derive(Clone)]
pub struct Store(Rc<RefCell<Inner>>);

impl Store {
    pub fn new(dirs: &Dirs, choice: &VaultChoice) -> Store {
        let inner = match choice {
            VaultChoice::Off => Inner::Memory(MemoryStore::new()),
            VaultChoice::On { name, key, ttl } => Inner::Vault(Box::new(VaultState {
                dirs: dirs.clone(),
                name: name.clone(),
                key: key.clone(),
                ttl: *ttl,
                open: None,
                fallback: MemoryStore::new(),
                error: None,
            })),
        };
        Store(Rc::new(RefCell::new(inner)))
    }

    /// Opens (and locks) the vault now, so a bad vault fails before any
    /// output is written.
    pub fn open_now(&self) -> Result<(), VaultIoError> {
        let mut inner = self.0.borrow_mut();
        if let Inner::Vault(v) = &mut *inner
            && v.open.is_none()
        {
            v.open = Some(VaultHandle::open(&v.dirs, &v.name, v.key.clone(), v.ttl)?);
        }
        Ok(())
    }

    /// Saves and unlocks the vault if it is open.
    pub fn flush(&self) -> Result<(), VaultIoError> {
        let mut inner = self.0.borrow_mut();
        if let Inner::Vault(v) = &mut *inner
            && let Some(h) = v.open.take()
        {
            h.save()?;
        }
        Ok(())
    }

    /// Flushes and returns any error seen while the run went on.
    pub fn finish(&self) -> Result<(), VaultIoError> {
        self.flush()?;
        let mut inner = self.0.borrow_mut();
        if let Inner::Vault(v) = &mut *inner
            && let Some(e) = v.error.take()
        {
            return Err(e);
        }
        Ok(())
    }
}

impl PlaceholderStore for Store {
    fn get_or_assign(&mut self, label: &str, value: &[u8]) -> String {
        let mut inner = self.0.borrow_mut();
        match &mut *inner {
            Inner::Memory(m) => m.get_or_assign(label, value),
            Inner::Vault(v) => {
                if v.open.is_none() && v.error.is_none() {
                    match VaultHandle::open(&v.dirs, &v.name, v.key.clone(), v.ttl) {
                        Ok(h) => v.open = Some(h),
                        Err(e) => v.error = Some(e),
                    }
                }
                match &mut v.open {
                    Some(h) => h.get_or_assign(label, value),
                    None => v.fallback.get_or_assign(&format!("UNSAVED_{label}"), value),
                }
            }
        }
    }

    fn resolve(&self, placeholder: &str) -> Option<Vec<u8>> {
        match &*self.0.borrow() {
            Inner::Memory(m) => m.resolve(placeholder),
            Inner::Vault(v) => v
                .open
                .as_ref()
                .and_then(|h| h.resolve(placeholder))
                .or_else(|| v.fallback.resolve(placeholder)),
        }
    }
}
