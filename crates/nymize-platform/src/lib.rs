//! Native platform integration for nymize: config discovery and layering,
//! the project trust store, the vault key (keychain or key file) and vault
//! files.

#![forbid(unsafe_code)]

pub mod clipboard;
pub mod dirs;
pub mod fsutil;
pub mod keys;
pub mod load;
pub mod project;
pub mod truststore;
pub mod vault;

pub use dirs::Dirs;
pub use keys::{KeySource, Keychain, MacKeychain, NoKeychain, SecretTool, hash_key, vault_key};
pub use load::{LoadError, LoadOptions, Loaded, ProjectConfig, load};
pub use project::Project;
pub use truststore::TrustStore;
pub use vault::{GLOBAL, VaultHandle, VaultIoError};
