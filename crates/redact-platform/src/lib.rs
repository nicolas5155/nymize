//! Native platform integration for redact: config discovery and layering,
//! the project trust store, and (later) keychain and clipboard access.

#![forbid(unsafe_code)]

pub mod dirs;
pub mod fsutil;
pub mod load;
pub mod project;
pub mod truststore;

pub use dirs::Dirs;
pub use load::{LoadError, LoadOptions, Loaded, ProjectConfig, load};
pub use project::Project;
pub use truststore::TrustStore;
