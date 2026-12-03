//! AI agent hook adapters for nymize.
//!
//! Each agent gets a module that turns the agent's hook payloads into engine
//! calls and the results back into the agent's hook responses. Side effects
//! (files, vault, clipboard, small state files) go through a host trait that
//! the CLI implements, so the adapters stay testable and portable.

#![forbid(unsafe_code)]

pub mod claude_code;
