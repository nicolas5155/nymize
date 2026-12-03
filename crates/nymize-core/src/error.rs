//! Config errors with `file:line:col` locations.

use std::fmt;

use crate::types::RuleSource;

/// Where a config file or rule pack came from. Used in error messages and to
/// derive [`RuleSource`] and the trust model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Built-in pack, by pack name.
    Builtin(String),
    /// User config; the string is a display path.
    User(String),
    /// Project config; the string is a display path.
    Project(String),
    /// Values given on the command line.
    Cli,
}

impl Origin {
    pub fn label(&self) -> String {
        match self {
            Origin::Builtin(p) => format!("<builtin:{p}>"),
            Origin::User(p) | Origin::Project(p) => p.clone(),
            Origin::Cli => "<command line>".into(),
        }
    }

    pub fn rule_source(&self) -> RuleSource {
        match self {
            Origin::Builtin(p) => RuleSource::Builtin { pack: p.clone() },
            Origin::User(_) | Origin::Cli => RuleSource::User,
            Origin::Project(_) => RuleSource::Project,
        }
    }
}

/// A config or rule error. Displays as `origin:line:col: message`.
///
/// Messages never include values from the file other than rule ids, keys and
/// patterns (which are not secrets).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct ConfigError {
    pub origin: String,
    /// 1-based line/column, if known.
    pub location: Option<(usize, usize)>,
    pub message: String,
}

impl ConfigError {
    /// Builds an error at byte offset `at` of `src`.
    pub fn at(origin: &Origin, src: &str, at: Option<usize>, message: String) -> Self {
        ConfigError {
            origin: origin.label(),
            location: at.map(|o| line_col(src, o)),
            message,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.location {
            Some((l, c)) => write!(f, "{}:{l}:{c}: {}", self.origin, self.message),
            None => write!(f, "{}: {}", self.origin, self.message),
        }
    }
}

/// 1-based (line, column in chars) of byte offset `off`.
pub fn line_col(src: &str, off: usize) -> (usize, usize) {
    let off = off.min(src.len());
    let before = &src[..floor_char_boundary(src, off)];
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, col)
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_col_basics() {
        let s = "ab\ncdé\nf";
        assert_eq!(line_col(s, 0), (1, 1));
        assert_eq!(line_col(s, 3), (2, 1));
        assert_eq!(line_col(s, 7), (2, 4)); // after 'é' (2 bytes)
        assert_eq!(line_col(s, 99), (3, 2));
    }
}
