//! Inspection levels → actions.
//!
//! | Level    | Critical (H/M/L)      | High                  | Medium                | Low                  |
//! |----------|-----------------------|-----------------------|-----------------------|----------------------|
//! | strict   | block / block / block | block / redact / ask  | redact / redact / ask | redact / redact / warn |
//! | balanced | block / block / ask   | redact / redact / warn| redact / warn / warn  | warn / warn / allow  |
//! | relaxed  | block / block / ask   | redact / warn / allow | warn / allow / allow  | allow / allow / allow|
//!
//! Critical findings never fall below the balanced row, whatever the level;
//! only a safe-list entry skips them.

use globset::{GlobBuilder, GlobMatcher};

use crate::error::ConfigError;
use crate::rule::ParsedFile;
use crate::types::{Action, Client, Confidence, Level, Severity};

use Action::{Allow as A, Ask as K, Block as B, Redact as R, Warn as W};

/// `MATRIX[level][severity][confidence]`, indices in enum order
/// (Relaxed, Balanced, Strict) × (Low, Medium, High, Critical) × (Low, Medium, High).
const MATRIX: [[[Action; 3]; 4]; 3] = [
    // relaxed
    [[A, A, A], [A, A, W], [A, W, R], [K, B, B]],
    // balanced
    [[A, W, W], [W, W, R], [W, R, R], [K, B, B]],
    // strict
    [[W, R, R], [K, R, R], [K, R, B], [B, B, B]],
];

fn idx_level(l: Level) -> usize {
    match l {
        Level::Relaxed => 0,
        Level::Balanced => 1,
        Level::Strict => 2,
    }
}

fn idx_sev(s: Severity) -> usize {
    match s {
        Severity::Low => 0,
        Severity::Medium => 1,
        Severity::High => 2,
        Severity::Critical => 3,
    }
}

fn idx_conf(c: Confidence) -> usize {
    match c {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

/// The action for a finding at `level`, including the critical floor.
pub fn action(level: Level, severity: Severity, confidence: Confidence) -> Action {
    let a = MATRIX[idx_level(level)][idx_sev(severity)][idx_conf(confidence)];
    if severity == Severity::Critical {
        let floor = MATRIX[idx_level(Level::Balanced)][idx_sev(severity)][idx_conf(confidence)];
        a.max(floor)
    } else {
        a
    }
}

/// Where the effective level came from (for `nymize explain`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "from", content = "glob", rename_all = "snake_case")]
pub enum LevelSource {
    Flag,
    Path(String),
    Client,
    Config,
    Default,
}

/// Level settings merged from all config layers.
#[derive(Debug, Clone, Default)]
pub struct LevelPolicy {
    default: Option<Level>,
    cli: Option<Level>,
    agent: Option<Level>,
    /// Later entries win.
    paths: Vec<(String, GlobMatcher, Level)>,
}

impl LevelPolicy {
    /// Merges `level` / `[levels]` from files in layer order (later wins).
    pub fn from_files(files: &[ParsedFile]) -> Result<Self, ConfigError> {
        let mut p = LevelPolicy::default();
        for f in files {
            let c = &f.config;
            if let Some(l) = c.level {
                p.default = Some(l);
            }
            if let Some(ls) = &c.levels {
                if let Some(l) = ls.cli {
                    p.cli = Some(l);
                }
                if let Some(l) = ls.agent {
                    p.agent = Some(l);
                }
                for pl in &ls.paths {
                    let m = GlobBuilder::new(&pl.glob)
                        .literal_separator(true)
                        .build()
                        .map_err(|e| ConfigError {
                            origin: f.origin.label(),
                            location: None,
                            message: format!(
                                "[[levels.paths]]: invalid glob {:?}: {}",
                                pl.glob,
                                e.kind()
                            ),
                        })?
                        .compile_matcher();
                    p.paths.push((pl.glob.clone(), m, pl.level));
                }
            }
        }
        Ok(p)
    }

    /// Effective level: flag > path glob > client > config default > balanced.
    pub fn resolve(
        &self,
        flag: Option<Level>,
        client: Client,
        path: Option<&str>,
    ) -> (Level, LevelSource) {
        if let Some(l) = flag {
            return (l, LevelSource::Flag);
        }
        if let Some(path) = path
            && let Some((g, _, l)) = self.paths.iter().rev().find(|(_, m, _)| m.is_match(path))
        {
            return (*l, LevelSource::Path(g.clone()));
        }
        let client_level = match client {
            Client::Cli => self.cli,
            Client::Agent(_) => self.agent,
        };
        if let Some(l) = client_level {
            return (l, LevelSource::Client);
        }
        match self.default {
            Some(l) => (l, LevelSource::Config),
            None => (Level::Balanced, LevelSource::Default),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Origin;
    use Confidence::{High as CH, Low as CL, Medium as CM};
    use Severity::{Critical, High, Low, Medium};

    #[test]
    fn matrix_matches_the_plan() {
        let rows = [
            (Level::Strict, [B, B, B], [B, R, K], [R, R, K], [R, R, W]),
            (Level::Balanced, [B, B, K], [R, R, W], [R, W, W], [W, W, A]),
            (Level::Relaxed, [B, B, K], [R, W, A], [W, A, A], [A, A, A]),
        ];
        for (level, crit, high, med, low) in rows {
            for (sev, row) in [(Critical, crit), (High, high), (Medium, med), (Low, low)] {
                for (conf, want) in [(CH, row[0]), (CM, row[1]), (CL, row[2])] {
                    assert_eq!(action(level, sev, conf), want, "{level} {sev} {conf}");
                }
            }
        }
    }

    #[test]
    fn critical_never_below_balanced() {
        for level in Level::ALL {
            for conf in Confidence::ALL {
                assert!(
                    action(*level, Critical, *conf) >= action(Level::Balanced, Critical, *conf)
                );
            }
        }
    }

    #[test]
    fn stricter_levels_never_weaken() {
        for sev in Severity::ALL {
            for conf in Confidence::ALL {
                let r = action(Level::Relaxed, *sev, *conf);
                let b = action(Level::Balanced, *sev, *conf);
                let s = action(Level::Strict, *sev, *conf);
                assert!(r <= b && b <= s, "{sev} {conf}: {r} {b} {s}");
            }
        }
    }

    fn policy(srcs: &[(&str, Origin)]) -> LevelPolicy {
        let files: Vec<ParsedFile> = srcs
            .iter()
            .map(|(s, o)| ParsedFile::parse(o.clone(), *s).unwrap())
            .collect();
        LevelPolicy::from_files(&files).unwrap()
    }

    #[test]
    fn resolution_order() {
        let p = policy(&[
            (
                "version = 1\nlevel = \"relaxed\"\n[levels]\nagent = \"strict\"\n",
                Origin::User("u".into()),
            ),
            (
                "version = 1\nlevel = \"balanced\"\n[[levels.paths]]\nglob = \"**/*.log\"\nlevel = \"strict\"\n",
                Origin::Project("p".into()),
            ),
        ]);
        let agent = Client::Agent("claude-code");
        assert_eq!(p.resolve(None, Client::Cli, None).0, Level::Balanced);
        assert_eq!(
            p.resolve(None, agent, None),
            (Level::Strict, LevelSource::Client)
        );
        assert_eq!(
            p.resolve(None, Client::Cli, Some("var/app.log")),
            (Level::Strict, LevelSource::Path("**/*.log".into()))
        );
        assert_eq!(
            p.resolve(Some(Level::Relaxed), agent, Some("a.log")),
            (Level::Relaxed, LevelSource::Flag)
        );
        assert_eq!(
            LevelPolicy::default().resolve(None, Client::Cli, None),
            (Level::Balanced, LevelSource::Default)
        );
    }
}
