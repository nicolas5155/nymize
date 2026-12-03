//! Interactive questions on stderr.
//!
//! On a terminal, answers are read from the terminal and secret answers are
//! read without echo. Otherwise answers are read line by line from stdin, so
//! scripts and tests can drive the commands (`printf 'y\n' | redact trust`).

use std::io::{BufRead, IsTerminal, Write};

use zeroize::Zeroizing;

use crate::error::{CliError, Result};

pub struct Prompter {
    tty: bool,
    stdin: std::io::StdinLock<'static>,
}

impl Prompter {
    pub fn new() -> Prompter {
        Prompter {
            tty: std::io::stdin().is_terminal(),
            stdin: std::io::stdin().lock(),
        }
    }

    fn line(&mut self) -> Result<String> {
        let mut s = String::new();
        let n = self
            .stdin
            .read_line(&mut s)
            .map_err(|e| CliError::io_on("stdin", e))?;
        if n == 0 {
            return Err(CliError::usage(
                "input ended before all questions were answered",
            ));
        }
        Ok(s.trim_end_matches(['\n', '\r']).to_owned())
    }

    fn show(&self, text: &str) {
        let mut e = std::io::stderr().lock();
        let _ = write!(e, "{text}");
        let _ = e.flush();
    }

    /// Asks a question; an empty answer takes `default`.
    pub fn ask(&mut self, question: &str, default: Option<&str>) -> Result<String> {
        match default {
            Some(d) if !d.is_empty() => self.show(&format!("{question} [{d}]: ")),
            _ => self.show(&format!("{question}: ")),
        }
        let answer = self.line()?;
        if !self.tty {
            self.show("\n");
        }
        let answer = answer.trim().to_owned();
        Ok(match default {
            Some(d) if answer.is_empty() => d.to_owned(),
            _ => answer,
        })
    }

    /// Asks until `parse` accepts the answer (errors are shown; on a script
    /// the first error ends the run instead of looping forever).
    pub fn ask_parsed<T>(
        &mut self,
        question: &str,
        default: Option<&str>,
        parse: impl Fn(&str) -> std::result::Result<T, String>,
    ) -> Result<T> {
        loop {
            let a = self.ask(question, default)?;
            match parse(&a) {
                Ok(v) => return Ok(v),
                Err(m) if self.tty => self.show(&format!("  {m}\n")),
                Err(m) => return Err(CliError::usage(m)),
            }
        }
    }

    /// Reads a secret without echo (on a terminal).
    pub fn secret(&mut self, question: &str) -> Result<Zeroizing<String>> {
        if self.tty {
            let s = rpassword::prompt_password(format!("{question}: "))
                .map_err(|e| CliError::io_on("terminal", e))?;
            return Ok(Zeroizing::new(s));
        }
        self.show(&format!("{question}: "));
        let s = Zeroizing::new(self.line()?);
        self.show("\n");
        Ok(s)
    }

    /// Yes/no question (default no). `assume_yes` (`--yes`) skips it.
    pub fn confirm(&mut self, question: &str, assume_yes: bool) -> Result<bool> {
        if assume_yes {
            return Ok(true);
        }
        let a = self.ask(&format!("{question} [y/N]"), None)?;
        Ok(matches!(a.to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}
