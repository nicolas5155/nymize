//! Reading inputs and writing outputs.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use nymize_core::{Finding, StreamRedactor};

use crate::error::{CliError, Result};

/// Documents up to this size are redacted whole; larger files stream.
pub const WHOLE_DOC_MAX: u64 = 8 << 20;

#[derive(Debug, Clone)]
pub enum Input {
    Stdin,
    File(PathBuf),
    Clipboard,
}

impl Input {
    pub fn from_arg(file: Option<&Path>, clipboard: bool) -> Input {
        match file {
            _ if clipboard => Input::Clipboard,
            Some(p) if p != Path::new("-") => Input::File(p.to_path_buf()),
            _ => Input::Stdin,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        match self {
            Input::File(p) => Some(p),
            _ => None,
        }
    }

    /// Name for messages.
    pub fn name(&self) -> String {
        match self {
            Input::Stdin => "<stdin>".into(),
            Input::File(p) => p.display().to_string(),
            Input::Clipboard => "<clipboard>".into(),
        }
    }

    /// Size if known up front (regular files).
    pub fn size(&self) -> Result<Option<u64>> {
        match self {
            Input::File(p) => {
                let m = std::fs::metadata(p).map_err(|e| CliError::io_on(p.display(), e))?;
                if m.is_dir() {
                    return Err(CliError::io(format!("{}: is a directory", p.display())));
                }
                Ok(Some(m.len()))
            }
            _ => Ok(None),
        }
    }

    pub fn read_all(&self) -> Result<Vec<u8>> {
        match self {
            Input::Stdin => {
                let mut v = Vec::new();
                std::io::stdin()
                    .lock()
                    .read_to_end(&mut v)
                    .map_err(|e| CliError::io_on("stdin", e))?;
                Ok(v)
            }
            Input::File(p) => {
                self.size()?;
                std::fs::read(p).map_err(|e| CliError::io_on(p.display(), e))
            }
            Input::Clipboard => Ok(nymize_platform::clipboard::read()?),
        }
    }

    pub fn reader(&self) -> Result<Box<dyn Read + Send>> {
        match self {
            Input::Stdin => Ok(Box::new(std::io::stdin())),
            Input::File(p) => {
                self.size()?;
                Ok(Box::new(
                    File::open(p).map_err(|e| CliError::io_on(p.display(), e))?,
                ))
            }
            Input::Clipboard => Ok(Box::new(std::io::Cursor::new(
                nymize_platform::clipboard::read()?,
            ))),
        }
    }
}

/// Output target: stdout or a file.
pub struct Output {
    name: String,
    w: Box<dyn Write>,
}

impl Output {
    pub fn open(path: Option<&Path>) -> Result<Output> {
        Ok(match path {
            Some(p) if p != Path::new("-") => Output {
                name: p.display().to_string(),
                w: Box::new(File::create(p).map_err(|e| CliError::io_on(p.display(), e))?),
            },
            _ => Output {
                name: "stdout".into(),
                w: Box::new(std::io::stdout()),
            },
        })
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.w.write_all(data).map_err(|e| self.err(e))
    }

    pub fn flush(&mut self) -> Result<()> {
        self.w.flush().map_err(|e| self.err(e))
    }

    fn err(&self, e: std::io::Error) -> CliError {
        if e.kind() == ErrorKind::BrokenPipe {
            CliError::broken_pipe()
        } else {
            CliError::io_on(&self.name, e)
        }
    }
}

impl CliError {
    /// The reader went away (`nymize … | head`): stop quietly.
    pub fn broken_pipe() -> Self {
        CliError::new(0, "")
    }
}

/// Writes `text` to stdout (a closed pipe ends the run quietly).
pub fn print(text: &str) -> Result<()> {
    let mut o = Output::open(None)?;
    o.write(text.as_bytes())?;
    o.flush()
}

/// Pretty JSON plus newline on stdout.
pub fn print_json(v: &impl serde::Serialize) -> Result<()> {
    let mut s = serde_json::to_string_pretty(v).map_err(|e| CliError::io(format!("json: {e}")))?;
    s.push('\n');
    print(&s)
}

const READ_BLOCK: usize = 64 << 10;

/// Streams `input` through `r` to the end and closes it. `each` gets the
/// findings and cleaned output of every push (it should take the output).
/// Input is read ahead on another thread; each push gets whatever input is
/// ready, up to [`StreamRedactor::batch_bytes`], so threads have work and
/// `tail -f` output still appears line by line.
pub fn pump(
    input: &Input,
    r: &mut StreamRedactor<'_>,
    mut each: impl FnMut(Vec<Finding>, &mut Vec<u8>) -> Result<()>,
) -> Result<()> {
    use std::sync::mpsc::TryRecvError;

    let batch = r.batch_bytes().max(READ_BLOCK);
    let blocks = read_ahead(input.reader()?, batch / READ_BLOCK);
    let block = |b: std::io::Result<Vec<u8>>| b.map_err(|e| CliError::io_on(input.name(), e));
    let mut data = Vec::with_capacity(batch);
    let mut cleaned = Vec::with_capacity(batch);
    let mut done = false;
    while !done {
        // Wait for the next input, then take whatever else is ready.
        match blocks.recv() {
            Ok(b) => data.extend_from_slice(&block(b)?),
            Err(_) => break,
        }
        while data.len() < batch {
            match blocks.try_recv() {
                Ok(b) => data.extend_from_slice(&block(b)?),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    done = true;
                    break;
                }
            }
        }
        let found = r.push(&data, &mut cleaned);
        data.clear();
        each(found, &mut cleaned)?;
    }
    let (found, _) = r.close(&mut cleaned);
    each(found, &mut cleaned)
}

/// Reads `reader` on its own thread, so input keeps arriving while the
/// previous batch is scanned. The queue holds `depth` blocks of up to
/// [`READ_BLOCK`] bytes, which bounds memory. The thread ends at EOF, on the
/// first error (sent as the last item), or when the receiver is gone.
fn read_ahead(
    mut reader: Box<dyn Read + Send>,
    depth: usize,
) -> std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(depth);
    std::thread::spawn(move || {
        let mut buf = vec![0u8; READ_BLOCK];
        loop {
            let item = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => Ok(buf[..n].to_vec()),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => Err(e),
            };
            let stop = item.is_err();
            if tx.send(item).is_err() || stop {
                break;
            }
        }
    });
    rx
}
