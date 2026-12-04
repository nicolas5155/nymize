//! Streaming redaction with bounded memory.
//!
//! Input is cut into chunks at line boundaries and each chunk goes through
//! [`Engine::redact`]. Memory stays O(chunk + longest line + PEM window):
//! - a chunk is the complete lines currently buffered, at most
//!   [`MAX_CHUNK`] bytes (so `tail -f` output is flushed as it arrives)
//! - a line longer than [`MAX_LINE`] is split at the last whitespace (or
//!   hard), so a single huge token is scanned in windows (documented limit)
//! - an open `-----BEGIN …` block is kept whole until its END line, up to
//!   [`MAX_PEM`]; an unfinished *private key* larger than that is replaced
//!   and its remaining lines are dropped up to the END line, so no key
//!   material leaks line by line
//!
//! On line-based input the output equals whole-document redaction.
//!
//! Inside [`StreamRedactor::parallel`] (native targets only), complete
//! pieces are scanned by worker threads and replaced in order on the calling
//! thread: placeholders are numbered exactly as with one thread, so the
//! output is identical.

use std::collections::BTreeMap;
use std::sync::mpsc;

use crate::engine::{Engine, ScanContext};
use crate::finding::Finding;
use crate::placeholder::PlaceholderStore;
use crate::types::{Action, RuleId};

pub const MAX_CHUNK: usize = 256 * 1024;
/// Piece size when scanning with several threads: smaller pieces keep the
/// threads evenly busy with less input in flight.
pub const PAR_CHUNK: usize = 64 * 1024;
pub const MAX_LINE: usize = 1024 * 1024;
pub const MAX_PEM: usize = 64 * 1024;
/// Pieces queued per thread before they are scanned. More than one, so
/// placeholders for early pieces are written while later ones are scanned.
pub const BATCH: usize = 4;

const BEGIN: &[u8] = b"-----BEGIN ";
const END: &[u8] = b"-----END ";

/// Totals over a whole stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSummary {
    pub bytes_in: u64,
    pub findings: u64,
    pub replaced: u64,
    pub max_action: Action,
    pub by_rule: BTreeMap<RuleId, u64>,
}

impl Default for StreamSummary {
    fn default() -> Self {
        StreamSummary {
            bytes_in: 0,
            findings: 0,
            replaced: 0,
            max_action: Action::Allow,
            by_rule: BTreeMap::new(),
        }
    }
}

/// Incremental redactor; see the module docs.
pub struct StreamRedactor<'a> {
    engine: &'a Engine,
    ctx: ScanContext,
    store: &'a mut dyn PlaceholderStore,
    buf: Vec<u8>,
    /// Stream offset of `buf[0]`.
    offset: usize,
    /// Dropping lines of an oversized private key until its END line.
    swallowing: bool,
    summary: StreamSummary,
    /// Complete pieces waiting to be scanned, with their stream offsets.
    pending: Vec<(Vec<u8>, usize)>,
    pending_bytes: usize,
    workers: Option<Workers>,
}

type ScanResult = std::thread::Result<Vec<Finding>>;

/// Channels to the worker threads of [`StreamRedactor::parallel`].
struct Workers {
    n: usize,
    jobs: mpsc::Sender<(usize, Vec<u8>)>,
    results: mpsc::Receiver<(usize, Vec<u8>, ScanResult)>,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::rfind(hay, needle)
}

impl<'a> StreamRedactor<'a> {
    pub fn new(engine: &'a Engine, ctx: ScanContext, store: &'a mut dyn PlaceholderStore) -> Self {
        StreamRedactor {
            engine,
            ctx,
            store,
            buf: Vec::new(),
            offset: 0,
            swallowing: false,
            summary: StreamSummary::default(),
            pending: Vec::new(),
            pending_bytes: 0,
            workers: None,
        }
    }

    /// Runs `f` with `threads` worker threads scanning for this redactor;
    /// they stop when `f` returns. With 1 thread, or on wasm32, `f` runs
    /// as is. Pieces are then at most [`PAR_CHUNK`] bytes, and up to
    /// [`StreamRedactor::batch_bytes`] of them are scanned together.
    ///
    /// The threads live as long as `f` so that each keeps its regex caches
    /// (new threads per batch would build new ones and use far more memory).
    pub fn parallel<R>(mut self, threads: usize, f: impl FnOnce(&mut Self) -> R) -> R {
        if threads <= 1 || cfg!(target_arch = "wasm32") {
            return f(&mut self);
        }
        let engine = self.engine;
        let ctx = self.ctx.clone();
        let (jobs, job_rx) = mpsc::channel::<(usize, Vec<u8>)>();
        let job_rx = std::sync::Mutex::new(job_rx);
        let (ctx, job_rx) = (&ctx, &job_rx);
        // `self` moves into the scope: if `f` panics, dropping it closes the
        // job channel, so the workers stop and the scope can end.
        std::thread::scope(move |s| {
            let (res_tx, results) = mpsc::channel();
            for _ in 0..threads {
                let res_tx = res_tx.clone();
                s.spawn(move || {
                    loop {
                        let job = match job_rx.lock() {
                            Ok(rx) => rx.recv(),
                            Err(_) => break,
                        };
                        let Ok((i, piece)) = job else { break };
                        let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            engine.scan(&piece, ctx)
                        }));
                        if res_tx.send((i, piece, found)).is_err() {
                            break;
                        }
                    }
                });
            }
            self.workers = Some(Workers {
                n: threads,
                jobs,
                results,
            });
            let r = f(&mut self);
            // Closes the job channel so the workers stop.
            drop(self);
            r
        })
    }

    fn threads(&self) -> usize {
        self.workers.as_ref().map_or(1, |w| w.n)
    }

    /// Input that keeps every thread busy: callers that read ahead can pass
    /// up to this much per [`StreamRedactor::push`].
    pub fn batch_bytes(&self) -> usize {
        match &self.workers {
            Some(w) => BATCH * w.n * PAR_CHUNK,
            // One thread gains nothing from bigger batches.
            None => PAR_CHUNK,
        }
    }

    fn chunk(&self) -> usize {
        if self.workers.is_some() {
            PAR_CHUNK
        } else {
            MAX_CHUNK
        }
    }

    /// Feeds input. Redacted output for every completed piece is appended to
    /// `out`; the findings of those pieces are returned (spans are stream
    /// offsets).
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) -> Vec<Finding> {
        self.summary.bytes_in += input.len() as u64;
        self.buf.extend_from_slice(input);
        let mut findings = Vec::new();
        while let Some(n) = self.next_piece(false, out, &mut findings) {
            if n == 0 {
                break;
            }
        }
        self.flush(out, &mut findings);
        findings
    }

    /// Flushes everything left (an unterminated last line, an unfinished
    /// PEM block) and returns the totals.
    pub fn finish(mut self, out: &mut Vec<u8>) -> (Vec<Finding>, StreamSummary) {
        self.close(out)
    }

    /// [`StreamRedactor::finish`] for use inside [`StreamRedactor::parallel`].
    /// The redactor is empty afterwards and must not be used again.
    pub fn close(&mut self, out: &mut Vec<u8>) -> (Vec<Finding>, StreamSummary) {
        let mut findings = Vec::new();
        while let Some(n) = self.next_piece(true, out, &mut findings) {
            if n == 0 {
                break;
            }
        }
        self.flush(out, &mut findings);
        (findings, std::mem::take(&mut self.summary))
    }

    /// Processes one piece from the front of the buffer; returns the number
    /// of bytes consumed, or `None` when more input is needed.
    fn next_piece(
        &mut self,
        eof: bool,
        out: &mut Vec<u8>,
        findings: &mut Vec<Finding>,
    ) -> Option<usize> {
        if self.buf.is_empty() {
            return None;
        }
        if self.swallowing {
            return self.swallow(eof);
        }
        let len = self.buf.len();
        let mut end = match memchr::memrchr(b'\n', &self.buf[..len.min(self.chunk())]) {
            Some(i) => i + 1,
            None => match memchr::memchr(b'\n', &self.buf[..len.min(MAX_LINE)]) {
                Some(i) => i + 1,
                None if len >= MAX_LINE => split_point(&self.buf[..MAX_LINE]),
                None if eof => len,
                None => return None,
            },
        };

        // Keep an open BEGIN block together with its END line.
        let chunk = &self.buf[..end];
        if let Some(b) = rfind(chunk, BEGIN)
            && find(&chunk[b..], END).is_none()
        {
            let line_start = memchr::memrchr(b'\n', &chunk[..b]).map_or(0, |i| i + 1);
            if line_start > 0 {
                // Process what comes before the block first.
                end = line_start;
            } else {
                let block = &self.buf[..];
                match find(block, END) {
                    Some(e) => {
                        let line_end = memchr::memchr(b'\n', &block[e..]).map(|i| e + i + 1);
                        match line_end {
                            Some(le) => end = le,
                            None if eof => end = block.len(),
                            None => return None,
                        }
                    }
                    None if block.len() > MAX_PEM => return Some(self.overflow(out, findings)),
                    None if eof => end = block.len(),
                    None => return None,
                }
            }
        }
        self.redact_piece(end, out, findings);
        Some(end)
    }

    /// Queues the first `end` bytes of the buffer for scanning; flushes
    /// when enough work is queued for every thread.
    fn redact_piece(&mut self, end: usize, out: &mut Vec<u8>, findings: &mut Vec<Finding>) {
        let piece: Vec<u8> = self.buf.drain(..end).collect();
        self.pending.push((piece, self.offset));
        self.pending_bytes += end;
        self.offset += end;
        if self.pending.len() >= BATCH * self.threads()
            || self.pending_bytes >= BATCH * self.threads() * self.chunk()
        {
            self.flush(out, findings);
        }
    }

    /// Scans the queued pieces (in parallel when allowed) and writes them
    /// out in order.
    fn flush(&mut self, out: &mut Vec<u8>, findings: &mut Vec<Finding>) {
        if self.pending.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending);
        self.pending_bytes = 0;
        let StreamRedactor {
            engine,
            ctx,
            store,
            summary,
            workers,
            ..
        } = self;
        let mut apply = |piece: &[u8], offset: usize, found: Vec<Finding>| {
            let r = engine.apply(piece, found, &mut **store);
            out.extend_from_slice(&r.output);
            for mut f in r.findings {
                record(summary, &f);
                f.span = f.span.start + offset..f.span.end + offset;
                findings.push(f);
            }
        };
        let Some(w) = workers else {
            for (piece, offset) in pending {
                apply(&piece, offset, engine.scan(&piece, ctx));
            }
            return;
        };
        let offsets: Vec<usize> = pending.iter().map(|(_, o)| *o).collect();
        for (i, (piece, _)) in pending.into_iter().enumerate() {
            w.jobs
                .send((i, piece))
                .expect("scan workers run until parallel() returns");
        }
        // Results arrive in any order; apply them in input order, while the
        // workers go on with later pieces.
        let mut ready: Vec<Option<(Vec<u8>, Vec<Finding>)>> =
            offsets.iter().map(|_| None).collect();
        let mut due = 0;
        while due < offsets.len() {
            let (i, piece, found) = w
                .results
                .recv()
                .expect("scan workers run until parallel() returns");
            match found {
                Ok(found) => ready[i] = Some((piece, found)),
                Err(panic) => std::panic::resume_unwind(panic),
            }
            while let Some((piece, found)) = ready.get_mut(due).and_then(Option::take) {
                apply(&piece, offsets[due], found);
                due += 1;
            }
        }
    }

    fn record(&mut self, f: &Finding) {
        record(&mut self.summary, f);
    }

    /// An open BEGIN block exceeded [`MAX_PEM`] without an END line.
    fn overflow(&mut self, out: &mut Vec<u8>, findings: &mut Vec<Finding>) -> usize {
        self.flush(out, findings);
        let header_end = memchr::memchr(b'\n', &self.buf).map_or(self.buf.len(), |i| i + 1);
        let private = find(&self.buf[..header_end], b"PRIVATE KEY").is_some()
            || find(&self.buf[..header_end], b"PGP PRIVATE").is_some();
        if !private {
            // Certificates and public material: scan what we have, move on.
            let end = memchr::memrchr(b'\n', &self.buf[..MAX_PEM]).map_or(MAX_PEM, |i| i + 1);
            self.redact_piece(end, out, findings);
            return end;
        }
        // Redact the whole buffered part as one value, then drop the rest of
        // the block. The original is kept in the store for the buffered part
        // only: oversized keys are not fully reversible.
        let end = memchr::memrchr(b'\n', &self.buf).map_or(self.buf.len(), |i| i + 1);
        let piece: Vec<u8> = self.buf.drain(..end).collect();
        let mut f = self
            .engine
            .scan(&piece, &self.ctx)
            .into_iter()
            .find(|f| f.rule_id.as_str() == crate::detect::pem::PRIVATE_KEY_ID)
            .unwrap_or_else(|| self.engine.synthetic_private_key(&piece));
        f.action = f.action.max(Action::Block);
        let ph = self.store.get_or_assign(&f.label, &piece);
        out.extend_from_slice(ph.as_bytes());
        out.push(b'\n');
        self.record(&f);
        f.span = self.offset..self.offset + end;
        findings.push(f);
        self.offset += end;
        self.swallowing = true;
        end
    }

    /// Drops lines until (and including) the END line.
    fn swallow(&mut self, eof: bool) -> Option<usize> {
        if let Some(e) = find(&self.buf, END) {
            let end = match memchr::memchr(b'\n', &self.buf[e..]) {
                Some(i) => e + i + 1,
                None if eof => self.buf.len(),
                None => return None,
            };
            self.buf.drain(..end);
            self.offset += end;
            self.swallowing = false;
            return Some(end);
        }
        // Drop complete lines (keep a partial tail that may hold "-----END").
        let keep_from = match memchr::memrchr(b'\n', &self.buf) {
            Some(i) => i + 1,
            None if eof || self.buf.len() > MAX_LINE => self.buf.len(),
            None => return None,
        };
        let keep_from = if eof { self.buf.len() } else { keep_from };
        self.buf.drain(..keep_from);
        self.offset += keep_from;
        Some(keep_from)
    }
}

fn record(s: &mut StreamSummary, f: &Finding) {
    s.findings += 1;
    if f.action.replaces() {
        s.replaced += 1;
    }
    s.max_action = s.max_action.max(f.action);
    *s.by_rule.entry(f.rule_id.clone()).or_default() += 1;
}

/// Where to cut an over-long line: after the last whitespace, else hard.
fn split_point(line: &[u8]) -> usize {
    line.iter()
        .rposition(|b| b.is_ascii_whitespace())
        .map_or(line.len(), |i| i + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placeholder::MemoryStore;
    use crate::rule::{ParsedFile, compile_rules};
    use crate::{EngineOptions, Origin};

    fn engine() -> Engine {
        let f = ParsedFile::parse(
            Origin::Builtin("t".into()),
            "version = 1\n[[rules]]\nid = \"t.tok\"\ncategory = \"secret\"\nseverity = \"high\"\npattern = '\\btk_[a-z0-9]{12}\\b'\nkeywords = [\"tk_\"]\n",
        )
        .unwrap();
        Engine::with_options(
            compile_rules(&[f]).unwrap(),
            [0; 32],
            EngineOptions::default(),
        )
    }

    fn whole(e: &Engine, input: &[u8]) -> Vec<u8> {
        e.redact(input, &ScanContext::default(), &mut MemoryStore::new())
            .output
    }

    fn streamed(e: &Engine, input: &[u8], chunk: usize) -> (Vec<u8>, StreamSummary) {
        let mut store = MemoryStore::new();
        let mut s = StreamRedactor::new(e, ScanContext::default(), &mut store);
        let mut out = Vec::new();
        for c in input.chunks(chunk.max(1)) {
            s.push(c, &mut out);
        }
        let (_, sum) = s.finish(&mut out);
        (out, sum)
    }

    #[test]
    fn equals_whole_document_for_any_chunking() {
        let e = engine();
        let mut input = String::new();
        for i in 0..300 {
            input.push_str(&format!("line {i} key tk_{i:012} and text\n"));
        }
        input.push_str("no trailing newline tk_abcdefabcdef");
        let want = whole(&e, input.as_bytes());
        for chunk in [1, 7, 64, 4096, 1 << 20] {
            let (got, sum) = streamed(&e, input.as_bytes(), chunk);
            assert_eq!(
                String::from_utf8(got).unwrap(),
                String::from_utf8(want.clone()).unwrap()
            );
            assert_eq!(sum.findings, 301);
            assert_eq!(sum.bytes_in, input.len() as u64);
        }
    }

    fn key_block(lines: usize, end: bool) -> String {
        let mut s = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
        for i in 0..lines {
            s.push_str(&format!("{:0>64}\n", format!("MIIabc{i}xyz")));
        }
        if end {
            s.push_str("-----END RSA PRIVATE KEY-----\n");
        }
        s
    }

    #[test]
    fn pem_blocks_split_across_chunks_stay_whole() {
        let e = engine();
        let input = format!("before\n{}after tk_000000000001\n", key_block(20, true));
        let want = whole(&e, input.as_bytes());
        assert!(!String::from_utf8_lossy(&want).contains("MIIabc"));
        for chunk in [1, 13, 100] {
            assert_eq!(
                streamed(&e, input.as_bytes(), chunk).0,
                want,
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn oversized_private_key_is_swallowed() {
        let e = engine();
        let input = format!("head\n{}tail tk_000000000002\n", key_block(2000, true));
        let (out, sum) = streamed(&e, input.as_bytes(), 4096);
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("MIIabc"), "key material leaked");
        assert!(
            out.starts_with("head\n<PRIVATE_KEY_1>\ntail <TOK_1>"),
            "{}",
            &out[..80.min(out.len())]
        );
        assert_eq!(sum.max_action, Action::Block);
    }

    #[test]
    fn unterminated_key_at_eof_is_redacted() {
        let e = engine();
        let input = key_block(5, false);
        let (out, _) = streamed(&e, input.as_bytes(), 16);
        assert!(!String::from_utf8_lossy(&out).contains("MIIabc"));
    }

    fn streamed_threads(
        e: &Engine,
        input: &[u8],
        chunk: usize,
        threads: usize,
    ) -> (Vec<u8>, Vec<Finding>) {
        let mut store = MemoryStore::new();
        StreamRedactor::new(e, ScanContext::default(), &mut store).parallel(threads, |s| {
            let (mut out, mut found) = (Vec::new(), Vec::new());
            for c in input.chunks(chunk) {
                found.extend(s.push(c, &mut out));
            }
            found.extend(s.close(&mut out).0);
            (out, found)
        })
    }

    #[test]
    fn parallel_output_equals_single_threaded() {
        let e = engine();
        let mut input = String::new();
        for i in 0..40_000 {
            // Repeated values check that placeholder numbering stays in order.
            input.push_str(&format!("line {i} key tk_{:012} and text\n", i % 977));
            if i % 9000 == 0 {
                input.push_str(&key_block(30, true));
            }
        }
        input.push_str(&key_block(2000, true));
        input.push_str("after tk_000000000001\n");
        for (chunk, threads) in [(4 << 20, 4), (65536, 3), (1 << 20, 8)] {
            // Same chunking: an oversized key's span depends on what was buffered.
            let (want, want_f) = streamed_threads(&e, input.as_bytes(), chunk, 1);
            let (got, got_f) = streamed_threads(&e, input.as_bytes(), chunk, threads);
            assert!(got == want, "chunk {chunk} threads {threads}");
            let spans = |f: &[Finding]| f.iter().map(|f| f.span.clone()).collect::<Vec<_>>();
            assert_eq!(spans(&got_f), spans(&want_f));
        }
    }

    #[test]
    fn long_lines_are_windowed() {
        let e = engine();
        let mut input = "word ".repeat(MAX_LINE / 5 + 10);
        input.push_str("tk_000000000003\n");
        let (out, sum) = streamed(&e, input.as_bytes(), 65536);
        assert_eq!(sum.replaced, 1);
        assert_eq!(
            out.len(),
            input.len() - "tk_000000000003".len() + "<TOK_1>".len()
        );
    }
}
