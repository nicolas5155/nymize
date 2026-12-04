//! `cargo xtask bench-stream [--mb N] [--layers | --rss [--max-rss-mib M] | --startup]`:
//! streaming throughput on generated logs (typical and secret-dense), time
//! per layer, peak memory (failing above M MiB), or engine start-up time.
//! Run with `--release`.

use std::process::ExitCode;
use std::time::Instant;

use nymize_core::testgen::{Gen, expand};
use nymize_core::{MemoryStore, ScanContext, StreamRedactor};

const TYPICAL: &[&str] = &[
    "2026-12-02T10:{{gen:digits2}}:{{gen:digits2}}Z INFO  http: GET /api/v1/items/{{gen:digits5}} 200 {{gen:digits2}}ms ua=\"Mozilla/5.0 (X11; Linux x86_64)\"",
    "2026-12-02T10:{{gen:digits2}}:{{gen:digits2}}Z DEBUG worker[{{gen:digits3}}]: processed batch {{gen:hex8}} in {{gen:digits3}}ms (queue=default, retries=0)",
    "2026-12-02T10:{{gen:digits2}}:{{gen:digits2}}Z WARN  cache: miss for key user:{{gen:digits6}}:profile, falling back to database",
    "    at com.example.service.OrderHandler.handle(OrderHandler.java:{{gen:digits3}})",
    "2026-12-02T10:{{gen:digits2}}:{{gen:digits2}}Z INFO  db: query took {{gen:digits3}}ms rows={{gen:digits2}} sql=\"SELECT id, name FROM items WHERE id = $1\"",
];

const SECRET: &[&str] = &[
    "2026-12-02T10:00:00Z ERROR auth: login failed for {{gen:lower8}}@corp-mail.example.net from 93.184.{{gen:digits2}}.7",
    "2026-12-02T10:00:00Z DEBUG env: GITHUB_TOKEN=ghp_{{gen:alnum36}} db_password={{gen:alnum20}}",
    "2026-12-02T10:00:00Z DEBUG http: Authorization: Bearer {{gen:jwt}}",
];

fn generate(mb: usize, secret_every: usize, seed: u64) -> Vec<u8> {
    let mut g = Gen::new(seed);
    let mut out = Vec::with_capacity(mb << 20);
    let mut i = 0usize;
    while out.len() < mb << 20 {
        let t = if secret_every > 0 && i.is_multiple_of(secret_every) {
            SECRET[i / secret_every % SECRET.len()]
        } else {
            TYPICAL[i % TYPICAL.len()]
        };
        out.extend_from_slice(expand(t, &mut g).expect("templates are valid").as_bytes());
        out.push(b'\n');
        i += 1;
    }
    out
}

/// `--startup`: time to build the engine from the built-in packs, by phase
/// (what every hook call pays before scanning), three runs.
fn startup() {
    use nymize_core::rule::compile_rules;
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1000.0;
    for _ in 0..3 {
        let t = Instant::now();
        let files = nymize_rules::load(None).expect("packs load");
        let parsed = t.elapsed();
        let rules = compile_rules(&files).expect("packs compile");
        let compiled = t.elapsed();
        let opts = nymize_core::EngineOptions::from_files(&files).expect("options");
        let options = t.elapsed();
        let engine = nymize_core::Engine::with_options(rules, [0; 32], opts);
        let built = t.elapsed();
        engine.scan(b"2026-12-02 INFO first scan", &ScanContext::default());
        let scanned = t.elapsed();
        println!(
            "parse {:.1} ms, compile {:.1} ms, options {:.1} ms, engine {:.1} ms, first scan {:.1} ms; total {:.1} ms",
            ms(parsed),
            ms(compiled - parsed),
            ms(options - compiled),
            ms(built - options),
            ms(scanned - built),
            ms(scanned)
        );
    }
}

pub fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--startup") {
        startup();
        return ExitCode::SUCCESS;
    }
    let mb: usize = args
        .windows(2)
        .find(|w| w[0] == "--mb")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(32);
    let threads: usize = args
        .windows(2)
        .find(|w| w[0] == "--threads")
        .and_then(|w| w[1].parse().ok())
        .unwrap_or(1);
    if args.iter().any(|a| a == "--rss") {
        let max = args
            .windows(2)
            .find(|w| w[0] == "--max-rss-mib")
            .and_then(|w| w[1].parse().ok());
        return rss(mb, max, threads);
    }
    if args.iter().any(|a| a == "--layers") {
        layers(mb, 200);
        layers(mb, 3);
        return ExitCode::SUCCESS;
    }
    let engine = match crate::eval::build_engine() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // Warm up lazy regexes so the numbers show steady state.
    let warm = generate(1, 3, 99);
    engine.redact(&warm, &ScanContext::default(), &mut MemoryStore::new());

    for (name, every) in [
        ("typical (1 secret line / 200)", 200),
        ("secret-dense (1 / 3)", 3),
    ] {
        let input = generate(mb, every, 1);
        let mut store = MemoryStore::new();
        let t = Instant::now();
        let sum = StreamRedactor::new(&engine, ScanContext::default(), &mut store).parallel(
            threads,
            |s| {
                let mut out = Vec::with_capacity(64 << 10);
                // With threads, feed batches that keep every thread busy (the
                // CLI passes on whatever input is ready, up to the same size).
                for c in input.chunks(s.batch_bytes()) {
                    s.push(c, &mut out);
                    out.clear();
                }
                s.close(&mut out).1
            },
        );
        let secs = t.elapsed().as_secs_f64();
        println!(
            "{name}, {threads} thread(s): {:.1} MiB in {:.2}s = {:.1} MiB/s, {} findings, {} replaced",
            input.len() as f64 / (1 << 20) as f64,
            secs,
            input.len() as f64 / (1 << 20) as f64 / secs,
            sum.findings,
            sum.replaced
        );
    }
    ExitCode::SUCCESS
}

/// Placeholder store that remembers nothing, so `--rss` measures the
/// streamer alone (a real store grows with the number of unique values).
struct NullStore;

impl nymize_core::PlaceholderStore for NullStore {
    fn get_or_assign(&mut self, label: &str, _: &[u8]) -> String {
        format!("<{label}_1>")
    }
    fn resolve(&self, _: &str) -> Option<Vec<u8>> {
        None
    }
}

fn peak_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// `cargo xtask bench-stream --rss --mb N [--threads T]`: streams N MiB
/// generated on the fly (1 secret line / 50) and reports peak RSS. Linux only.
fn rss(mb: usize, max_mib: Option<u64>, threads: usize) -> ExitCode {
    let engine = match crate::eval::build_engine() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let before = peak_rss_kib();
    let mut g = Gen::new(7);
    let mut store = NullStore;
    let (mut total, mut i) = (0usize, 0usize);
    let t = Instant::now();
    let r = StreamRedactor::new(&engine, ScanContext::default(), &mut store);
    let sum = r.parallel(threads, |s| {
        let feed = s.batch_bytes();
        let mut out = Vec::new();
        let mut chunk = Vec::with_capacity(feed);
        while total < mb << 20 {
            let tpl = if i.is_multiple_of(50) {
                SECRET[i / 50 % SECRET.len()]
            } else {
                TYPICAL[i % TYPICAL.len()]
            };
            chunk.extend_from_slice(expand(tpl, &mut g).expect("templates are valid").as_bytes());
            chunk.push(b'\n');
            i += 1;
            if chunk.len() >= feed {
                total += chunk.len();
                s.push(&chunk, &mut out);
                chunk.clear();
                out.clear();
            }
        }
        s.push(&chunk, &mut out);
        s.close(&mut out).1
    });
    let peak = peak_rss_kib();
    println!(
        "streamed {} MiB in {:.1}s with {threads} thread(s), {} findings; peak RSS {} KiB (engine loaded: {} KiB)",
        total >> 20,
        t.elapsed().as_secs_f64(),
        sum.findings,
        peak.map_or("?".into(), |k| k.to_string()),
        before.map_or("?".into(), |k| k.to_string()),
    );
    match (max_mib, peak) {
        (Some(max), Some(k)) if k > max << 10 => {
            eprintln!("peak RSS {k} KiB is over the limit of {max} MiB");
            ExitCode::FAILURE
        }
        (Some(_), None) => {
            eprintln!("peak RSS unavailable (Linux only)");
            ExitCode::FAILURE
        }
        _ => ExitCode::SUCCESS,
    }
}

/// `cargo xtask bench-stream --layers`: time per detection layer.
pub fn layers(mb: usize, every: usize) {
    use nymize_core::detect::{Candidate, encoded, entropy, kv::KvDetector, pem};
    let engine = crate::eval::build_engine().expect("engine");
    let input = generate(mb, every, 1);
    let chunks: Vec<&[u8]> = input.chunks(256 << 10).collect();
    let mb = input.len() as f64 / (1 << 20) as f64;
    let time = |name: &str, f: &dyn Fn(&[u8])| {
        let t = Instant::now();
        for c in &chunks {
            f(c);
        }
        let s = t.elapsed().as_secs_f64();
        println!("  {name:<28} {s:>6.3}s  {:>7.1} MiB/s", mb / s);
    };
    // Force-compile every rule first.
    for r in engine.rules() {
        r.find_all(b"warm");
    }
    println!("layers ({mb:.0} MiB, 1 secret line / {every}):");
    time("rules: keyword pre-check", &|c| {
        for r in engine.rules() {
            std::hint::black_box(r.keyword_hit(c));
        }
    });
    time("rules: regex (keyword hit)", &|c| {
        for r in engine.rules() {
            if r.keyword_hit(c) {
                std::hint::black_box(r.find_all(c));
            }
        }
    });
    for r in engine.rules().iter().filter(|r| r.keywords.is_empty()) {
        let t = Instant::now();
        for c in &chunks {
            std::hint::black_box(r.find_all(c));
        }
        let s = t.elapsed().as_secs_f64();
        if s > 0.02 {
            println!("    no-keyword rule {:<40} {s:.3}s", r.id.as_str());
        }
    }
    let mut costs: Vec<(f64, &nymize_core::Rule, usize)> = engine
        .rules()
        .iter()
        .map(|r| {
            let t = Instant::now();
            let mut hits = 0;
            for c in &chunks {
                if r.keyword_hit(c) {
                    hits += 1;
                    std::hint::black_box(r.find_all(c));
                }
            }
            (t.elapsed().as_secs_f64(), r, hits)
        })
        .collect();
    costs.sort_by(|a, b| b.0.total_cmp(&a.0));
    for (s, r, hits) in costs.iter().take(12) {
        println!(
            "    {:<44} {s:.3}s ({hits}/{} chunks){} kw={:?}",
            r.id.as_str(),
            chunks.len(),
            if r.max_lines().is_some() {
                ""
            } else {
                " UNBOUNDED"
            },
            r.keywords
        );
    }
    let multi = engine
        .rules()
        .iter()
        .filter(|r| r.max_lines().is_none())
        .count();
    println!(
        "    {multi} of {} rules scan whole chunks (unbounded newlines)",
        engine.rules().len()
    );
    let pats: Vec<String> = engine
        .rules()
        .iter()
        .flat_map(|r| r.keywords.clone())
        .collect();
    let ac = aho_corasick::AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&pats)
        .unwrap();
    println!("    ({} keyword patterns)", pats.len());
    time("aho-corasick overlapping", &|c| {
        std::hint::black_box(ac.find_overlapping_iter(c).count());
    });
    time("pem", &|c| {
        let mut v: Vec<Candidate> = Vec::new();
        pem::detect(c, &mut v);
    });
    let kv = KvDetector::new(&[]);
    time("kv", &|c| {
        let mut v: Vec<Candidate> = Vec::new();
        kv.detect(c, &mut v);
    });
    time("encoded::find", &|c| {
        std::hint::black_box(encoded::find(c));
    });
    time("entropy", &|c| {
        let mut v: Vec<Candidate> = Vec::new();
        entropy::detect(c, &[], &mut v);
    });
    time("engine.scan (all)", &|c| {
        std::hint::black_box(engine.scan(c, &ScanContext::default()));
    });
}
