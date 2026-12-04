# Performance

Measured with `cargo xtask bench-stream` (release build), 2026-12-04, on GitHub's `ubuntu-latest` runner (Nightly workflow, run on commit `c538ed9`) and on a 4-vCPU development VM (current code).

The nightly workflow (`.github/workflows/nightly.yml`) reports throughput with 1 and 4 threads and the time per layer. It fails if streaming 1 GiB needs more than 32 MiB peak RSS with 1 thread or 40 MiB with 4, or if precision/recall on 50 corpus seeds regress.

## Streaming

| | Plan target | CI, 1 thread | CI, 4 threads | VM, 1 thread | VM, 4 threads |
|---|---|---|---|---|---|
| Typical logs (1 secret line in 200) | ≥ 50 MiB/s | 46 MiB/s | **125 MiB/s** | 48 MiB/s | 95 MiB/s |
| Secret-dense logs (1 in 3) | ≥ 20 MiB/s | 14 MiB/s | **30 MiB/s** | 9 MiB/s | 19 MiB/s |
| Peak RSS, 1 GiB streamed | ≤ 32 MiB | 16 MiB | **31 MiB** | 14 MiB | 28 MiB |

With 4 threads, the CI runner meets all three targets. The CI numbers predate two later changes (faster decode candidates, leaner gitleaks patterns) that raised the VM's single-thread speed on typical logs from 37 to 48 MiB/s.

M1 shipped with 24 and 6 MiB/s on 1 thread.

`nymize` and `nymize scan` stream stdin and files over 8 MiB with one thread per CPU, up to 4 (`--threads N` to change it). Worker threads scan pieces of the stream, and the calling thread replaces them in order. Placeholders are numbered exactly as with one thread, so **the output is the same for any thread count** (tested). Threads exist only in the native CLI. The core crate scans on one thread on wasm32.

Some notes on the numbers:
- **Bench vs. CLI.** The bench measures the engine alone. Through the CLI, with generated 64 MiB logs, typical logs run at 31 MiB/s on 1 thread and 63 MiB/s on 4; dense logs run at 13 and 24 MiB/s.
- **This VM's ceiling.** 4 independent single-thread processes together reach only about 2.3× one process, so 4 threads giving 2.1–2.2× is close to the limit. On the CI runner, 4 threads give 2.2–2.7×.
- **Memory per thread.** Each extra thread costs about 5 MiB, mainly its own regex caches. Their size is bounded, so memory does not grow with the input. Use `--threads 1` when memory is tight.
- **Vault size.** The RSS figures exclude the placeholder vault, which grows with the number of *unique* values. A secret-dense 64 MiB log has about 700k unique values.

### What makes single-thread scanning fast

- **Keyword pre-check:** one Aho-Corasick DFA over all rule keywords.
  - A rule runs only on the lines around its keyword hits, and only once per line.
  - Rules whose only keywords are one character long (`.`, `:`, `@`) skip the pre-check and scan the whole input.
- **Rules without keywords** (cards, IBANs, phone numbers, national IDs) share one combined regex. Each rule runs only on the lines where that regex matches.
- **Key/value detector:** runs only on lines that contain a key-name fragment (`pass`, `token`, `secret`, …).
- **Decode candidates:** base64 tokens are found with a byte-table scan, and hex tokens are picked out of them, so the input is read once instead of with two regexes.
- **Leaner gitleaks patterns:** the importer drops the leading `[\w.-]{0,50}?` of 101 semi-generic rules. It only moved where a match starts, never which secret is found. It also replaces a few keywords that occur in ordinary words: `ey` → `.ey` for `gitleaks.jwt`. Both changes are listed in `third_party/gitleaks/IMPORT_REPORT.md`.
- **Lazy built-ins:** built-in regexes and allowlists are compiled the first time they are needed. User rules, and user overrides of built-in patterns, are compiled when the config loads, so errors show up at once.

Where the time goes, single-threaded:
- **Typical logs:** the keyword pre-check, the generic API-key rule, the IP rules, the key/value detector and the decoder, in similar parts.
- **Secret-dense logs:** mostly regex matching and building the findings that really exist. Single-thread code can't get much faster here.

## Start-up and hook latency

`cargo xtask bench-stream --startup` shows the start-up phases: the engine is built in about 11–13 ms. Most of the 38 ms in M1 came from computing line numbers for every rule of the 100 KB gitleaks pack, which rescanned the file each time.

Measured from process start to exit, 30 runs each, release build, no OS keychain (key file):

| | M1 p50 / p95 | Now p50 / p95 | Target p95 |
|---|---|---|---|
| `nymize` on empty input | 39 / 52 ms | 15 / 27 ms | |
| UserPromptSubmit, 10 KB prompt, no findings | 43 / 55 ms | 17 / 28 ms | 60 ms |
| PostToolUse, Bash output with findings (vault write) | 53 / 62 ms | 35 / 40 ms | 60 ms |

`nymize --version` takes 4 ms. Hooks scan small inputs in one piece and use one thread.
