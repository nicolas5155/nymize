# Performance

Measured with `cargo xtask bench-stream` (single thread, release build).

The nightly workflow (`.github/workflows/nightly.yml`) reports throughput and time per layer, and fails if streaming 1 GiB needs more than 32 MiB peak RSS (`bench-stream --rss --mb 1024 --max-rss-mib 32`) or if precision/recall on 50 corpus seeds regress.

| | Plan target | M1 result |
|---|---|---|
| Streaming, typical logs | ≥ 50 MiB/s | ~24 MiB/s |
| Streaming, secret-dense logs | ≥ 20 MiB/s | ~6 MiB/s |
| Peak RSS, 1 GiB streamed | ≤ 32 MiB | 17.5 MiB |

**Decision (2026-12-02):** the throughput targets are deferred past M1. The current speed is enough for the Claude Code hooks and interactive use. The time is spread over the keyword pre-check, rules whose keywords (`key`, `api`, `token`) occur on most lines, keyword-less PII rules, the key/value detector and the decoder; no single change closes the gap.

Follow-up options:

- Run chunks on several threads (likely reaches the targets on multi-core machines; the plan asked for single-threaded numbers).
- A combined pre-filter for rules that run on every chunk.

## Hook latency (2026-12-03)

Release build, process start to exit, 30 runs each, no OS keychain (key file):

| Hook | p50 | p95 | Target p95 |
|---|---|---|---|
| UserPromptSubmit, 10 KB prompt, no findings | 38 ms | 52 ms | 60 ms |
| PostToolUse, Bash output with 3 findings (vault write) | 53 ms | 62 ms | 60 ms |

Most of this is start-up: loading the config and building the engine takes about 45 ms even for empty input (`redact --version` takes 4 ms). Caching the built rule set is part of the deferred performance work above.
