# Performance

Measured with `cargo xtask bench` (single thread, release build).

| | Plan target | M1 result |
|---|---|---|
| Streaming, typical logs | ≥ 50 MiB/s | ~24 MiB/s |
| Streaming, secret-dense logs | ≥ 20 MiB/s | ~6 MiB/s |
| Peak RSS, 1 GiB streamed | ≤ 32 MiB | 17.5 MiB |

**Decision (2026-12-02):** the throughput targets are deferred past M1. The current speed is enough for the Claude Code hooks and interactive use. The time is spread over the keyword pre-check, rules whose keywords (`key`, `api`, `token`) occur on most lines, keyword-less PII rules, the key/value detector and the decoder; no single change closes the gap.

Follow-up options:

- Run chunks on several threads (likely reaches the targets on multi-core machines; the plan asked for single-threaded numbers).
- A combined pre-filter for rules that run on every chunk.
