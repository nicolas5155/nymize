# Test corpus

- `templates/**.txt`: positive documents. `⟦RULE-ID:VALUE⟧` marks the exact
  span that must be redacted; `VALUE` usually contains `{{gen:NAME}}` so no
  secret-shaped string is committed. `RULE-ID` is the rule expected to find it
  (used for per-rule statistics; any finding that fully covers the span counts).
- `negatives/**.txt`: tricky non-secrets. Every finding here is a false positive.
- `baseline.json`: last accepted precision/recall (`cargo xtask eval --update-baseline`).
- `hooks/`: captured agent hook payloads (fake data).

Generated corpora (`cargo xtask gen-corpus`) go to `testdata/generated/` (gitignored).
