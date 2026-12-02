# Planning prompt: local privacy-redaction tool

I want to build a **local-first privacy-redaction tool** that detects and replaces sensitive
data (passwords, tokens, API keys, private keys, emails, phone numbers, credit cards, IPs,
internal names) in text and logs **before it is sent to AI tools**. Working name: `redact`.

Please create a detailed implementation plan for **Milestone 1** (scope below), designed so
later milestones can be added without refactoring. Before finalizing, verify the items in
"Must verify" and ask me about anything that is still undecided.

---

## 1. Product decisions (already made)

- **Audience:** open source, built for me first, usable by small teams. License: MIT.
- **Positioning:** local-first (nothing leaves the machine), aimed at end users rather than
  developers of AI apps, the same engine on every client, asks before sending, reversible.
  Existing tools (gitleaks, trufflehog, Presidio, LLM Guard, enterprise AI data-loss tools)
  each cover only part of this.
- **No telemetry.** No network calls at all by default.
- **Reversible redaction is pseudonymization, not anonymization** (GDPR). The docs must say so.

## 2. Architecture (decided)

- **Shared core engine in Rust** (Cargo workspace). Every client reuses it:
  - CLI (native binary): **Milestone 1**
  - Claude Code plugin (hooks calling the CLI): **Milestone 1**
  - Web app (core compiled to WASM, runs fully in the browser, no server): later
  - Desktop app for macOS + Linux (Tauri): later
  - Local API proxy for any agent (via `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL`), hosted
    by the desktop app with a confirm dialog: later
  - Browser extension: later
- Core must be WASM-compatible: no direct filesystem, keychain, clipboard or OS calls inside
  the core crate. Put those behind traits or in client crates.
- One thin adapter per AI agent, so changes to agent hook systems stay isolated.

## 3. Detection engine

**v1 categories:** secrets + structured personal info (email, phone, credit card, IBAN, IP,
national ID per country pack). Names and addresses (model-based detection) are later and optional.

**Detection layers:**
1. Known-format rules. Reuse the gitleaks rule set (MIT, with attribution) and add our own.
2. Key/value context: `password=`, `Authorization: Bearer`, `"token": ...`, `api_key`, cookies.
3. Format-aware parsing: `.env`, JSON, YAML, HTTP headers, URL query strings, connection
   strings (`postgres://user:pass@host`), stack traces.
4. Multi-line blocks: PEM private keys and certificates.
5. Decode-then-scan: base64, URL-encoded and hex values. Redact the original encoded text.
6. Entropy check for random-looking strings (low confidence).
7. Validators: Luhn (cards), IBAN checksum, JWT structure.
8. User hide lists and safe lists.

**Findings carry:** rule id, rule source (builtin / user / project), category, severity,
confidence, byte span, masked preview.

## 4. Severity, confidence and inspection levels

- **Severity** (per rule: impact if leaked): `critical | high | medium | low`.
- **Confidence** (per finding: likelihood it is real): `high | medium | low`.
- **Inspection level** (user choice): `strict | balanced | relaxed`, default `balanced`.
  It maps severity × confidence to an **action**: `block | ask | redact | warn | allow`.
- The level can be set per project, per client (cli / agent) and per path glob
  (e.g. strict for `*.log`).
- **Critical rules (private keys, cloud credentials) are never downgraded by the level.**
  Only an explicit safe-list entry skips them.

## 5. Rules and configuration

- **Layers:** built-in < user (`~/.config/redact/config.toml`) < project (`.redact.toml`) < CLI flags.
- **Built-in rules work out of the box.** Custom rules extend or override built-ins by rule id
  and never replace the whole set.
- **Trust model:** a project file may add rules or make them stricter freely. Anything that
  weakens protection (disabling a rule, adding a safe-list entry, lowering an action) only
  applies after `redact trust`, and is asked again whenever the file changes.
- **Rule forms:**
  - `[terms]`: literal values to always hide, plus term files (one value per line)
  - `[keys]`: extra key names whose values are always secret
  - `[[rules]]`: full rules with `id, description, category, pattern, secret_group,
    keywords` (fast pre-check), `min_entropy, validator, placeholder, severity, paths`
    (globs, with `!` to exclude), and inline tests `match` / `no_match`
- **Built-in packs:** `secrets, cloud, pii-common, pii-<country>`. Disable or override by id.
- **Safe list:** by hashed value (`sha256:`), regex, path, or per rule. "Remember my choice"
  stores hashes only, never raw values.
- Versioned format (`version = 1`) and a published JSON schema for editor autocomplete.
- Use the Rust `regex` crate (linear time, no catastrophic slowdowns). Validate every pattern
  at load time and fail with a clear error message.

## 6. Placeholders and reversibility

- Consistent numbered placeholders: the same value always gets the same placeholder
  within a session or project (`<EMAIL_1>`).
- Keep shape and relationships to avoid over-redaction: `sk-proj-<KEY_1>`,
  `10.0.1.<IP_1>` / `10.0.1.<IP_2>` (same subnet kept), email domain type kept.
- **Vault:** local placeholder→value map, encrypted with a key held in the OS keychain,
  auto-expiring (default 7 days, configurable), can be turned off entirely.
- `unredact` restores the real values in the AI's answer.

## 7. CLI (Milestone 1)

- `redact [FILE]`: reads a file or stdin and writes cleaned output.
  Flags: `--clipboard` (clean the clipboard in place), `--diff` (review replacements),
  `--level`, `--json`.
- `redact scan [FILE]`: reports findings only; non-zero exit code if anything is found; `--json`.
- `redact unredact [FILE]`: restores real values from the vault.
- `redact explain <TEXT>`: shows which rule matched which part, and why.
- `redact rules list | test | add` (`add` is a wizard: paste a sample value, get a suggested pattern).
- `redact trust`: approves the current project file's protection-weakening settings.
- Streaming mode for large and live input (`tail -f app.log | redact`) with constant memory use.
- **The tool never prints or logs raw findings.** Debug logs, errors and `--json` show masked
  previews only (e.g. `sk-pr…4bc`).

## 8. Claude Code plugin (Milestone 1)

- A Claude Code plugin whose hooks call the `redact` CLI.
- **Prompt submit:** scan the prompt. If something is found, apply the level's action. For
  `ask`, offer: **send as-is / send cleaned version / cancel**.
- **Before file reads:** scan the target file and ask for confirmation if something is found.
- Also consider: commands that print secrets (`cat .env`, `env`, `kubectl get secret`)
  and permission rules that deny reading `.env`, `*.pem` and similar files.
- If a hook cannot rewrite a prompt, "send cleaned version" may mean: block the prompt,
  put the cleaned text on the clipboard, and tell me to paste it.

## 9. Must verify (do not assume)

Check the **current** Claude Code hook and plugin documentation, then design around what is
actually possible:
- Can a prompt-submit hook block a prompt? Can it rewrite one? Can it show a confirmation?
- Can a hook before a file read (or another tool) ask me to confirm, and what does that look like?
- Can output from shell commands be scanned **before** the AI model sees it? If not, state
  this gap clearly and describe the mitigation (blocking risky commands, permission rules,
  the future proxy).
- The current plugin structure and how plugins are installed.

## 10. Quality and testing

- A test set of fake secrets and fake personal data, covering every built-in rule, encoded
  variants, multi-line keys and tricky non-secrets (UUIDs, hashes, example values).
- Measure precision and recall in CI. Compare against gitleaks rules on the same test set.
- Unit tests per detector, tests for the config layering and trust model, snapshot tests
  for CLI output, tests for the hooks.
- Performance target: stream large files with constant memory. Suggest a throughput target.

## 11. Security of the tool itself

- Never log raw findings (see section 7).
- Vault encrypted and auto-expiring (see section 6).
- Few, reviewed dependencies. Plan for reproducible, signed builds (release work can be later).

## 12. Environment

- Linux machine, **Rust not installed yet**: include setup steps (rustup).
- The directory is not a git repo yet: include `git init` and the repo layout.

## 13. Out of scope for Milestone 1

Web app, desktop app, proxy, browser extension, name/address detection, OCR/PDF,
signed rule-pack updates, audit log, online secret verification (opt-in only, if ever).

---

## What I want from the plan

1. Architecture and crate layout (workspace members and their responsibilities).
2. Core data types and public API (findings, rules, config, levels, placeholders, vault).
3. Rule file format with a full example, and how gitleaks rules are imported.
4. Detection pipeline in order, with how overlapping findings are resolved.
5. Placeholder and vault design (encryption, keychain, expiry, WASM-safe boundary).
6. CLI commands, flags, exit codes and output formats.
7. Claude Code plugin design, based on the verified hook capabilities, with any gaps stated.
8. Test strategy and the test-set structure.
9. A step-by-step implementation order with small, testable steps and a definition of done
   for each step.
10. Risks, open questions and decisions you need from me.
